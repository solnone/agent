//! Idempotent CLI subcommand for bootstrapping or updating the initial `ADMIN` operator account.

use std::{
    io::{self, BufRead},
    str::FromStr,
};

use anyhow::{Context, bail};
use domain::{
    ActorType, AuditLogRepository, DomainError, NewAuditLog, UpdateUserCommand, User,
    UserRepository, UserRole,
};
use infrastructure::{
    AppConfig, PgAuditLogRepository, PgUserRepository, connect_database, validate_user_email,
    validate_user_password,
};
use migration::run_locked_migrations;
use secrecy::SecretString;
use serde_json::json;
use uuid::Uuid;

use crate::handlers::common::hash_password_blocking;

const BOOTSTRAP_ACTOR_ID: &str = "cli-bootstrap-admin";
const BOOTSTRAP_USAGE: &str = "\
Usage:
  refund-api bootstrap-admin --email <EMAIL> [--role <ROLE>] [--password-stdin | --password-env <VAR>] [--update-existing]

Options:
  --email <EMAIL>        Operator email (falls back to BOOTSTRAP_ADMIN_EMAIL env var)
  --role <ROLE>          Role to assign (default: ADMIN)
  --password-stdin       Read operator password from the first line of stdin
  --password-env <VAR>   Read operator password from environment variable <VAR>
                         (default env var when neither flag is set: BOOTSTRAP_ADMIN_PASSWORD)
  --update-existing      Update role, reactivate, and reset password if the email already exists
  -h, --help             Print this help message
";

/// Source from which the bootstrap password is read (never passed on argv).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    Stdin,
    EnvVar(String),
}

/// Parsed CLI options for `refund-api bootstrap-admin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapCliArgs {
    pub email: Option<String>,
    pub role: UserRole,
    pub password_source: PasswordSource,
    pub update_existing: bool,
}

/// Parsed CLI action for `refund-api bootstrap-admin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapCliAction {
    Help(&'static str),
    Run(BootstrapCliArgs),
}

/// Request payload passed to [`bootstrap_user_with_repos`].
#[derive(Clone)]
pub struct BootstrapUserRequest {
    pub email: String,
    pub password: SecretString,
    pub role: UserRole,
    pub update_existing: bool,
}

/// Outcome of an idempotent bootstrap attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapOutcome {
    Created(User),
    Updated(User),
    AlreadyExists(User),
}

impl BootstrapOutcome {
    /// Returns the resulting user record regardless of branch taken.
    pub const fn user(&self) -> &User {
        match self {
            Self::Created(u) | Self::Updated(u) | Self::AlreadyExists(u) => u,
        }
    }

    /// Returns a concise machine-readable label for the action performed.
    pub const fn action_label(&self) -> &'static str {
        match self {
            Self::Created(_) => "created",
            Self::Updated(_) => "updated",
            Self::AlreadyExists(_) => "already_exists",
        }
    }
}

/// Parses arguments following `refund-api bootstrap-admin`.
pub fn parse_bootstrap_args<I, S>(args: I) -> anyhow::Result<BootstrapCliAction>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut email = None;
    let mut role = UserRole::Admin;
    let mut password_source: Option<PasswordSource> = None;
    let mut update_existing = false;

    let mut iter = args.into_iter().map(Into::into);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(BootstrapCliAction::Help(BOOTSTRAP_USAGE)),
            "--email" => {
                let value = iter.next().context("missing value for --email")?;
                email = Some(value);
            }
            "--role" => {
                let value = iter.next().context("missing value for --role")?;
                role = UserRole::from_str(&value)
                    .map_err(|err| anyhow::anyhow!("invalid --role: {err}"))?;
            }
            "--password-stdin" => {
                if password_source.is_some() {
                    bail!("specify only one of --password-stdin or --password-env");
                }
                password_source = Some(PasswordSource::Stdin);
            }
            "--password-env" => {
                if password_source.is_some() {
                    bail!("specify only one of --password-stdin or --password-env");
                }
                let var_name = iter
                    .next()
                    .context("missing environment variable name for --password-env")?;
                if var_name.trim().is_empty() {
                    bail!("--password-env variable name must not be empty");
                }
                password_source = Some(PasswordSource::EnvVar(var_name));
            }
            "--password" => {
                bail!(
                    "passing plaintext passwords via --password is forbidden; use --password-stdin or --password-env <VAR>"
                );
            }
            "--update-existing" => {
                update_existing = true;
            }
            other => {
                bail!("unknown bootstrap-admin argument '{other}'; run with --help for usage");
            }
        }
    }

    Ok(BootstrapCliAction::Run(BootstrapCliArgs {
        email,
        role,
        password_source: password_source
            .unwrap_or_else(|| PasswordSource::EnvVar("BOOTSTRAP_ADMIN_PASSWORD".to_owned())),
        update_existing,
    }))
}

/// Idempotently creates or updates a bootstrap operator account and appends an audit record.
pub async fn bootstrap_user_with_repos(
    users: &dyn UserRepository,
    audit_logs: &dyn AuditLogRepository,
    req: BootstrapUserRequest,
) -> Result<BootstrapOutcome, DomainError> {
    let email = validate_user_email(&req.email)?;
    validate_user_password(&req.password)?;

    if let Some(existing) = users.find_by_email(&email).await? {
        if !req.update_existing {
            return Ok(BootstrapOutcome::AlreadyExists(existing));
        }

        let password_hash = hash_password_blocking(req.password).await?;
        let updated = users
            .update(
                existing.id,
                UpdateUserCommand {
                    role: Some(req.role),
                    is_active: Some(true),
                    password_hash: Some(password_hash),
                    mfa_reset: false,
                },
            )
            .await?;

        append_bootstrap_audit(audit_logs, &updated, "USER_BOOTSTRAPPED_UPDATED").await?;
        return Ok(BootstrapOutcome::Updated(updated));
    }

    let password_hash = hash_password_blocking(req.password).await?;
    let created = users.create(&email, &password_hash, req.role).await?;
    append_bootstrap_audit(audit_logs, &created, "USER_BOOTSTRAPPED").await?;
    Ok(BootstrapOutcome::Created(created))
}

async fn append_bootstrap_audit(
    audit_logs: &dyn AuditLogRepository,
    user: &User,
    action: &str,
) -> Result<(), DomainError> {
    audit_logs
        .append(NewAuditLog {
            trace_id: format!("bootstrap-{}", Uuid::new_v4()),
            workflow_id: None,
            entity_type: "user".to_owned(),
            entity_id: user.id.to_string(),
            actor_type: ActorType::System,
            actor_id: BOOTSTRAP_ACTOR_ID.to_owned(),
            action: action.to_owned(),
            payload_json: json!({
                "email": user.email,
                "role": user.role.as_str(),
                "is_active": user.is_active,
            }),
        })
        .await?;
    Ok(())
}

fn read_password(source: &PasswordSource) -> anyhow::Result<SecretString> {
    match source {
        PasswordSource::Stdin => {
            let stdin = io::stdin();
            let mut line = String::new();
            let bytes = stdin
                .lock()
                .read_line(&mut line)
                .context("failed to read password from stdin")?;
            if bytes == 0 {
                bail!("no password received on stdin");
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            Ok(SecretString::from(trimmed.to_owned()))
        }
        PasswordSource::EnvVar(var_name) => {
            let val = std::env::var(var_name)
                .with_context(|| format!("missing password environment variable '{var_name}'"))?;
            Ok(SecretString::from(val))
        }
    }
}

/// Entrypoint executed by `refund-api bootstrap-admin ...`.
pub async fn run_bootstrap_cli(args: Vec<String>) -> anyhow::Result<()> {
    let parsed = match parse_bootstrap_args(args)? {
        BootstrapCliAction::Help(usage) => {
            print!("{usage}");
            return Ok(());
        }
        BootstrapCliAction::Run(cli_args) => cli_args,
    };

    let email = match parsed.email {
        Some(val) => val,
        None => std::env::var("BOOTSTRAP_ADMIN_EMAIL")
            .context("missing --email (or BOOTSTRAP_ADMIN_EMAIL env var)")?,
    };
    let password = read_password(&parsed.password_source)?;

    let config = AppConfig::from_env().context("failed to load application configuration")?;
    let db = connect_database(&config)
        .await
        .context("failed to connect to PostgreSQL")?;
    run_locked_migrations(&db)
        .await
        .context("failed to run SeaORM database migrations")?;

    let users = PgUserRepository::new(db.clone());
    let audit_logs = PgAuditLogRepository::with_shards(db, config.audit_chain_shards)
        .with_hmac_key(config.audit_hmac_key.clone());

    let outcome = bootstrap_user_with_repos(
        &users,
        &audit_logs,
        BootstrapUserRequest {
            email,
            password,
            role: parsed.role,
            update_existing: parsed.update_existing,
        },
    )
    .await
    .context("failed to bootstrap user account")?;

    let user = outcome.user();
    println!(
        "bootstrap-admin: status={} user_id={} email={} role={} is_active={}",
        outcome.action_label(),
        user.id,
        user.email,
        user.role.as_str(),
        user.is_active
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use infrastructure::{
        InMemoryAuditLogRepository, InMemoryUserRepository, PasswordService, verify_audit_chain,
    };

    use super::*;

    #[test]
    fn parse_bootstrap_args_handles_defaults_flags_help_and_rejects_plaintext_password() {
        let help = parse_bootstrap_args(["--help"]).unwrap();
        assert!(matches!(help, BootstrapCliAction::Help(_)));

        let default_args = parse_bootstrap_args(["--email", "ops@example.com"]).unwrap();
        assert_eq!(
            default_args,
            BootstrapCliAction::Run(BootstrapCliArgs {
                email: Some("ops@example.com".to_owned()),
                role: UserRole::Admin,
                password_source: PasswordSource::EnvVar("BOOTSTRAP_ADMIN_PASSWORD".to_owned()),
                update_existing: false,
            })
        );

        let full_args = parse_bootstrap_args([
            "--email",
            "finance@example.com",
            "--role",
            "FINANCE_APPROVER",
            "--password-stdin",
            "--update-existing",
        ])
        .unwrap();
        assert_eq!(
            full_args,
            BootstrapCliAction::Run(BootstrapCliArgs {
                email: Some("finance@example.com".to_owned()),
                role: UserRole::FinanceApprover,
                password_source: PasswordSource::Stdin,
                update_existing: true,
            })
        );

        assert!(
            parse_bootstrap_args(["--email", "a@b.com", "--password", "secret123456"]).is_err()
        );
        assert!(parse_bootstrap_args(["--password-stdin", "--password-env", "MY_PASS"]).is_err());
        assert!(parse_bootstrap_args(["--role", "SUPERUSER"]).is_err());
    }

    #[tokio::test]
    async fn bootstrap_user_is_idempotent_supports_update_existing_and_preserves_audit_chain() {
        let users = InMemoryUserRepository::new();
        let audit_logs = InMemoryAuditLogRepository::new();

        // First run creates user
        let first = bootstrap_user_with_repos(
            &users,
            &audit_logs,
            BootstrapUserRequest {
                email: "  Root@Example.com ".to_owned(),
                password: SecretString::from("InitialPass123!".to_owned()),
                role: UserRole::Admin,
                update_existing: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(first.action_label(), "created");
        let user_id = first.user().id;
        assert_eq!(first.user().email, "root@example.com");

        // Second run without --update-existing is a no-op
        let second = bootstrap_user_with_repos(
            &users,
            &audit_logs,
            BootstrapUserRequest {
                email: "root@example.com".to_owned(),
                password: SecretString::from("DifferentPass123!".to_owned()),
                role: UserRole::Auditor,
                update_existing: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(second.action_label(), "already_exists");
        assert_eq!(second.user().id, user_id);
        assert_eq!(second.user().role, UserRole::Admin);
        assert!(
            PasswordService::verify_password(
                &SecretString::from("InitialPass123!".to_owned()),
                &second.user().password_hash
            )
            .unwrap()
        );

        // Update run with --update-existing updates password, role, and reactivates
        let third = bootstrap_user_with_repos(
            &users,
            &audit_logs,
            BootstrapUserRequest {
                email: "root@example.com".to_owned(),
                password: SecretString::from("RotatedPass456!".to_owned()),
                role: UserRole::Admin,
                update_existing: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(third.action_label(), "updated");
        assert!(
            PasswordService::verify_password(
                &SecretString::from("RotatedPass456!".to_owned()),
                &third.user().password_hash
            )
            .unwrap()
        );

        let entries = audit_logs.list_all_ordered(50).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "USER_BOOTSTRAPPED");
        assert_eq!(entries[1].action, "USER_BOOTSTRAPPED_UPDATED");
        verify_audit_chain(&entries).unwrap();
        for entry in &entries {
            let serialized = serde_json::to_string(&entry.payload_json).unwrap();
            assert!(!serialized.contains("InitialPass123!"));
            assert!(!serialized.contains("RotatedPass456!"));
        }
    }
}
