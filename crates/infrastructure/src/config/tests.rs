use super::*;

fn default_test_config() -> AppConfig {
    AppConfig::from_lookup(|_| None).unwrap()
}

fn production_lookup(key: &str) -> Option<String> {
    match key {
        "APP_ENV" => Some("production".to_owned()),
        "DATABASE_URL" => {
            Some("postgres://prod_user:strong_prod_pw@db:5432/refund_prod".to_owned())
        }
        "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
        "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
        "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
        "LLM_PROVIDER" => Some("openai".to_owned()),
        "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
        "AUDIT_HMAC_KEY" => Some("prod-audit-hmac-secret-key-at-least-32-bytes".to_owned()),
        "MFA_ENCRYPTION_KEY" => Some("prod-mfa-encryption-secret-key-at-least-32-bytes".to_owned()),
        _ => None,
    }
}

fn production_test_config() -> AppConfig {
    AppConfig::from_lookup(production_lookup).unwrap()
}

#[test]
fn default_config_loads_without_missing_env() {
    let cfg = default_test_config();
    assert_eq!(cfg.app_env, AppEnvironment::Development);
    assert!(cfg.enable_line_simulator);
    assert_eq!(
        cfg.attachment_storage_provider,
        AttachmentStorageKind::Local
    );
}

#[test]
fn production_config_defaults_simulator_off_and_rejects_default_secrets() {
    let prod_cfg = AppConfig::from_lookup(|key| match key {
        "APP_ENV" => Some(" production ".to_owned()),
        "DATABASE_URL" => {
            Some("postgres://prod_user:strong_prod_pw@db:5432/refund_prod".to_owned())
        }
        "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
        "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
        "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
        "LLM_PROVIDER" => Some("openai".to_owned()),
        "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
        "AUDIT_HMAC_KEY" => Some("prod-audit-hmac-secret-key-at-least-32-bytes".to_owned()),
        "MFA_ENCRYPTION_KEY" => Some("prod-mfa-encryption-secret-key-at-least-32-bytes".to_owned()),
        "TEMPORAL_ENABLED" => Some(" true ".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(prod_cfg.app_env, AppEnvironment::Production);
    assert!(!prod_cfg.enable_line_simulator);
    assert!(prod_cfg.temporal_enabled);
}

#[test]
fn production_config_rejects_default_secrets_and_simulator() {
    let mut cfg = default_test_config();
    cfg.app_env = AppEnvironment::Production;

    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "JWT_SECRET",
            ..
        })
    ));

    cfg.jwt_secret = SecretString::from("prod-strong-jwt-secret-key-with-more-than-32-bytes");
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "LINE_CHANNEL_SECRET",
            ..
        })
    ));

    cfg.line_channel_secret = SecretString::from("real-line-channel-secret");
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "ENABLE_LINE_SIMULATOR",
            ..
        })
    ));

    cfg.enable_line_simulator = false;
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "TEMPORAL_ENABLED",
            ..
        })
    ));

    cfg.temporal_enabled = true;
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "LLM_PROVIDER",
            ..
        })
    ));

    cfg.llm_provider = LlmProviderKind::OpenAi;
    cfg.openai_api_key = Some(SecretString::from("sk-prod"));
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "PAYMENT_GATEWAY_PROVIDER",
            ..
        })
    ));

    cfg.payment_gateway_provider = PaymentGatewayKind::Http;
    cfg.payment_gateway_base_url = Some("https://psp.example.com".to_owned());
    cfg.payment_gateway_api_key = Some(SecretString::from("sk-psp"));
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::MissingEnv("LINE_CHANNEL_ACCESS_TOKEN"))
    ));

    cfg.line_channel_access_token = SecretString::from("real-line-access-token");
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "DATABASE_URL",
            ..
        })
    ));

    cfg.database_url =
        SecretString::from("postgres://prod_user:strong-secret@db.internal:5432/refund_prod");
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "METRICS_BEARER_TOKEN",
            ..
        })
    ));

    cfg.metrics_bearer_token = Some(SecretString::from(
        "prod-metrics-bearer-token-at-least-32-bytes",
    ));
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::MissingEnv("AUDIT_HMAC_KEY"))
    ));

    cfg.audit_hmac_key = Some(SecretString::from(
        "prod-audit-hmac-secret-key-at-least-32-bytes",
    ));
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::MissingEnv("MFA_ENCRYPTION_KEY"))
    ));

    cfg.mfa.encryption_key = Some(cfg.jwt_secret.clone());
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "MFA_ENCRYPTION_KEY",
            ..
        })
    ));

    cfg.mfa.encryption_key = Some(SecretString::from(
        "prod-mfa-encryption-secret-key-at-least-32-bytes",
    ));
    assert!(cfg.validate().is_ok());
}

#[test]
fn production_config_rejects_temporal_disabled_even_with_legacy_override() {
    let base_lookup = |allow_prod_mocks: Option<&str>| {
        let allow = allow_prod_mocks.map(str::to_owned);
        AppConfig::from_lookup(move |key| match key {
            "APP_ENV" => Some("production".to_owned()),
            "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
            "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
            "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
            "LLM_PROVIDER" => Some("openai".to_owned()),
            "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
            "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
            "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
            "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
            "TEMPORAL_ENABLED" => Some("false".to_owned()),
            "ALLOW_PROD_MOCKS" => allow.clone(),
            _ => None,
        })
    };

    assert!(matches!(
        base_lookup(None),
        Err(ConfigError::InsecureConfig {
            key: "TEMPORAL_ENABLED",
            ..
        })
    ));
    assert!(matches!(
        base_lookup(Some("true")),
        Err(ConfigError::InsecureConfig {
            key: "TEMPORAL_ENABLED",
            ..
        })
    ));
}

#[test]
fn legacy_prod_mocks_flag_cannot_bypass_production_invariants() {
    let cases = [
        ("LLM_PROVIDER", "mock"),
        ("LLM_FALLBACK_PROVIDER", "mock"),
        ("PAYMENT_GATEWAY_PROVIDER", "mock"),
        ("LINE_CHANNEL_ACCESS_TOKEN", ""),
        ("LINE_CHANNEL_ACCESS_TOKEN", "   "),
        ("ENABLE_LINE_SIMULATOR", "true"),
        ("PAYMENT_GATEWAY_BASE_URL", "http://psp.example.com"),
        ("ENABLE_METRICS_ENDPOINT", "true"),
        ("AUDIT_HMAC_KEY", ""),
        ("AUDIT_HMAC_KEY", "   "),
        ("MFA_ENCRYPTION_KEY", ""),
        ("MFA_ENCRYPTION_KEY", "   "),
    ];
    for legacy_value in [None, Some("false"), Some("true")] {
        for (target_key, value) in cases {
            let result = AppConfig::from_lookup(|key| {
                if key == target_key {
                    Some(value.to_owned())
                } else if key == "ALLOW_PROD_MOCKS" {
                    legacy_value.map(str::to_owned)
                } else {
                    production_lookup(key)
                }
            });
            let expected_key = if target_key == "ENABLE_METRICS_ENDPOINT" {
                "METRICS_BEARER_TOKEN"
            } else {
                target_key
            };
            assert!(
                matches!(
                    result,
                    Err(ConfigError::InsecureConfig { key, .. } | ConfigError::MissingEnv(key))
                        if key == expected_key
                ),
                "{target_key}={value} with legacy override {legacy_value:?}: {result:?}"
            );
        }
        assert!(
            AppConfig::from_lookup(|key| {
                if key == "ALLOW_PROD_MOCKS" {
                    legacy_value.map(str::to_owned)
                } else {
                    production_lookup(key)
                }
            })
            .is_ok()
        );
    }
}

#[test]
fn production_adapter_builders_reject_mock_even_after_config_mutation() {
    let mut cfg = production_test_config();
    cfg.payment_gateway_provider = PaymentGatewayKind::Mock;
    assert!(matches!(
        crate::build_payment_gateway(&cfg),
        Err(ConfigError::InsecureConfig {
            key: "PAYMENT_GATEWAY_PROVIDER",
            ..
        })
    ));

    for token in ["", "   "] {
        cfg.line_channel_access_token = SecretString::from(token);
        assert!(crate::build_line_notifier(&cfg).is_err());
        assert!(crate::line::build_line_content_fetcher(&cfg).is_err());
    }
    cfg.line_channel_access_token = SecretString::from("real-line-access-token");
    cfg.enable_line_simulator = true;
    assert!(crate::build_line_notifier(&cfg).is_err());
}

#[test]
fn non_production_mock_adapters_remain_available() {
    let cfg = AppConfig::from_lookup(|key| match key {
        "APP_ENV" => Some("development".to_owned()),
        "ENABLE_LINE_SIMULATOR" => Some("false".to_owned()),
        _ => None,
    })
    .unwrap();
    assert!(crate::build_payment_gateway(&cfg).is_ok());
    assert!(crate::build_line_notifier(&cfg).is_ok());
    assert!(crate::line::build_line_content_fetcher(&cfg).is_ok());
}

#[test]
fn production_config_requires_sidrune_api_key_when_selected() {
    let mut cfg = production_test_config();
    cfg.jwt_secret = SecretString::from("prod-strong-jwt-secret-key-with-more-than-32-bytes");
    cfg.line_channel_secret = SecretString::from("real-line-channel-secret");
    cfg.enable_line_simulator = false;
    cfg.llm_provider = LlmProviderKind::Sidrune;
    cfg.sidrune_api_key = None;

    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::MissingEnv("SIDRUNE_API_KEY"))
    ));

    cfg.sidrune_api_key = Some(SecretString::from("sk-sidrune-test"));
    assert!(cfg.validate().is_ok());
}

#[test]
fn config_validate_rejects_short_jwt_in_dev_and_missing_provider_keys_in_prod() {
    let mut cfg = default_test_config();
    cfg.app_env = AppEnvironment::Development;
    cfg.jwt_secret = SecretString::from("short-key");
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "JWT_SECRET",
            ..
        })
    ));

    cfg.app_env = AppEnvironment::Production;
    cfg.database_url =
        SecretString::from("postgres://prod_user:strong-secret@db.internal:5432/refund_prod");
    cfg.temporal_enabled = true;
    cfg.payment_gateway_provider = PaymentGatewayKind::Http;
    cfg.payment_gateway_base_url = Some("https://psp.example.com".to_owned());
    cfg.payment_gateway_api_key = Some(SecretString::from("sk-psp"));
    cfg.line_channel_access_token = SecretString::from("real-line-access-token");
    cfg.operational_endpoints = OperationalEndpointsConfig::all_disabled();
    cfg.audit_hmac_key = Some(SecretString::from(
        "prod-audit-hmac-secret-key-at-least-32-bytes",
    ));
    cfg.mfa.encryption_key = Some(SecretString::from(
        "prod-mfa-encryption-secret-key-at-least-32-bytes",
    ));
    cfg.jwt_secret = SecretString::from("prod-strong-jwt-secret-key-with-more-than-32-bytes");
    cfg.enable_line_simulator = false;
    cfg.line_channel_secret = SecretString::from("   ");
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "LINE_CHANNEL_SECRET",
            ..
        })
    ));

    cfg.line_channel_secret = SecretString::from("real-line-channel-secret");
    cfg.llm_provider = LlmProviderKind::OpenAi;
    cfg.openai_api_key = None;
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::MissingEnv("OPENAI_API_KEY"))
    ));

    cfg.openai_api_key = Some(SecretString::from("sk-openai"));
    assert!(cfg.validate().is_ok());

    cfg.llm_provider = LlmProviderKind::Gemini;
    cfg.gemini_api_key = None;
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::MissingEnv("GEMINI_API_KEY"))
    ));

    cfg.gemini_api_key = Some(SecretString::from("gemini-key"));
    assert!(cfg.validate().is_ok());
}

#[test]
fn production_defaults_disable_ops_swagger_and_metrics_endpoints() {
    let prod_cfg = production_test_config();
    assert_eq!(
        prod_cfg.operational_endpoints,
        OperationalEndpointsConfig::all_disabled()
    );
}

#[test]
fn refund_policy_can_be_configured_and_validated_via_env() {
    let cfg = AppConfig::from_lookup(|key| match key {
        "REFUND_WINDOW_DAYS" => Some("30".to_owned()),
        "REFUND_HUMAN_REVIEW_THRESHOLD_TWD" => Some("5000".to_owned()),
        "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD" => Some("25000".to_owned()),
        "REFUND_HUMAN_REVIEW_THRESHOLD_USD_CENTS" => Some("15000".to_owned()),
        "REFUND_FINANCE_APPROVAL_THRESHOLD_USD_CENTS" => Some("80000".to_owned()),
        "REFUND_FREQUENT_THRESHOLD" => Some("5".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg.refund_policy.refund_window_days, 30);
    assert_eq!(cfg.refund_policy.human_review_threshold_minor, 5000);
    assert_eq!(cfg.refund_policy.finance_approval_threshold_minor, 25000);
    assert_eq!(cfg.refund_policy.usd_human_review_threshold_minor, 15000);
    assert_eq!(
        cfg.refund_policy.usd_finance_approval_threshold_minor,
        80000
    );
    assert_eq!(cfg.refund_policy.frequent_refund_threshold, 5);

    let invalid = AppConfig::from_lookup(|key| match key {
        "REFUND_HUMAN_REVIEW_THRESHOLD_TWD" => Some("10000".to_owned()),
        "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD" => Some("5000".to_owned()),
        _ => None,
    });
    assert!(matches!(
        invalid,
        Err(ConfigError::InvalidValue {
            key: "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD",
            ..
        })
    ));
}

#[test]
fn audit_chain_shards_validates_bounds() {
    let default_cfg = AppConfig::from_lookup(|_| None).unwrap();
    assert_eq!(default_cfg.audit_chain_shards, 1);

    let custom_cfg = AppConfig::from_lookup(|key| match key {
        "AUDIT_CHAIN_SHARDS" => Some("8".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(custom_cfg.audit_chain_shards, 8);

    for invalid_value in ["0", "65"] {
        let err = AppConfig::from_lookup(|key| match key {
            "AUDIT_CHAIN_SHARDS" => Some(invalid_value.to_owned()),
            _ => None,
        });
        assert!(matches!(
            err,
            Err(ConfigError::InvalidValue {
                key: "AUDIT_CHAIN_SHARDS",
                ..
            })
        ));
    }
}

#[test]
fn trusted_proxy_cidrs_parse_and_match_ipv4_and_ipv6() {
    let cfg = AppConfig::from_lookup(|key| match key {
        "TRUSTED_PROXY_CIDRS" => Some("10.0.0.0/8, 127.0.0.1, fd00::/8".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg.trusted_proxy_cidrs.len(), 3);
    assert!(cfg.trusted_proxy_cidrs[0].contains("10.20.30.40".parse().unwrap()));
    assert!(cfg.trusted_proxy_cidrs[0].contains("::ffff:10.20.30.40".parse().unwrap()));
    assert!(!cfg.trusted_proxy_cidrs[0].contains("192.168.1.1".parse().unwrap()));
    assert!(cfg.trusted_proxy_cidrs[1].contains("127.0.0.1".parse().unwrap()));
    assert!(!cfg.trusted_proxy_cidrs[1].contains("127.0.0.2".parse().unwrap()));
    assert!(cfg.trusted_proxy_cidrs[2].contains("fd12::1".parse().unwrap()));
    assert!(!cfg.trusted_proxy_cidrs[2].contains("2001:db8::1".parse().unwrap()));

    let any_v4 = TrustedProxyCidr::parse("0.0.0.0/0").unwrap();
    assert!(any_v4.contains("203.0.113.9".parse().unwrap()));
    let exact_v6 = TrustedProxyCidr::parse("::1/128").unwrap();
    assert!(exact_v6.contains("::1".parse().unwrap()));
    assert!(!exact_v6.contains("::2".parse().unwrap()));

    for bad in ["10.0.0.0/33", "fd00::/129", "not-an-ip/24"] {
        let invalid = AppConfig::from_lookup(|key| match key {
            "TRUSTED_PROXY_CIDRS" => Some(bad.to_owned()),
            _ => None,
        });
        assert!(
            matches!(
                invalid,
                Err(ConfigError::InvalidValue {
                    key: "TRUSTED_PROXY_CIDRS",
                    ..
                })
            ),
            "expected invalid CIDR error for {bad}"
        );
    }
}

#[test]
fn audit_hmac_key_validates_minimum_length() {
    let too_short = AppConfig::from_lookup(|key| match key {
        "AUDIT_HMAC_KEY" => Some("short-key".to_owned()),
        _ => None,
    });
    assert!(matches!(
        too_short,
        Err(ConfigError::InsecureConfig {
            key: "AUDIT_HMAC_KEY",
            ..
        })
    ));

    let valid = AppConfig::from_lookup(|key| match key {
        "AUDIT_HMAC_KEY" => Some("audit-hmac-secret-key-at-least-32-bytes-long".to_owned()),
        _ => None,
    })
    .unwrap();
    assert!(valid.audit_hmac_key.is_some());
}

#[test]
fn production_requires_https_gateway_and_empty_default_cors() {
    let dev = AppConfig::from_lookup(|_| None).unwrap();
    assert_eq!(dev.cors_allowed_origins, vec!["http://localhost:3000"]);

    let prod_lookup = |gw_url: &str, allow_mocks: Option<&str>| {
        let url = gw_url.to_owned();
        let allow = allow_mocks.map(str::to_owned);
        AppConfig::from_lookup(move |key| match key {
            "APP_ENV" => Some("production".to_owned()),
            "DATABASE_URL" => {
                Some("postgres://prod_user:strong-secret@db.internal:5432/refund_prod".to_owned())
            }
            "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
            "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
            "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
            "LLM_PROVIDER" => Some("openai".to_owned()),
            "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
            "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
            "PAYMENT_GATEWAY_BASE_URL" => Some(url.clone()),
            "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
            "AUDIT_HMAC_KEY" => Some("prod-audit-hmac-secret-key-at-least-32-bytes".to_owned()),
            "MFA_ENCRYPTION_KEY" => {
                Some("prod-mfa-encryption-secret-key-at-least-32-bytes".to_owned())
            }
            "ALLOW_PROD_MOCKS" => allow.clone(),
            _ => None,
        })
    };

    assert!(matches!(
        prod_lookup("http://psp.example.com", None),
        Err(ConfigError::InsecureConfig {
            key: "PAYMENT_GATEWAY_BASE_URL",
            ..
        })
    ));
    assert!(matches!(
        prod_lookup("http://psp.example.com", Some("true")),
        Err(ConfigError::InsecureConfig {
            key: "PAYMENT_GATEWAY_BASE_URL",
            ..
        })
    ));

    let secure = prod_lookup("https://psp.example.com", None).unwrap();
    assert_eq!(secure.cors_allowed_origins, Vec::<String>::new());
}

#[test]
fn s3_attachment_storage_validates_required_fields_and_https_in_prod() {
    let missing_endpoint = AppConfig::from_lookup(|key| match key {
        "ATTACHMENT_STORAGE_PROVIDER" => Some("s3".to_owned()),
        _ => None,
    });
    assert!(matches!(
        missing_endpoint,
        Err(ConfigError::MissingEnv("ATTACHMENT_S3_ENDPOINT"))
    ));

    let missing_bucket = AppConfig::from_lookup(|key| match key {
        "ATTACHMENT_STORAGE_PROVIDER" => Some("s3".to_owned()),
        "ATTACHMENT_S3_ENDPOINT" => Some("http://localhost:9000".to_owned()),
        _ => None,
    });
    assert!(matches!(
        missing_bucket,
        Err(ConfigError::MissingEnv("ATTACHMENT_S3_BUCKET"))
    ));

    let dev_http = AppConfig::from_lookup(|key| match key {
        "ATTACHMENT_STORAGE_PROVIDER" => Some("s3".to_owned()),
        "ATTACHMENT_S3_ENDPOINT" => Some("http://localhost:9000".to_owned()),
        "ATTACHMENT_S3_BUCKET" => Some("refund-evidence".to_owned()),
        "ATTACHMENT_S3_ACCESS_KEY_ID" | "ATTACHMENT_S3_SECRET_ACCESS_KEY" => {
            Some("minioadmin".to_owned())
        }
        _ => None,
    })
    .unwrap();
    assert_eq!(
        dev_http.attachment_storage_provider,
        AttachmentStorageKind::S3
    );
    assert_eq!(dev_http.attachment_s3_region, "auto");

    let prod_http = AppConfig::from_lookup(|key| match key {
        "APP_ENV" => Some("production".to_owned()),
        "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
        "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
        "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
        "LLM_PROVIDER" => Some("openai".to_owned()),
        "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
        "ATTACHMENT_STORAGE_PROVIDER" => Some("s3".to_owned()),
        "ATTACHMENT_S3_ENDPOINT" => Some("http://s3.internal".to_owned()),
        "ATTACHMENT_S3_BUCKET" => Some("refund-evidence".to_owned()),
        "ATTACHMENT_S3_ACCESS_KEY_ID" => Some("ak".to_owned()),
        "ATTACHMENT_S3_SECRET_ACCESS_KEY" => Some("sk".to_owned()),
        "ALLOW_PROD_MOCKS" => Some("true".to_owned()),
        _ => None,
    });
    assert!(matches!(
        prod_http,
        Err(ConfigError::InsecureConfig {
            key: "ATTACHMENT_S3_ENDPOINT",
            ..
        })
    ));
}

#[test]
fn db_pool_config_defaults_and_custom_overrides() {
    let default_cfg = default_test_config();
    assert_eq!(default_cfg.db_pool, DatabasePoolConfig::default());

    let custom_cfg = AppConfig::from_lookup(|key| match key {
        "DB_MAX_CONNECTIONS" => Some("48".to_owned()),
        "DB_MIN_CONNECTIONS" => Some("6".to_owned()),
        "DB_SESSION_LOCK_MAX_CONNECTIONS" => Some("16".to_owned()),
        "SESSION_LOCK_TIMEOUT_MS" => Some("2500".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(custom_cfg.db_pool.max_connections, 48);
    assert_eq!(custom_cfg.db_pool.min_connections, 6);
    assert_eq!(custom_cfg.db_pool.session_lock_max_connections, 16);
    assert_eq!(custom_cfg.db_pool.session_lock_timeout_ms, 2_500);
}

#[test]
fn db_pool_config_rejects_invalid_bounds() {
    let cases = [
        ("DB_MAX_CONNECTIONS", "0"),
        ("DB_MIN_CONNECTIONS", "25"),
        ("DB_SESSION_LOCK_MAX_CONNECTIONS", "0"),
        ("SESSION_LOCK_TIMEOUT_MS", "50"),
    ];
    for (target_key, invalid_value) in cases {
        let err = AppConfig::from_lookup(|key| {
            if key == target_key {
                Some(invalid_value.to_owned())
            } else {
                None
            }
        });
        assert!(
            matches!(
                err,
                Err(ConfigError::InvalidValue { key, .. }) if key == target_key
            ),
            "expected InvalidValue for {target_key}={invalid_value}"
        );
    }
}

#[test]
fn worker_metrics_bind_addr_supports_default_custom_disabled_and_rejects_invalid() {
    let default_cfg = default_test_config();
    assert_eq!(
        default_cfg.worker_metrics_bind_addr.as_deref(),
        Some("127.0.0.1:9091")
    );

    let custom_cfg = AppConfig::from_lookup(|key| match key {
        "WORKER_METRICS_BIND_ADDR" => Some("0.0.0.0:9191".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(
        custom_cfg.worker_metrics_bind_addr.as_deref(),
        Some("0.0.0.0:9191")
    );

    for off in ["disabled", "NONE", " Off "] {
        let disabled_cfg = AppConfig::from_lookup(|key| match key {
            "WORKER_METRICS_BIND_ADDR" => Some(off.to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(disabled_cfg.worker_metrics_bind_addr, None);
    }

    let invalid = AppConfig::from_lookup(|key| match key {
        "WORKER_METRICS_BIND_ADDR" => Some("not-a-socket-addr".to_owned()),
        _ => None,
    });
    assert!(matches!(
        invalid,
        Err(ConfigError::InvalidValue {
            key: "WORKER_METRICS_BIND_ADDR",
            ..
        })
    ));
}

#[test]
fn metrics_bearer_token_validates_length_and_production_requirement() {
    let short_token = AppConfig::from_lookup(|key| match key {
        "METRICS_BEARER_TOKEN" => Some("too-short-token".to_owned()),
        _ => None,
    });
    assert!(matches!(
        short_token,
        Err(ConfigError::InsecureConfig {
            key: "METRICS_BEARER_TOKEN",
            ..
        })
    ));

    let prod_missing = AppConfig::from_lookup(|key| match key {
        "APP_ENV" => Some("production".to_owned()),
        "DATABASE_URL" => {
            Some("postgres://prod_user:strong-secret@db.internal:5432/refund_prod".to_owned())
        }
        "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
        "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
        "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
        "LLM_PROVIDER" => Some("openai".to_owned()),
        "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
        "AUDIT_HMAC_KEY" => Some("prod-audit-hmac-secret-key-at-least-32-bytes".to_owned()),
        "MFA_ENCRYPTION_KEY" => Some("prod-mfa-encryption-secret-key-at-least-32-bytes".to_owned()),
        "TEMPORAL_ENABLED" | "ENABLE_METRICS_ENDPOINT" => Some("true".to_owned()),
        _ => None,
    });
    assert!(matches!(
        prod_missing,
        Err(ConfigError::InsecureConfig {
            key: "METRICS_BEARER_TOKEN",
            ..
        })
    ));

    let prod_ok = AppConfig::from_lookup(|key| match key {
        "APP_ENV" => Some("production".to_owned()),
        "DATABASE_URL" => {
            Some("postgres://prod_user:strong-secret@db.internal:5432/refund_prod".to_owned())
        }
        "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
        "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
        "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
        "LLM_PROVIDER" => Some("openai".to_owned()),
        "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
        "AUDIT_HMAC_KEY" => Some("prod-audit-hmac-secret-key-at-least-32-bytes".to_owned()),
        "MFA_ENCRYPTION_KEY" => Some("prod-mfa-encryption-secret-key-at-least-32-bytes".to_owned()),
        "TEMPORAL_ENABLED" | "ENABLE_METRICS_ENDPOINT" => Some("true".to_owned()),
        "METRICS_BEARER_TOKEN" => {
            Some("metrics-scrape-token-that-is-over-32-bytes-long".to_owned())
        }
        _ => None,
    });
    assert!(prod_ok.is_ok());
}

#[test]
fn jwt_rotation_config_parses_and_validates_previous_secrets() {
    let valid = AppConfig::from_lookup(|key| match key {
        "JWT_KEY_ID" => Some("v2".to_owned()),
        "JWT_SECRET" => Some("prod-jwt-secret-v2-at-least-32-bytes-long".to_owned()),
        "JWT_PREVIOUS_SECRETS" => {
            Some("v1=prev-jwt-secret-v1-at-least-32-bytes-long, v0=prev-jwt-secret-v0-at-least-32-bytes-long".to_owned())
        }
        _ => None,
    })
    .unwrap();
    assert_eq!(valid.jwt_key_id, "v2");
    assert_eq!(valid.jwt_previous_secrets.len(), 2);
    assert_eq!(valid.jwt_previous_secrets[0].0, "v1");
    assert_eq!(valid.jwt_previous_secrets[1].0, "v0");

    let dup_kid = AppConfig::from_lookup(|key| match key {
        "JWT_KEY_ID" => Some("v2".to_owned()),
        "JWT_SECRET" => Some("prod-jwt-secret-v2-at-least-32-bytes-long".to_owned()),
        "JWT_PREVIOUS_SECRETS" => Some("v2=prev-jwt-secret-v1-at-least-32-bytes-long".to_owned()),
        _ => None,
    });
    assert!(matches!(
        dup_kid,
        Err(ConfigError::InvalidValue {
            key: "JWT_PREVIOUS_SECRETS",
            ..
        })
    ));

    let short_prev = AppConfig::from_lookup(|key| match key {
        "JWT_KEY_ID" => Some("v2".to_owned()),
        "JWT_SECRET" => Some("prod-jwt-secret-v2-at-least-32-bytes-long".to_owned()),
        "JWT_PREVIOUS_SECRETS" => Some("v1=too-short".to_owned()),
        _ => None,
    });
    assert!(matches!(
        short_prev,
        Err(ConfigError::InsecureConfig {
            key: "JWT_PREVIOUS_SECRETS",
            ..
        })
    ));

    let prod_default_prev = AppConfig::from_lookup(|key| match key {
        "APP_ENV" => Some("production".to_owned()),
        "JWT_KEY_ID" => Some("v2".to_owned()),
        "JWT_SECRET" => Some("prod-jwt-secret-v2-at-least-32-bytes-long".to_owned()),
        "JWT_PREVIOUS_SECRETS" => Some(format!("v1={DEV_JWT_DEFAULT}")),
        "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
        "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
        "LLM_PROVIDER" => Some("openai".to_owned()),
        "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
        "TEMPORAL_ENABLED" => Some("true".to_owned()),
        _ => None,
    });
    assert!(matches!(
        prod_default_prev,
        Err(ConfigError::InsecureConfig {
            key: "JWT_PREVIOUS_SECRETS",
            ..
        })
    ));
}

#[test]
fn log_file_config_defaults_and_parses_rotation_options() {
    let default_cfg = default_test_config();
    assert_eq!(default_cfg.log_file.dir, None);
    assert_eq!(default_cfg.log_file.rotation, LogRotation::Daily);
    assert_eq!(default_cfg.log_file.max_files, Some(DEFAULT_LOG_MAX_FILES));

    let custom_cfg = AppConfig::from_lookup(|key| match key {
        "LOG_DIR" => Some(" ./logs ".to_owned()),
        "LOG_ROTATION" => Some(" HOURLY ".to_owned()),
        "LOG_MAX_FILES" => Some("7".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(custom_cfg.log_file.dir.as_deref(), Some("./logs"));
    assert_eq!(custom_cfg.log_file.rotation, LogRotation::Hourly);
    assert_eq!(custom_cfg.log_file.max_files, Some(7));

    let unlimited_cfg = AppConfig::from_lookup(|key| match key {
        "LOG_ROTATION" => Some("never".to_owned()),
        "LOG_MAX_FILES" => Some("0".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(unlimited_cfg.log_file.rotation, LogRotation::Never);
    assert_eq!(unlimited_cfg.log_file.max_files, None);

    let minutely_cfg = AppConfig::from_lookup(|key| match key {
        "LOG_ROTATION" => Some("minutely".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(minutely_cfg.log_file.rotation, LogRotation::Minutely);

    let invalid_rotation = AppConfig::from_lookup(|key| match key {
        "LOG_ROTATION" => Some("weekly".to_owned()),
        _ => None,
    });
    assert!(matches!(
        invalid_rotation,
        Err(ConfigError::InvalidValue {
            key: "LOG_ROTATION",
            ..
        })
    ));

    let invalid_max_files = AppConfig::from_lookup(|key| match key {
        "LOG_MAX_FILES" => Some("abc".to_owned()),
        _ => None,
    });
    assert!(matches!(
        invalid_max_files,
        Err(ConfigError::InvalidValue {
            key: "LOG_MAX_FILES",
            ..
        })
    ));

    let mut invalid_cfg = default_test_config();
    invalid_cfg.log_file.max_files = Some(0);
    assert!(matches!(
        invalid_cfg.validate(),
        Err(ConfigError::InvalidValue {
            key: "LOG_MAX_FILES",
            ..
        })
    ));
}

#[test]
fn llm_call_timeout_secs_defaults_and_validates_bounds() {
    let default_cfg = default_test_config();
    assert_eq!(
        default_cfg.llm_call_timeout_secs,
        DEFAULT_LLM_CALL_TIMEOUT_SECS
    );

    let custom_cfg = AppConfig::from_lookup(|key| match key {
        "LLM_CALL_TIMEOUT_SECS" => Some("60".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(custom_cfg.llm_call_timeout_secs, 60);

    for bad in ["4", "301", "abc"] {
        let err = AppConfig::from_lookup(|key| match key {
            "LLM_CALL_TIMEOUT_SECS" => Some(bad.to_owned()),
            _ => None,
        });
        assert!(
            matches!(
                err,
                Err(ConfigError::InvalidValue {
                    key: "LLM_CALL_TIMEOUT_SECS",
                    ..
                })
            ),
            "expected InvalidValue for LLM_CALL_TIMEOUT_SECS={bad}, got {err:?}"
        );
    }
}

#[test]
fn llm_max_tokens_defaults_and_validates_bounds() {
    assert_eq!(default_test_config().llm_max_tokens, None);

    let disabled_cfg = AppConfig::from_lookup(|key| match key {
        "LLM_MAX_TOKENS" => Some("0".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(disabled_cfg.llm_max_tokens, None);

    let custom_cfg = AppConfig::from_lookup(|key| match key {
        "LLM_MAX_TOKENS" => Some("1024".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(custom_cfg.llm_max_tokens, Some(1024));

    for bad in ["127", "16385", "abc"] {
        let err = AppConfig::from_lookup(|key| match key {
            "LLM_MAX_TOKENS" => Some(bad.to_owned()),
            _ => None,
        });
        assert!(
            matches!(
                err,
                Err(ConfigError::InvalidValue {
                    key: "LLM_MAX_TOKENS",
                    ..
                })
            ),
            "expected InvalidValue for LLM_MAX_TOKENS={bad}, got {err:?}"
        );
    }
}

#[test]
fn llm_fallback_provider_validates_distinct_and_production_invariants() {
    assert_eq!(default_test_config().llm_fallback_provider, None);

    let valid_dev = AppConfig::from_lookup(|key| match key {
        "LLM_PROVIDER" => Some("openai".to_owned()),
        "LLM_FALLBACK_PROVIDER" => Some("gemini".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(
        valid_dev.llm_fallback_provider,
        Some(LlmProviderKind::Gemini)
    );

    let duplicate = AppConfig::from_lookup(|key| match key {
        "LLM_PROVIDER" | "LLM_FALLBACK_PROVIDER" => Some("openai".to_owned()),
        _ => None,
    });
    assert!(matches!(
        duplicate,
        Err(ConfigError::InvalidValue {
            key: "LLM_FALLBACK_PROVIDER",
            ..
        })
    ));

    let invalid = AppConfig::from_lookup(|key| match key {
        "LLM_FALLBACK_PROVIDER" => Some("unknown".to_owned()),
        _ => None,
    });
    assert!(matches!(
        invalid,
        Err(ConfigError::InvalidValue {
            key: "LLM_FALLBACK_PROVIDER",
            ..
        })
    ));

    let mut prod_cfg = default_test_config();
    prod_cfg.app_env = AppEnvironment::Production;
    prod_cfg.database_url =
        SecretString::from("postgres://prod_user:strong_prod_pw@db:5432/refund_prod".to_owned());
    prod_cfg.jwt_secret = SecretString::from("prod-strong-jwt-secret-key-with-more-than-32-bytes");
    prod_cfg.line_channel_secret = SecretString::from("real-line-channel-secret");
    prod_cfg.line_channel_access_token = SecretString::from("real-line-access-token");
    prod_cfg.enable_line_simulator = false;
    prod_cfg.temporal_enabled = true;
    prod_cfg.payment_gateway_provider = PaymentGatewayKind::Http;
    prod_cfg.payment_gateway_base_url = Some("https://psp.example.com".to_owned());
    prod_cfg.payment_gateway_api_key = Some(SecretString::from("sk-psp"));
    prod_cfg.metrics_bearer_token = Some(SecretString::from(
        "prod-metrics-bearer-token-at-least-32-bytes",
    ));
    prod_cfg.audit_hmac_key = Some(SecretString::from(
        "prod-audit-hmac-secret-key-at-least-32-bytes",
    ));
    prod_cfg.mfa.encryption_key = Some(SecretString::from(
        "prod-mfa-encryption-secret-key-at-least-32-bytes",
    ));
    prod_cfg.llm_provider = LlmProviderKind::OpenAi;
    prod_cfg.openai_api_key = Some(SecretString::from("sk-openai-prod"));
    prod_cfg.llm_fallback_provider = Some(LlmProviderKind::Mock);
    assert!(matches!(
        prod_cfg.validate(),
        Err(ConfigError::InsecureConfig {
            key: "LLM_FALLBACK_PROVIDER",
            ..
        })
    ));

    prod_cfg.llm_fallback_provider = Some(LlmProviderKind::Gemini);
    assert!(matches!(
        prod_cfg.validate(),
        Err(ConfigError::MissingEnv("GEMINI_API_KEY"))
    ));

    prod_cfg.gemini_api_key = Some(SecretString::from("gemini-prod-key"));
    assert!(prod_cfg.validate().is_ok());
}

#[test]
fn llm_context_window_bounds_default_and_validate() {
    let default_cfg = default_test_config();
    assert_eq!(
        default_cfg.llm_max_history_turns,
        DEFAULT_LLM_MAX_HISTORY_TURNS
    );
    assert_eq!(default_cfg.llm_max_turn_chars, DEFAULT_LLM_MAX_TURN_CHARS);

    let custom_cfg = AppConfig::from_lookup(|key| match key {
        "LLM_MAX_HISTORY_TURNS" => Some("6".to_owned()),
        "LLM_MAX_TURN_CHARS" => Some("800".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(custom_cfg.llm_max_history_turns, 6);
    assert_eq!(custom_cfg.llm_max_turn_chars, 800);

    for bad in ["0", "51", "abc"] {
        let err = AppConfig::from_lookup(|key| match key {
            "LLM_MAX_HISTORY_TURNS" => Some(bad.to_owned()),
            _ => None,
        });
        assert!(matches!(
            err,
            Err(ConfigError::InvalidValue {
                key: "LLM_MAX_HISTORY_TURNS",
                ..
            })
        ));
    }

    for bad in ["199", "10001", "abc"] {
        let err = AppConfig::from_lookup(|key| match key {
            "LLM_MAX_TURN_CHARS" => Some(bad.to_owned()),
            _ => None,
        });
        assert!(matches!(
            err,
            Err(ConfigError::InvalidValue {
                key: "LLM_MAX_TURN_CHARS",
                ..
            })
        ));
    }
}

#[test]
fn notification_outbox_config_defaults_parses_and_validates_bounds() {
    let default_cfg = default_test_config();
    assert!(default_cfg.notification_outbox.enabled);
    assert!(default_cfg.notification_outbox.api_relay_enabled);
    assert_eq!(default_cfg.notification_outbox.poll_interval_secs, 5);
    assert_eq!(default_cfg.notification_outbox.batch_size, 20);
    assert_eq!(default_cfg.notification_outbox.lease_secs, 60);
    assert_eq!(default_cfg.notification_outbox.base_backoff_secs, 30);
    assert_eq!(default_cfg.notification_outbox.max_backoff_secs, 1_800);
    assert_eq!(default_cfg.notification_outbox.max_attempts, 10);
    assert_eq!(default_cfg.notification_outbox.retention_days, 30);
    assert_eq!(
        default_cfg
            .notification_outbox
            .orphan_attachment_retention_days,
        7
    );

    let prod_cfg = production_test_config();
    assert!(!prod_cfg.notification_outbox.api_relay_enabled);

    let custom = AppConfig::from_lookup(|key| match key {
        "NOTIFICATION_OUTBOX_ENABLED" | "NOTIFICATION_OUTBOX_API_RELAY_ENABLED" => {
            Some("false".to_owned())
        }
        "NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS" => Some("15".to_owned()),
        "NOTIFICATION_OUTBOX_BATCH_SIZE" => Some("50".to_owned()),
        "NOTIFICATION_OUTBOX_LEASE_SECS" => Some("120".to_owned()),
        "NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS" => Some("10".to_owned()),
        "NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS" => Some("600".to_owned()),
        "NOTIFICATION_OUTBOX_MAX_ATTEMPTS" => Some("7".to_owned()),
        "NOTIFICATION_OUTBOX_RETENTION_DAYS" => Some("90".to_owned()),
        "ORPHAN_ATTACHMENT_RETENTION_DAYS" => Some("14".to_owned()),
        _ => None,
    })
    .unwrap();
    assert!(!custom.notification_outbox.enabled);
    assert!(!custom.notification_outbox.api_relay_enabled);
    assert_eq!(custom.notification_outbox.poll_interval_secs, 15);
    assert_eq!(custom.notification_outbox.batch_size, 50);
    assert_eq!(custom.notification_outbox.lease_secs, 120);
    assert_eq!(custom.notification_outbox.base_backoff_secs, 10);
    assert_eq!(custom.notification_outbox.max_backoff_secs, 600);
    assert_eq!(custom.notification_outbox.max_attempts, 7);
    assert_eq!(custom.notification_outbox.retention_days, 90);
    assert_eq!(
        custom.notification_outbox.orphan_attachment_retention_days,
        14
    );
}

#[test]
fn notification_outbox_config_rejects_out_of_range_values() {
    for (key, bad) in [
        ("NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS", "0"),
        ("NOTIFICATION_OUTBOX_BATCH_SIZE", "501"),
        ("NOTIFICATION_OUTBOX_LEASE_SECS", "29"),
        ("NOTIFICATION_OUTBOX_MAX_ATTEMPTS", "0"),
        ("NOTIFICATION_OUTBOX_RETENTION_DAYS", "0"),
        ("ORPHAN_ATTACHMENT_RETENTION_DAYS", "366"),
    ] {
        assert!(
            matches!(
                AppConfig::from_lookup(|k| (k == key).then(|| bad.to_owned())),
                Err(ConfigError::InvalidValue { key: k, .. }) if k == key
            ),
            "expected InvalidValue for {key}={bad}"
        );
    }
    assert!(matches!(
        AppConfig::from_lookup(|k| match k {
            "NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS" => Some("60".to_owned()),
            "NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS" => Some("30".to_owned()),
            _ => None,
        }),
        Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS",
            ..
        })
    ));
}

#[test]
fn run_migrations_on_startup_defaults_true_and_parses_false() {
    assert!(default_test_config().run_migrations_on_startup);
    let disabled = AppConfig::from_lookup(|key| match key {
        "RUN_MIGRATIONS_ON_STARTUP" => Some("false".to_owned()),
        _ => None,
    })
    .unwrap();
    assert!(!disabled.run_migrations_on_startup);
}

#[test]
fn workflow_timings_defaults_parses_and_validates_bounds() {
    let default_cfg = default_test_config();
    assert_eq!(
        default_cfg.workflow_timings.clarification_timeout_secs,
        86_400
    );
    assert_eq!(default_cfg.workflow_timings.approval_sla_secs, 14_400);
    assert_eq!(
        default_cfg.workflow_timings.escalated_approval_timeout_secs,
        86_400
    );
    assert_eq!(default_cfg.workflow_timings.reconcile_backoff_secs, 5);
    assert_eq!(default_cfg.workflow_timings.max_clarification_turns, 5);
    assert_eq!(default_cfg.workflow_timings.max_request_info_rounds, 5);
    assert_eq!(default_cfg.workflow_timings.max_payment_attempts, 3);

    let custom = AppConfig::from_lookup(|key| match key {
        "WORKFLOW_CLARIFICATION_TIMEOUT_SECS" => Some("3600".to_owned()),
        "WORKFLOW_APPROVAL_SLA_SECS" => Some("1800".to_owned()),
        "WORKFLOW_ESCALATED_APPROVAL_TIMEOUT_SECS" => Some("7200".to_owned()),
        "WORKFLOW_RECONCILE_BACKOFF_SECS" => Some("15".to_owned()),
        "WORKFLOW_MAX_CLARIFICATION_TURNS" => Some("8".to_owned()),
        "WORKFLOW_MAX_REQUEST_INFO_ROUNDS" => Some("3".to_owned()),
        "WORKFLOW_MAX_PAYMENT_ATTEMPTS" => Some("4".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(custom.workflow_timings.clarification_timeout_secs, 3_600);
    assert_eq!(custom.workflow_timings.approval_sla_secs, 1_800);
    assert_eq!(
        custom.workflow_timings.escalated_approval_timeout_secs,
        7_200
    );
    assert_eq!(custom.workflow_timings.reconcile_backoff_secs, 15);
    assert_eq!(custom.workflow_timings.max_clarification_turns, 8);
    assert_eq!(custom.workflow_timings.max_request_info_rounds, 3);
    assert_eq!(custom.workflow_timings.max_payment_attempts, 4);

    for (key, bad) in [
        ("WORKFLOW_CLARIFICATION_TIMEOUT_SECS", "0"),
        ("WORKFLOW_APPROVAL_SLA_SECS", "604801"),
        ("WORKFLOW_ESCALATED_APPROVAL_TIMEOUT_SECS", "0"),
        ("WORKFLOW_RECONCILE_BACKOFF_SECS", "3601"),
        ("WORKFLOW_MAX_CLARIFICATION_TURNS", "51"),
        ("WORKFLOW_MAX_REQUEST_INFO_ROUNDS", "0"),
        ("WORKFLOW_MAX_PAYMENT_ATTEMPTS", "11"),
    ] {
        let err = AppConfig::from_lookup(|k| (k == key).then(|| bad.to_owned()));
        assert!(
            matches!(err, Err(ConfigError::InvalidValue { key: k, .. }) if k == key),
            "expected InvalidValue for {key}={bad}, got {err:?}"
        );
    }
}

#[test]
fn audit_monitor_config_defaults_overrides_and_validation() {
    let defaults = default_test_config().audit_monitor;
    assert!(defaults.enabled);
    assert_eq!(defaults.interval_secs, DEFAULT_AUDIT_MONITOR_INTERVAL_SECS);
    assert_eq!(
        defaults.max_entries_per_tick,
        DEFAULT_AUDIT_MONITOR_MAX_ENTRIES_PER_TICK
    );

    let custom = AppConfig::from_lookup(|key| match key {
        "AUDIT_MONITOR_ENABLED" => Some("false".to_owned()),
        "AUDIT_MONITOR_INTERVAL_SECS" => Some("60".to_owned()),
        "AUDIT_MONITOR_MAX_ENTRIES_PER_TICK" => Some("500".to_owned()),
        _ => None,
    })
    .unwrap();
    assert!(!custom.audit_monitor.enabled);
    assert_eq!(custom.audit_monitor.interval_secs, 60);
    assert_eq!(custom.audit_monitor.max_entries_per_tick, 500);

    for (key, bad) in [
        ("AUDIT_MONITOR_INTERVAL_SECS", "5"),
        ("AUDIT_MONITOR_INTERVAL_SECS", "86401"),
        ("AUDIT_MONITOR_MAX_ENTRIES_PER_TICK", "50"),
        ("AUDIT_MONITOR_MAX_ENTRIES_PER_TICK", "100001"),
    ] {
        let err = AppConfig::from_lookup(|k| (k == key).then(|| bad.to_owned()));
        assert!(
            matches!(err, Err(ConfigError::InvalidValue { key: k, .. }) if k == key),
            "expected InvalidValue for {key}={bad}, got {err:?}"
        );
    }
}

#[test]
fn otel_config_defaults_overrides_and_validation() {
    let defaults = default_test_config().otel;
    assert_eq!(defaults.otlp_endpoint, None);
    assert_eq!(defaults.service_name, None);
    assert!((defaults.sample_ratio - 1.0).abs() < f64::EPSILON);

    let custom = AppConfig::from_lookup(|key| match key {
        "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("https://otel.example.com/v1/traces".to_owned()),
        "OTEL_SERVICE_NAME" => Some("refund-custom".to_owned()),
        "OTEL_TRACE_SAMPLE_RATIO" => Some("0.25".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(
        custom.otel.otlp_endpoint.as_deref(),
        Some("https://otel.example.com/v1/traces")
    );
    assert_eq!(custom.otel.service_name.as_deref(), Some("refund-custom"));
    assert!((custom.otel.sample_ratio - 0.25).abs() < f64::EPSILON);

    for (key, bad) in [
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "grpc://localhost:4317"),
        ("OTEL_TRACE_SAMPLE_RATIO", "-0.1"),
        ("OTEL_TRACE_SAMPLE_RATIO", "1.5"),
        ("OTEL_TRACE_SAMPLE_RATIO", "NaN"),
        ("OTEL_TRACE_SAMPLE_RATIO", "not-a-float"),
    ] {
        let err = AppConfig::from_lookup(|k| (k == key).then(|| bad.to_owned()));
        assert!(
            matches!(err, Err(ConfigError::InvalidValue { key: k, .. }) if k == key),
            "expected InvalidValue for {key}={bad}, got {err:?}"
        );
    }
}

#[test]
fn production_config_rejects_default_db_non_loopback_worker_metrics_and_http_sidrune() {
    let mut cfg = production_test_config();
    cfg.metrics_bearer_token = Some(SecretString::from(
        "prod-metrics-bearer-token-at-least-32-bytes",
    ));
    assert!(cfg.validate().is_ok());

    let mut default_db = cfg.clone();
    default_db.database_url = SecretString::from(
        "postgres://refund_agent:refund_agent_dev@localhost:5432/refund_agent".to_owned(),
    );
    assert!(matches!(
        default_db.validate(),
        Err(ConfigError::InsecureConfig {
            key: "DATABASE_URL",
            ..
        })
    ));

    let mut open_worker_metrics = cfg.clone();
    open_worker_metrics.operational_endpoints.metrics = false;
    open_worker_metrics.worker_metrics_bind_addr = Some("0.0.0.0:9091".to_owned());
    open_worker_metrics.metrics_bearer_token = None;
    assert!(matches!(
        open_worker_metrics.validate(),
        Err(ConfigError::InsecureConfig {
            key: "METRICS_BEARER_TOKEN",
            ..
        })
    ));

    let mut bad_sidrune = cfg.clone();
    bad_sidrune.llm_provider = LlmProviderKind::Sidrune;
    bad_sidrune.sidrune_api_key = Some(SecretString::from("sk-sidrune"));
    bad_sidrune.sidrune_base_url = "http://insecure.example.com/v1".to_owned();
    assert!(matches!(
        bad_sidrune.validate(),
        Err(ConfigError::InsecureConfig {
            key: "SIDRUNE_BASE_URL",
            ..
        })
    ));

    let mut bad_bind = cfg;
    bad_bind.api_bind_addr = "not-a-socket".to_owned();
    assert!(matches!(
        bad_bind.validate(),
        Err(ConfigError::InvalidValue {
            key: "API_BIND_ADDR",
            ..
        })
    ));
}

#[test]
fn mfa_config_validates_key_length_and_falls_back_to_jwt_secret() {
    use secrecy::ExposeSecret;

    let cfg = AppConfig::from_lookup(|key| match key {
        "REQUIRE_MFA_FOR_PRIVILEGED_ROLES" => Some("true".to_owned()),
        _ => None,
    })
    .unwrap();
    assert!(cfg.mfa.require_for_privileged_roles);
    assert_eq!(
        cfg.effective_mfa_encryption_key().expose_secret(),
        cfg.jwt_secret.expose_secret()
    );

    let short_key = AppConfig::from_lookup(|key| match key {
        "MFA_ENCRYPTION_KEY" => Some("too-short".to_owned()),
        _ => None,
    });
    assert!(matches!(
        short_key,
        Err(ConfigError::InsecureConfig {
            key: "MFA_ENCRYPTION_KEY",
            ..
        })
    ));

    let dedicated = AppConfig::from_lookup(|key| match key {
        "MFA_KEY_ID" => Some("mfa-v2".to_owned()),
        "MFA_ENCRYPTION_KEY" => Some("dedicated-mfa-encryption-key-32-bytes-minimum".to_owned()),
        "MFA_PREVIOUS_ENCRYPTION_KEYS" => {
            Some("mfa-v1=previous-mfa-encryption-key-32-bytes-min".to_owned())
        }
        _ => None,
    })
    .unwrap();
    assert_eq!(dedicated.mfa.key_id, "mfa-v2");
    assert_eq!(
        dedicated.effective_mfa_encryption_key().expose_secret(),
        "dedicated-mfa-encryption-key-32-bytes-minimum"
    );
    assert_eq!(dedicated.mfa.previous_encryption_keys.len(), 1);
    assert_eq!(dedicated.mfa.previous_encryption_keys[0].0, "mfa-v1");

    let dup_kid = AppConfig::from_lookup(|key| match key {
        "MFA_KEY_ID" => Some("mfa-v2".to_owned()),
        "MFA_ENCRYPTION_KEY" => Some("dedicated-mfa-encryption-key-32-bytes-minimum".to_owned()),
        "MFA_PREVIOUS_ENCRYPTION_KEYS" => {
            Some("mfa-v2=previous-mfa-encryption-key-32-bytes-min".to_owned())
        }
        _ => None,
    });
    assert!(matches!(
        dup_kid,
        Err(ConfigError::InvalidValue {
            key: "MFA_PREVIOUS_ENCRYPTION_KEYS",
            ..
        })
    ));

    let bad_kid = AppConfig::from_lookup(|key| match key {
        "MFA_KEY_ID" => Some("bad:kid".to_owned()),
        _ => None,
    });
    assert!(matches!(
        bad_kid,
        Err(ConfigError::InvalidValue {
            key: "MFA_KEY_ID",
            ..
        })
    ));
}

#[test]
fn s3_attachment_storage_validation_rejects_endpoint_path_query_and_bucket_slash() {
    let base_lookup = |overrides: &[(&str, &str)]| {
        AppConfig::from_lookup(|key| {
            if let Some((_, val)) = overrides.iter().find(|(k, _)| *k == key) {
                return Some((*val).to_owned());
            }
            match key {
                "ATTACHMENT_STORAGE_PROVIDER" => Some("s3".to_owned()),
                "ATTACHMENT_S3_ENDPOINT" => Some("https://s3.example.com".to_owned()),
                "ATTACHMENT_S3_BUCKET" => Some("refund-attachments".to_owned()),
                "ATTACHMENT_S3_REGION" => Some("us-east-1".to_owned()),
                "ATTACHMENT_S3_ACCESS_KEY_ID" => Some("AKIAEXAMPLEKEY".to_owned()),
                "ATTACHMENT_S3_SECRET_ACCESS_KEY" => Some("secret-example-key".to_owned()),
                _ => None,
            }
        })
    };

    assert!(base_lookup(&[]).is_ok());

    for bad_endpoint in [
        "https://s3.example.com/custom-path",
        "https://s3.example.com?foo=bar",
        "https://s3.example.com#frag",
    ] {
        let err = base_lookup(&[("ATTACHMENT_S3_ENDPOINT", bad_endpoint)]);
        assert!(
            matches!(
                err,
                Err(ConfigError::InvalidValue {
                    key: "ATTACHMENT_S3_ENDPOINT",
                    ..
                })
            ),
            "expected InvalidValue for endpoint {bad_endpoint}, got {err:?}"
        );
    }

    let bad_bucket = base_lookup(&[("ATTACHMENT_S3_BUCKET", "team/refund-attachments")]);
    assert!(matches!(
        bad_bucket,
        Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_BUCKET",
            ..
        })
    ));
}
