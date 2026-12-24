//! `SeaORM`-backed `PostgreSQL` transactional notification outbox repository.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use domain::{
    DomainError, NewNotificationOutbox, NotificationChannel, NotificationEventKind,
    NotificationListFilter, NotificationOutboxEntry, NotificationOutboxRepository,
    NotificationStatus, NotificationStatusCounts,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    DbBackend, EntityTrait, FromQueryResult, QueryFilter, QueryOrder, QuerySelect, Set, Statement,
    TransactionTrait,
};
use uuid::Uuid;

use crate::entities::notification_outbox;

const INSERT_OUTBOX_IDEMPOTENT_SQL: &str = "\
INSERT INTO notification_outbox (
    id, dedupe_key, case_id, workflow_id, trace_id, channel, event_kind,
    recipient_id, message, status, attempt_count, max_attempts,
    next_attempt_at, locked_until, locked_by, last_error, delivered_via,
    sent_at, created_at, updated_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7,
    $8, $9, $10, 0, $11,
    $12, NULL, NULL, NULL, NULL,
    NULL, $13, $13
)
ON CONFLICT (dedupe_key) DO NOTHING";

const CLAIM_DUE_BATCH_SQL: &str = "\
UPDATE notification_outbox AS n
SET status = 'PROCESSING',
    locked_by = $1,
    locked_until = $2,
    updated_at = $3
FROM (
    SELECT id
    FROM notification_outbox
    WHERE (status = 'PENDING' AND next_attempt_at <= $3)
       OR (status = 'PROCESSING' AND locked_until <= $3)
    ORDER BY next_attempt_at ASC, created_at ASC, id ASC
    LIMIT $4
    FOR UPDATE SKIP LOCKED
) AS due
WHERE n.id = due.id
RETURNING n.*";

const CLAIM_BY_ID_IMMEDIATE_SQL: &str = "\
UPDATE notification_outbox
SET status = 'PROCESSING',
    locked_by = $2,
    locked_until = $3,
    updated_at = $4,
    message = CASE
        WHEN $5::text IS NOT NULL AND attempt_count = 0 THEN $5
        ELSE message
    END
WHERE id = $1
  AND (
      status = 'PENDING'
      OR (status = 'PROCESSING' AND locked_until <= $4)
  )
RETURNING *";

const MARK_SENT_FENCED_SQL: &str = "\
UPDATE notification_outbox
SET status = 'SENT',
    attempt_count = attempt_count + 1,
    delivered_via = $3,
    sent_at = $4,
    locked_until = NULL,
    locked_by = NULL,
    last_error = NULL,
    updated_at = $4
WHERE id = $1
  AND status = 'PROCESSING'
  AND locked_by = $2
RETURNING *";

const MARK_ATTEMPT_FAILED_FENCED_SQL: &str = "\
UPDATE notification_outbox
SET attempt_count = attempt_count + 1,
    status = CASE
        WHEN $5 OR (attempt_count + 1) >= max_attempts THEN 'DEAD_LETTER'
        ELSE 'PENDING'
    END,
    next_attempt_at = $4,
    last_error = $3,
    locked_until = NULL,
    locked_by = NULL,
    updated_at = $6
WHERE id = $1
  AND status = 'PROCESSING'
  AND locked_by = $2
RETURNING *";

/// `SeaORM`-backed PostgreSQL repository implementing [`NotificationOutboxRepository`].
#[derive(Clone)]
pub struct PgNotificationOutboxRepository {
    db: DatabaseConnection,
}

impl PgNotificationOutboxRepository {
    /// Creates a new PostgreSQL notification outbox repository.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

/// Inserts a notification outbox row inside an existing PostgreSQL transaction without
/// aborting the transaction on `dedupe_key` conflicts (`ON CONFLICT DO NOTHING`).
pub(crate) async fn enqueue_outbox_in_tx(
    db_tx: &DatabaseTransaction,
    input: NewNotificationOutbox,
) -> Result<(NotificationOutboxEntry, bool), DomainError> {
    let now = Utc::now().fixed_offset();
    let id = Uuid::now_v7();
    let max_attempts = input.max_attempts.max(1);
    let exec_res = db_tx
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            INSERT_OUTBOX_IDEMPOTENT_SQL,
            [
                id.into(),
                input.dedupe_key.clone().into(),
                input.case_id.into(),
                input.workflow_id.into(),
                input.trace_id.into(),
                input.channel.as_str().into(),
                input.event_kind.as_str().into(),
                input.recipient_id.into(),
                input.message.into(),
                NotificationStatus::Pending.as_str().into(),
                max_attempts.into(),
                input.next_attempt_at.fixed_offset().into(),
                now.into(),
            ],
        ))
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("notification outbox enqueue failed: {err}"))
        })?;

    let inserted = exec_res.rows_affected() > 0;
    let model = notification_outbox::Entity::find()
        .filter(notification_outbox::Column::DedupeKey.eq(&input.dedupe_key))
        .one(db_tx)
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("notification outbox lookup failed: {err}"))
        })?
        .ok_or_else(|| {
            DomainError::Infrastructure(format!(
                "notification outbox row disappeared for dedupe_key '{}'",
                input.dedupe_key
            ))
        })?;

    Ok((model_to_domain(model)?, inserted))
}

/// Loads an existing outbox entry by `dedupe_key` within an active transaction.
pub(crate) async fn find_outbox_by_dedupe_in_tx(
    db_tx: &DatabaseTransaction,
    dedupe_key: &str,
) -> Result<Option<NotificationOutboxEntry>, DomainError> {
    let row = notification_outbox::Entity::find()
        .filter(notification_outbox::Column::DedupeKey.eq(dedupe_key))
        .one(db_tx)
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("notification outbox lookup failed: {err}"))
        })?;
    row.map(model_to_domain).transpose()
}

#[derive(Debug, FromQueryResult)]
struct StatusCountRow {
    status: String,
    cnt: i64,
}

#[async_trait]
impl NotificationOutboxRepository for PgNotificationOutboxRepository {
    async fn enqueue_idempotent(
        &self,
        input: NewNotificationOutbox,
    ) -> Result<(NotificationOutboxEntry, bool), DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("notification outbox tx begin failed: {err}"))
        })?;
        let outcome = enqueue_outbox_in_tx(&tx, input).await?;
        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("notification outbox tx commit failed: {err}"))
        })?;
        Ok(outcome)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        let row = notification_outbox::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("notification outbox find_by_id failed: {err}"))
            })?;
        row.map(model_to_domain).transpose()
    }

    async fn find_by_dedupe_key(
        &self,
        dedupe_key: &str,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        let row = notification_outbox::Entity::find()
            .filter(notification_outbox::Column::DedupeKey.eq(dedupe_key))
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!(
                    "notification outbox find_by_dedupe_key failed: {err}"
                ))
            })?;
        row.map(model_to_domain).transpose()
    }

    async fn list_filtered(
        &self,
        filter: NotificationListFilter,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError> {
        let mut query = notification_outbox::Entity::find();
        if let Some(status) = filter.status {
            query = query.filter(notification_outbox::Column::Status.eq(status.as_str()));
        }
        if let Some(case_id) = filter.case_id {
            query = query.filter(notification_outbox::Column::CaseId.eq(case_id));
        }
        if let Some(recipient_id) = filter.recipient_id.as_deref() {
            let trimmed = recipient_id.trim();
            if !trimmed.is_empty() {
                query = query.filter(notification_outbox::Column::RecipientId.eq(trimmed));
            }
        }
        let limit = filter.limit.clamp(1, 500);
        let rows = query
            .order_by_desc(notification_outbox::Column::CreatedAt)
            .order_by_desc(notification_outbox::Column::Id)
            .limit(limit)
            .offset(filter.offset)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("notification outbox list failed: {err}"))
            })?;
        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_by_case(
        &self,
        case_id: Uuid,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError> {
        let rows = notification_outbox::Entity::find()
            .filter(notification_outbox::Column::CaseId.eq(case_id))
            .order_by_desc(notification_outbox::Column::CreatedAt)
            .order_by_desc(notification_outbox::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!(
                    "notification outbox list_by_case failed: {err}"
                ))
            })?;
        rows.into_iter().map(model_to_domain).collect()
    }

    async fn claim_due_batch(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_secs: i64,
        batch_size: u64,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError> {
        let locked_until = (now + Duration::seconds(lease_secs.max(1))).fixed_offset();
        let now_fixed = now.fixed_offset();
        let limit = i64::try_from(batch_size.clamp(1, 500)).unwrap_or(500);

        let rows = notification_outbox::Model::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            CLAIM_DUE_BATCH_SQL,
            [
                worker_id.into(),
                locked_until.into(),
                now_fixed.into(),
                limit.into(),
            ],
        ))
        .all(&self.db)
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!(
                "notification outbox claim_due_batch failed: {err}"
            ))
        })?;
        rows.into_iter().map(model_to_domain).collect()
    }

    async fn claim_by_id_for_immediate_delivery(
        &self,
        id: Uuid,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_secs: i64,
        updated_message: Option<&str>,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        let locked_until = (now + Duration::seconds(lease_secs.max(1))).fixed_offset();
        let now_fixed = now.fixed_offset();

        let row = notification_outbox::Model::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            CLAIM_BY_ID_IMMEDIATE_SQL,
            [
                id.into(),
                worker_id.into(),
                locked_until.into(),
                now_fixed.into(),
                updated_message.map(str::to_owned).into(),
            ],
        ))
        .one(&self.db)
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("notification outbox claim_by_id failed: {err}"))
        })?;
        row.map(model_to_domain).transpose()
    }

    async fn mark_sent(
        &self,
        id: Uuid,
        worker_id: &str,
        delivered_via: &str,
        sent_at: DateTime<Utc>,
    ) -> Result<NotificationOutboxEntry, DomainError> {
        let row = notification_outbox::Model::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            MARK_SENT_FENCED_SQL,
            [
                id.into(),
                worker_id.into(),
                delivered_via.into(),
                sent_at.fixed_offset().into(),
            ],
        ))
        .one(&self.db)
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("notification outbox mark_sent failed: {err}"))
        })?
        .ok_or_else(|| {
            DomainError::Conflict(format!(
                "notification outbox {id} lease lost or not processing for worker '{worker_id}'"
            ))
        })?;
        model_to_domain(row)
    }

    async fn mark_attempt_failed(
        &self,
        id: Uuid,
        worker_id: &str,
        error_message: &str,
        next_attempt_at: DateTime<Utc>,
        permanent: bool,
        failed_at: DateTime<Utc>,
    ) -> Result<NotificationOutboxEntry, DomainError> {
        let row = notification_outbox::Model::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            MARK_ATTEMPT_FAILED_FENCED_SQL,
            [
                id.into(),
                worker_id.into(),
                error_message.into(),
                next_attempt_at.fixed_offset().into(),
                permanent.into(),
                failed_at.fixed_offset().into(),
            ],
        ))
        .one(&self.db)
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!(
                "notification outbox mark_attempt_failed failed: {err}"
            ))
        })?
        .ok_or_else(|| {
            DomainError::Conflict(format!(
                "notification outbox {id} lease lost or not processing for worker '{worker_id}'"
            ))
        })?;
        model_to_domain(row)
    }

    async fn requeue_for_retry(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
        extra_attempts: i32,
    ) -> Result<NotificationOutboxEntry, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("notification requeue tx begin failed: {err}"))
        })?;

        let model = notification_outbox::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("notification requeue lock failed: {err}"))
            })?
            .ok_or_else(|| DomainError::NotFound(format!("notification {id} not found")))?;

        let current = model_to_domain(model)?;
        if current.status == NotificationStatus::Sent {
            return Err(DomainError::Conflict(format!(
                "notification {id} has already been delivered"
            )));
        }
        if current.status == NotificationStatus::Processing
            && current.locked_until.is_some_and(|until| until > now)
        {
            return Err(DomainError::Conflict(format!(
                "notification {id} is currently being delivered by another worker"
            )));
        }

        let new_max = current
            .max_attempts
            .max(current.attempt_count.saturating_add(extra_attempts.max(1)));
        let now_fixed = now.fixed_offset();
        let active = notification_outbox::ActiveModel {
            id: Set(current.id),
            status: Set(NotificationStatus::Pending.as_str().to_owned()),
            max_attempts: Set(new_max),
            next_attempt_at: Set(now_fixed),
            locked_until: Set(None),
            locked_by: Set(None),
            last_error: Set(None),
            updated_at: Set(now_fixed),
            ..Default::default()
        };
        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("notification requeue update failed: {err}"))
        })?;
        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("notification requeue commit failed: {err}"))
        })?;
        model_to_domain(updated)
    }

    async fn count_by_status(&self) -> Result<NotificationStatusCounts, DomainError> {
        let rows = StatusCountRow::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT status, COUNT(*)::bigint AS cnt FROM notification_outbox GROUP BY status",
            [],
        ))
        .all(&self.db)
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!(
                "notification outbox count_by_status failed: {err}"
            ))
        })?;

        let mut counts = NotificationStatusCounts::default();
        for row in rows {
            let n = u64::try_from(row.cnt.max(0)).unwrap_or(0);
            match NotificationStatus::from_str(&row.status) {
                Ok(NotificationStatus::Pending) => counts.pending = n,
                Ok(NotificationStatus::Processing) => counts.processing = n,
                Ok(NotificationStatus::Sent) => counts.sent = n,
                Ok(NotificationStatus::DeadLetter) => counts.dead_letter = n,
                Err(_) => {}
            }
        }
        Ok(counts)
    }

    async fn purge_terminal_before(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError> {
        let limit = i64::try_from(batch_limit.max(1)).unwrap_or(i64::MAX);
        let res = self
            .db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "DELETE FROM notification_outbox \
                 WHERE id IN ( \
                     SELECT id FROM notification_outbox \
                     WHERE status IN ('SENT', 'DEAD_LETTER') AND updated_at <= $1 \
                     ORDER BY updated_at ASC \
                     LIMIT $2 \
                 )",
                [cutoff.fixed_offset().into(), limit.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!(
                    "notification outbox purge_terminal_before failed: {err}"
                ))
            })?;
        Ok(res.rows_affected())
    }
}

pub(crate) fn model_to_domain(
    model: notification_outbox::Model,
) -> Result<NotificationOutboxEntry, DomainError> {
    Ok(NotificationOutboxEntry {
        id: model.id,
        dedupe_key: model.dedupe_key,
        case_id: model.case_id,
        workflow_id: model.workflow_id,
        trace_id: model.trace_id,
        channel: NotificationChannel::from_str(&model.channel)?,
        event_kind: NotificationEventKind::from_str(&model.event_kind)?,
        recipient_id: model.recipient_id,
        message: model.message,
        status: NotificationStatus::from_str(&model.status)?,
        attempt_count: model.attempt_count,
        max_attempts: model.max_attempts,
        next_attempt_at: model.next_attempt_at.with_timezone(&Utc),
        locked_until: model.locked_until.map(|t| t.with_timezone(&Utc)),
        locked_by: model.locked_by,
        last_error: model.last_error,
        delivered_via: model.delivered_via,
        sent_at: model.sent_at.map(|t| t.with_timezone(&Utc)),
        created_at: model.created_at.with_timezone(&Utc),
        updated_at: model.updated_at.with_timezone(&Utc),
    })
}
