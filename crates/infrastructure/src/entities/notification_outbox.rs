//! `notification_outbox` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "notification_outbox",
    comment = "Transactional outbox for reliable asynchronous customer notification delivery"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Primary UUID identifier"
    )]
    pub id: Uuid,
    #[sea_orm(
        unique,
        comment = "Idempotent deduplication key per notification event"
    )]
    pub dedupe_key: String,
    #[sea_orm(comment = "Linked refund case UUID, if applicable")]
    pub case_id: Option<Uuid>,
    #[sea_orm(comment = "Associated Temporal workflow execution ID")]
    pub workflow_id: Option<String>,
    #[sea_orm(comment = "Distributed trace correlation ID")]
    pub trace_id: String,
    #[sea_orm(comment = "Delivery channel (e.g. LINE)")]
    pub channel: String,
    #[sea_orm(comment = "Business event kind represented by this notification")]
    pub event_kind: String,
    #[sea_orm(comment = "Recipient channel identifier (e.g. LINE user ID)")]
    pub recipient_id: String,
    #[sea_orm(comment = "Notification message body text")]
    pub message: String,
    #[sea_orm(comment = "Delivery lifecycle status (PENDING, PROCESSING, SENT, DEAD_LETTER)")]
    pub status: String,
    #[sea_orm(comment = "Total number of delivery attempts made")]
    pub attempt_count: i32,
    #[sea_orm(comment = "Maximum delivery attempts before dead-lettering")]
    pub max_attempts: i32,
    #[sea_orm(comment = "Earliest timestamp when the next delivery attempt may run (UTC)")]
    pub next_attempt_at: DateTimeWithTimeZone,
    #[sea_orm(comment = "Active worker lease expiration timestamp (UTC)")]
    pub locked_until: Option<DateTimeWithTimeZone>,
    #[sea_orm(comment = "Identifier of the worker currently leasing this entry")]
    pub locked_by: Option<String>,
    #[sea_orm(comment = "Last sanitized failure error message")]
    pub last_error: Option<String>,
    #[sea_orm(comment = "Successful delivery transport (e.g. LINE_REPLY, LINE_PUSH)")]
    pub delivered_via: Option<String>,
    #[sea_orm(comment = "Timestamp when the notification was delivered (UTC)")]
    pub sent_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(comment = "Record creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(comment = "Last modification timestamp (UTC)")]
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
