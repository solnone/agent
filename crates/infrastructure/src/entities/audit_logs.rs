//! `audit_logs` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "audit_logs",
    comment = "Append-only hash-chained audit trail for domain and workflow events"
)]
pub struct Model {
    #[sea_orm(primary_key, comment = "Monotonic bigserial primary key")]
    pub id: i64,
    #[sea_orm(comment = "Audit hash-chain shard identifier (0 when unsharded)")]
    pub shard_id: i16,
    #[sea_orm(comment = "Distributed trace identifier")]
    pub trace_id: String,
    #[sea_orm(comment = "Associated workflow execution ID, if applicable")]
    pub workflow_id: Option<String>,
    #[sea_orm(comment = "Target entity kind (e.g. refund_case, approval_task)")]
    pub entity_type: String,
    #[sea_orm(comment = "Target entity identifier")]
    pub entity_id: String,
    #[sea_orm(comment = "Actor category (CUSTOMER|LLM_AGENT|WORKFLOW|SYSTEM|HUMAN)")]
    pub actor_type: String,
    #[sea_orm(comment = "Identifier of the actor performing the action")]
    pub actor_id: String,
    #[sea_orm(comment = "Audited action name")]
    pub action: String,
    #[sea_orm(
        column_type = "JsonBinary",
        comment = "Structured event payload in JSONB format"
    )]
    pub payload_json: Json,
    #[sea_orm(comment = "SHA-256 hash of the preceding audit log entry")]
    pub prev_hash: String,
    #[sea_orm(comment = "SHA-256 hash of this entry chained with prev_hash")]
    pub entry_hash: String,
    #[sea_orm(comment = "Event creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
