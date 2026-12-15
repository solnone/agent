//! `audit_logs` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "audit_logs")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub trace_id: String,
    pub workflow_id: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub actor_type: String,
    pub actor_id: String,
    pub action: String,
    #[sea_orm(column_type = "JsonBinary")]
    pub payload_json: Json,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
