//! `approval_tasks` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "approval_tasks",
    comment = "Human approval tasks required for high-risk or manual-review refund cases"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Primary UUID identifier"
    )]
    pub id: Uuid,
    #[sea_orm(comment = "Referenced refund_cases.id")]
    pub case_id: Uuid,
    #[sea_orm(comment = "Minimum user role required to decide this task")]
    pub required_role: String,
    #[sea_orm(
        comment = "Approval task status (PENDING|APPROVED|REJECTED|INFO_REQUESTED|ESCALATED)"
    )]
    pub status: String,
    #[sea_orm(comment = "User ID of the approver who made the decision")]
    pub decided_by: Option<Uuid>,
    #[sea_orm(comment = "Recorded approval decision")]
    pub decision: Option<String>,
    #[sea_orm(
        column_type = "Text",
        nullable,
        comment = "Optional rationale or note from the approver"
    )]
    pub decision_note: Option<String>,
    #[sea_orm(comment = "Timestamp when the decision was recorded (UTC)")]
    pub decided_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(comment = "SLA deadline for completing the approval (UTC)")]
    pub sla_due_at: DateTimeWithTimeZone,
    #[sea_orm(comment = "Record creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
