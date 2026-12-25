//! Router-level contract tests verifying AuthN/RBAC, Maker-Checker, LINE HMAC + dedup,
//! multi-layer idempotency, timeout reconciliation, `OpenAPI`, and `/ops` dashboard.

mod approvals;
mod auth_users;
mod mfa;
mod notifications;
mod ops_observability;
mod orders_cases;
mod refunds_manual;
mod support;
mod webhooks_attachments;
