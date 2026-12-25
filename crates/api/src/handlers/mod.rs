//! HTTP handler modules grouped by bounded responsibility.

pub mod approvals;
pub mod auth;
pub mod cases_audit;
pub(crate) mod common;
pub mod health;
pub mod manual_review;
pub mod mfa;
pub mod notifications;
pub mod ops;
pub mod orders;
pub mod refunds;
pub mod users;
pub mod webhooks;
