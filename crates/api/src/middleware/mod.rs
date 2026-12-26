//! HTTP middleware & Axum extractors for trace correlation, security headers, JWT `AuthN`, and RBAC.

mod auth;
mod client_ip;
mod http;

pub use auth::{AuthenticatedOperator, AuthenticatedUser, require_role};
pub use client_ip::{ClientIp, extract_client_ip};
pub use http::{TraceId, record_http_metrics, request_timeout, trace_and_security_headers};
