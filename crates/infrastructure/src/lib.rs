//! Infrastructure layer: `SeaORM` repositories, idempotency store,
//! tamper-evident audit log, auth/JWT, LINE Messaging API adapter, and payment gateway.

pub mod config;
pub mod telemetry;

pub use config::{AppConfig, ConfigError, LlmProviderKind, LogFormat};
pub use telemetry::init_tracing;
