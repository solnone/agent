//! Order lifecycle status, balance checks, and order-number extraction.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::DomainError,
    money::{Currency, Money},
};

/// Lifecycle state of an e-commerce order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OrderStatus {
    PendingPayment,
    Paid,
    Shipping,
    Shipped,
    Delivered,
    PartiallyRefunded,
    Refunded,
    Cancelled,
}

impl_str_enum!(OrderStatus, "order status", {
    PendingPayment => "PENDING_PAYMENT",
    Paid => "PAID",
    Shipping => "SHIPPING",
    Shipped => "SHIPPED",
    Delivered => "DELIVERED",
    PartiallyRefunded => "PARTIALLY_REFUNDED",
    Refunded => "REFUNDED",
    Cancelled => "CANCELLED",
});

impl OrderStatus {
    /// Returns `true` if the order status allows initiating or applying a refund.
    pub const fn is_refundable(self) -> bool {
        !matches!(
            self,
            Self::PendingPayment | Self::Cancelled | Self::Refunded
        )
    }
}

/// Customer order record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    pub id: Uuid,
    pub order_no: String,
    pub customer_line_id: String,
    pub amount: Money,
    pub refunded: Money,
    pub status: OrderStatus,
    pub shipped_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Order {
    /// Computes remaining refundable balance (`amount - refunded`).
    pub fn remaining_refundable(&self) -> Result<Money, DomainError> {
        self.amount.checked_sub(self.refunded)
    }

    /// Currency of this order.
    pub const fn currency(&self) -> Currency {
        self.amount.currency()
    }

    /// Validates a refund against both settled amounts and other outstanding reservations.
    pub fn ensure_refund_capacity(
        &self,
        refund_amount: Money,
        reserved_minor: i64,
    ) -> Result<(), DomainError> {
        if reserved_minor < 0 {
            return Err(DomainError::InvalidMoney(
                "reserved refund amount must not be negative".to_owned(),
            ));
        }
        self.apply_refund(refund_amount)?;
        let available = self
            .remaining_refundable()?
            .minor()
            .saturating_sub(reserved_minor);
        if refund_amount.minor() > available {
            return Err(DomainError::Conflict(
                "insufficient refundable balance after outstanding refund reservations".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates and computes `(new_refunded, next_status)` when applying `refund_amount`.
    pub fn apply_refund(&self, refund_amount: Money) -> Result<(Money, OrderStatus), DomainError> {
        if refund_amount.is_zero() {
            return Err(DomainError::InvalidMoney(
                "refund amount must be greater than zero".to_owned(),
            ));
        }

        if !self.status.is_refundable() {
            return Err(DomainError::Conflict(format!(
                "order status '{}' is not eligible for refund",
                self.status
            )));
        }

        if refund_amount.currency() != self.currency() {
            return Err(DomainError::InvalidMoney(format!(
                "currency mismatch: {} vs {}",
                refund_amount.currency(),
                self.currency()
            )));
        }

        let remaining = self.remaining_refundable()?;
        if refund_amount.minor() > remaining.minor() {
            return Err(DomainError::Conflict(format!(
                "refund amount {refund_amount} exceeds remaining refundable {remaining}"
            )));
        }

        let new_refunded = self.refunded.checked_add(refund_amount)?;
        let next_status = if new_refunded.minor() == self.amount.minor() {
            OrderStatus::Refunded
        } else {
            OrderStatus::PartiallyRefunded
        };

        Ok((new_refunded, next_status))
    }
}

const ORDER_NO_PREFIX: &str = "ORD-";
const MIN_ORDER_NO_LEN: usize = 8;
const MAX_ORDER_NO_LEN: usize = 64;

/// Extracts the first canonical `ORD-...` order number from free-form text.
///
/// Enforces a left ASCII word boundary (rejecting false prefixes such as `RECORD-2026-001`
/// while preserving adjacent CJK text such as `訂單ORD-2026-002`), trims trailing hyphens,
/// requires length in `[8, 64]`, and requires at least one ASCII digit after `ORD-`.
pub fn extract_order_no(text: &str) -> Option<String> {
    let upper = text.to_ascii_uppercase();
    let mut cursor = 0;

    while let Some(rel) = upper[cursor..].find(ORDER_NO_PREFIX) {
        let idx = cursor + rel;
        cursor = idx + ORDER_NO_PREFIX.len();

        if idx > 0 && upper.as_bytes()[idx - 1].is_ascii_alphanumeric() {
            continue;
        }

        let end_rel = upper[idx..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        let token = upper[idx..idx + end_rel].trim_end_matches('-');

        if token.len() >= MIN_ORDER_NO_LEN
            && token.len() <= MAX_ORDER_NO_LEN
            && token[ORDER_NO_PREFIX.len()..]
                .bytes()
                .any(|b| b.is_ascii_digit())
        {
            return Some(token.to_owned());
        }
    }

    None
}
