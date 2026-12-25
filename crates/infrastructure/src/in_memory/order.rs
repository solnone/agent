//! In-memory `OrderRepository`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{DomainError, Money, Order, OrderRepository, OrderStatus};
use uuid::Uuid;

use super::lock_err;

/// In-memory `OrderRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryOrderRepository {
    pub(super) orders: Arc<Mutex<HashMap<Uuid, Order>>>,
}

impl InMemoryOrderRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl OrderRepository for InMemoryOrderRepository {
    async fn find_by_id(&self, id: Uuid) -> Result<Option<Order>, DomainError> {
        let guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn find_by_order_no(&self, order_no: &str) -> Result<Option<Order>, DomainError> {
        let guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.values().find(|o| o.order_no == order_no).cloned())
    }

    async fn find_by_order_no_for_customer(
        &self,
        order_no: &str,
        customer_line_id: &str,
    ) -> Result<Option<Order>, DomainError> {
        let guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .find(|o| o.order_no == order_no && o.customer_line_id == customer_line_id)
            .cloned())
    }

    async fn list_by_customer(&self, customer_line_id: &str) -> Result<Vec<Order>, DomainError> {
        let guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        let mut out: Vec<Order> = guard
            .values()
            .filter(|o| o.customer_line_id == customer_line_id)
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        Ok(out)
    }

    async fn list_by_customer_paginated(
        &self,
        customer_line_id: &str,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<Order>, DomainError> {
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        let take = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        let all = self.list_by_customer(customer_line_id).await?;
        Ok(all.into_iter().skip(skip).take(take).collect())
    }

    async fn create(
        &self,
        order_no: &str,
        customer_line_id: &str,
        amount: Money,
        status: OrderStatus,
        shipped_at: Option<DateTime<Utc>>,
    ) -> Result<Order, DomainError> {
        let mut guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        if guard.values().any(|o| o.order_no == order_no) {
            return Err(DomainError::Conflict(format!(
                "order '{order_no}' already exists"
            )));
        }
        let now = Utc::now();
        let order = Order {
            id: Uuid::now_v7(),
            order_no: order_no.to_owned(),
            customer_line_id: customer_line_id.to_owned(),
            amount,
            refunded: Money::zero(amount.currency()),
            status,
            shipped_at,
            created_at: now,
            updated_at: now,
        };
        guard.insert(order.id, order.clone());
        Ok(order)
    }

    async fn apply_refund_locked(
        &self,
        order_id: Uuid,
        refund_amount: Money,
    ) -> Result<Order, DomainError> {
        let mut guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        let order = guard
            .get_mut(&order_id)
            .ok_or_else(|| DomainError::NotFound(format!("order {order_id} not found")))?;
        let (new_refunded, next_status) = order.apply_refund(refund_amount)?;
        order.refunded = new_refunded;
        order.status = next_status;
        order.updated_at = Utc::now();
        Ok(order.clone())
    }
}
