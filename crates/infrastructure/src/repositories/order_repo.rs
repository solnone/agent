//! `PostgreSQL` repository for orders, including `SELECT ... FOR UPDATE` row-locked refunds.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{Currency, DomainError, Money, Order, OrderRepository, OrderStatus};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

use crate::{entities::orders, repositories::map_insert_err};

/// `SeaORM`-backed `OrderRepository`.
#[derive(Clone)]
pub struct PgOrderRepository {
    db: DatabaseConnection,
}

impl PgOrderRepository {
    /// Creates a new `PgOrderRepository`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl OrderRepository for PgOrderRepository {
    async fn find_by_id(&self, id: Uuid) -> Result<Option<Order>, DomainError> {
        let row = orders::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("order query failed: {err}")))?;

        row.map(model_to_domain).transpose()
    }

    async fn find_by_order_no(&self, order_no: &str) -> Result<Option<Order>, DomainError> {
        let row = orders::Entity::find()
            .filter(orders::Column::OrderNo.eq(order_no))
            .one(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("order query failed: {err}")))?;

        row.map(model_to_domain).transpose()
    }

    async fn find_by_order_no_for_customer(
        &self,
        order_no: &str,
        customer_line_id: &str,
    ) -> Result<Option<Order>, DomainError> {
        let row = orders::Entity::find()
            .filter(orders::Column::OrderNo.eq(order_no))
            .filter(orders::Column::CustomerLineId.eq(customer_line_id))
            .one(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("order query failed: {err}")))?;

        row.map(model_to_domain).transpose()
    }

    async fn list_by_customer(&self, customer_line_id: &str) -> Result<Vec<Order>, DomainError> {
        let rows = orders::Entity::find()
            .filter(orders::Column::CustomerLineId.eq(customer_line_id))
            .order_by_desc(orders::Column::CreatedAt)
            .order_by_desc(orders::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("order list failed: {err}")))?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_by_customer_paginated(
        &self,
        customer_line_id: &str,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<Order>, DomainError> {
        let rows = orders::Entity::find()
            .filter(orders::Column::CustomerLineId.eq(customer_line_id))
            .order_by_desc(orders::Column::CreatedAt)
            .order_by_desc(orders::Column::Id)
            .limit(limit.max(1))
            .offset(offset)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("order paginated list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn create(
        &self,
        order_no: &str,
        customer_line_id: &str,
        amount: Money,
        status: OrderStatus,
        shipped_at: Option<DateTime<Utc>>,
    ) -> Result<Order, DomainError> {
        let now = Utc::now().fixed_offset();
        let active = orders::ActiveModel {
            id: Set(Uuid::now_v7()),
            order_no: Set(order_no.to_owned()),
            customer_line_id: Set(customer_line_id.to_owned()),
            amount_minor: Set(amount.minor()),
            currency: Set(amount.currency().as_str().to_owned()),
            status: Set(status.as_str().to_owned()),
            refunded_minor: Set(0),
            shipped_at: Set(shipped_at.map(|dt| dt.fixed_offset())),
            created_at: Set(now),
            updated_at: Set(now),
        };

        let inserted = active
            .insert(&self.db)
            .await
            .map_err(|err| map_insert_err("failed to create order", &err))?;

        model_to_domain(inserted)
    }

    async fn apply_refund_locked(
        &self,
        order_id: Uuid,
        refund_amount: Money,
    ) -> Result<Order, DomainError> {
        let tx =
            self.db.begin().await.map_err(|err| {
                DomainError::Infrastructure(format!("order tx begin failed: {err}"))
            })?;

        let row = orders::Entity::find_by_id(order_id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("order lock query failed: {err}")))?
            .ok_or_else(|| DomainError::NotFound(format!("order {order_id} not found")))?;

        let domain_order = model_to_domain(row)?;
        let (new_refunded, next_status) = domain_order.apply_refund(refund_amount)?;

        let active = orders::ActiveModel {
            id: Set(order_id),
            refunded_minor: Set(new_refunded.minor()),
            status: Set(next_status.as_str().to_owned()),
            updated_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        };

        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("order refund update failed: {err}"))
        })?;

        tx.commit()
            .await
            .map_err(|err| DomainError::Infrastructure(format!("order tx commit failed: {err}")))?;

        model_to_domain(updated)
    }
}

pub(crate) fn model_to_domain(m: orders::Model) -> Result<Order, DomainError> {
    let currency = Currency::from_str(&m.currency)?;
    Ok(Order {
        id: m.id,
        order_no: m.order_no,
        customer_line_id: m.customer_line_id,
        amount: Money::new(m.amount_minor, currency)?,
        refunded: Money::new(m.refunded_minor, currency)?,
        status: OrderStatus::from_str(&m.status)?,
        shipped_at: m.shipped_at.map(|dt| dt.with_timezone(&Utc)),
        created_at: m.created_at.with_timezone(&Utc),
        updated_at: m.updated_at.with_timezone(&Utc),
    })
}
