//! Idempotent development & course-demo data seeder.

use chrono::{Duration, Utc};
use domain::{
    Currency, DomainError, Money, OrderRepository, OrderStatus, UserRepository, UserRole,
};
use secrecy::SecretString;

use crate::auth::PasswordService;

/// Idempotently populates demo operators and sample orders for local development and tests.
pub async fn seed_demo_data(
    users: &dyn UserRepository,
    orders: &dyn OrderRepository,
) -> Result<(), DomainError> {
    seed_demo_users(users).await?;
    seed_demo_orders(orders).await
}

async fn seed_demo_users(users: &dyn UserRepository) -> Result<(), DomainError> {
    let demo_users = [
        (
            "reviewer@example.com",
            "Reviewer123!",
            UserRole::RefundReviewer,
        ),
        (
            "finance@example.com",
            "Finance123!",
            UserRole::FinanceApprover,
        ),
        ("auditor@example.com", "Auditor123!", UserRole::Auditor),
        ("admin@example.com", "Admin123!", UserRole::Admin),
        (
            "service@internal.local",
            "Service123!",
            UserRole::ServiceAccount,
        ),
    ];

    for (email, password, role) in demo_users {
        if users.find_by_email(email).await?.is_none() {
            let hash = PasswordService::hash_password(&SecretString::from(password))?;
            match users.create(email, &hash, role).await {
                Ok(_) | Err(DomainError::Conflict(_)) => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

async fn seed_demo_orders(orders: &dyn OrderRepository) -> Result<(), DomainError> {
    let now = Utc::now();
    let demo_orders = [
        (
            "ORD-2026-001",
            "U-DEMO-CUSTOMER",
            3_500_i64,
            OrderStatus::Shipping,
            Some(now),
        ),
        (
            "ORD-2026-002",
            "U-DEMO-CUSTOMER",
            1_200_i64,
            OrderStatus::Paid,
            None,
        ),
        (
            "ORD-2026-003",
            "U-DEMO-CUSTOMER",
            25_000_i64,
            OrderStatus::Delivered,
            Some(now - Duration::days(2)),
        ),
    ];

    for (order_no, customer_line_id, minor, status, shipped_at) in demo_orders {
        if orders.find_by_order_no(order_no).await?.is_none() {
            match orders
                .create(
                    order_no,
                    customer_line_id,
                    Money::new(minor, Currency::Twd)?,
                    status,
                    shipped_at,
                )
                .await
            {
                Ok(_) | Err(DomainError::Conflict(_)) => {}
                Err(err) => return Err(err),
            }
        }
    }

    Ok(())
}
