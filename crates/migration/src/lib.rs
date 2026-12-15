//! Database schema migrations powered by `SeaORM` 2.0.

pub use sea_orm_migration::MigratorTrait;
use sea_orm_migration::prelude::*;

mod m20261215_000001_create_core_tables;

/// Workspace migration registry.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![Box::new(m20261215_000001_create_core_tables::Migration)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrator_registers_core_migration() {
        assert_eq!(Migrator::migrations().len(), 1);
    }
}
