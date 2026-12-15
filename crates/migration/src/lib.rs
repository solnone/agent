//! Database schema migrations powered by `SeaORM` 2.0.

use sea_orm_migration::prelude::*;

/// Workspace migration registry.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrator_initializes_cleanly() {
        assert!(Migrator::migrations().is_empty());
    }
}
