//! A vendor range list used for proxy trust or bot verification should not
//! simultaneously exclude the whole network from geo and basic auth.
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            ALTER TABLE ip_groups ADD COLUMN apply_access boolean NOT NULL DEFAULT true;
            UPDATE ip_groups SET apply_access=false
            WHERE subscription_kind='builtin' AND action='allow' AND is_global AND id IN (
              '9e770000-0000-4000-8000-000000000001',
              '9e770000-0000-4000-8000-000000000002',
              '9e770000-0000-4000-8000-000000000003'
            );
        "#).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE ip_groups DROP COLUMN apply_access",
            )
            .await?;
        Ok(())
    }
}
