//! Additive per-site limits. Existing sites start without URL rules.
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(
            "ALTER TABLE challenge_settings ADD COLUMN url_cc_rules jsonb NOT NULL DEFAULT '[]'::jsonb
             CHECK (jsonb_typeof(url_cc_rules)='array' AND jsonb_array_length(url_cc_rules)<=32),
             ADD COLUMN adaptive_enforce_extra_signals boolean NOT NULL DEFAULT false"
        ).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE challenge_settings DROP COLUMN url_cc_rules, DROP COLUMN adaptive_enforce_extra_signals",
            )
            .await?;
        Ok(())
    }
}
