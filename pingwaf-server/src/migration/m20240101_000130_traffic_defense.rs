//! Additive and opt-in. The old js_detection column defaulted to true while
//! the switch was a placeholder. Leave it intact for rollback, and never
//! start challenging existing browsers as a side effect of an upgrade.
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            CREATE TABLE rule_subscriptions (
              id uuid PRIMARY KEY,
              site_id uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
              name text NOT NULL,
              kind text NOT NULL CHECK (kind IN ('json','crs')),
              source_url text,
              mode text NOT NULL DEFAULT 'monitor' CHECK (mode IN ('off','monitor','block')),
              auto_update boolean NOT NULL DEFAULT true,
              interval_minutes integer NOT NULL DEFAULT 1440 CHECK(interval_minutes BETWEEN 60 AND 10080),
              rules jsonb NOT NULL DEFAULT '[]',
              version text,
              checksum text,
              last_checked_at timestamptz,
              last_synced_at timestamptz,
              last_error text,
              updated_at timestamptz NOT NULL DEFAULT now(),
              CHECK ((kind = 'crs') = (source_url IS NULL)),
              UNIQUE(site_id,name)
            );
            CREATE UNIQUE INDEX rule_subscriptions_crs ON rule_subscriptions(site_id) WHERE kind='crs';
            CREATE INDEX rule_subscriptions_due ON rule_subscriptions(last_checked_at) WHERE auto_update;
            -- Log rows can predate IP validation. PostgreSQL 14/15 lack
            -- pg_input_is_valid, so an invalid legacy value must map to NULL.
            CREATE FUNCTION pingwaf_log_ip(value text) RETURNS inet
              LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
            BEGIN RETURN value::inet;
            EXCEPTION WHEN invalid_text_representation THEN RETURN NULL;
            END $$;
            ALTER TABLE challenge_settings
              ADD COLUMN adaptive_enabled boolean NOT NULL DEFAULT false,
              ADD COLUMN adaptive_min_rps integer NOT NULL DEFAULT 30 CHECK (adaptive_min_rps BETWEEN 1 AND 10000000),
              ADD COLUMN adaptive_latency_ms integer NOT NULL DEFAULT 800 CHECK (adaptive_latency_ms BETWEEN 20 AND 60000),
              ADD COLUMN adaptive_error_percent integer NOT NULL DEFAULT 15 CHECK (adaptive_error_percent BETWEEN 1 AND 100);
            ALTER TABLE bot_protection
              ADD COLUMN js_detection_active boolean NOT NULL DEFAULT false,
              ADD COLUMN automation_exceptions jsonb NOT NULL DEFAULT '[]',
              ADD COLUMN blocked_tls_fingerprints text[] NOT NULL DEFAULT '{}';
        "#).await?;
        Ok(())
    }
    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            DROP TABLE IF EXISTS rule_subscriptions;
            DROP FUNCTION IF EXISTS pingwaf_log_ip(text);
            ALTER TABLE challenge_settings
              DROP COLUMN adaptive_enabled, DROP COLUMN adaptive_min_rps,
              DROP COLUMN adaptive_latency_ms, DROP COLUMN adaptive_error_percent;
            ALTER TABLE bot_protection DROP COLUMN js_detection_active,
              DROP COLUMN automation_exceptions, DROP COLUMN blocked_tls_fingerprints;
        "#).await?;
        Ok(())
    }
}
