//! Schema smoke test: run every migration, then read every model.
//!
//! A migration and the model it backs are written by hand, in different files,
//! and nothing in the unit suite executes SQL. 0.33.0 shipped with a model that
//! selected `agents.tunnel_listener_error` while its migration never created the
//! column: every query touching the table failed, the console answered 500 and
//! no agent could register. This test is the missing gate — it runs the real
//! migrator against a real PostgreSQL, then issues one query per entity, so a
//! column the migrations never created fails loudly and names the table.
//!
//! It is `#[ignore]`d because it needs a database. Run it against a *throwaway*
//! one (the migrator writes to it):
//!
//! ```text
//! PINGWAF_TEST_DB_URL=postgres://pingwaf:pingwaf@127.0.0.1:5432/pingwaf_schema \
//!   cargo test -p pingwaf-server --test schema_matches_models -- --ignored --nocapture
//! ```
//!
//! `scripts/tunnel-smoke.sh` runs it as part of its setup.

use pingwaf_server::migration::Migrator;
use sea_orm::{Database, EntityTrait, QuerySelect};
use sea_orm_migration::MigratorTrait;

/// Reads one row from every entity: any column the migrations did not create
/// makes the query fail at prepare time.
macro_rules! probe {
    ($db:expr, $($entity:path),+ $(,)?) => {
        $(
            if let Err(err) = <$entity>::find().limit(1).all($db).await {
                panic!(
                    "{} does not match the migrated schema: {err}",
                    stringify!($entity)
                );
            }
        )+
    };
}

async fn connected() -> sea_orm::DatabaseConnection {
    let url = std::env::var("PINGWAF_TEST_DB_URL")
        .expect("set PINGWAF_TEST_DB_URL to a throwaway PostgreSQL database");
    let db = Database::connect(&url)
        .await
        .expect("connect to PINGWAF_TEST_DB_URL");
    Migrator::up(&db, None).await.expect("run the migrations");
    db
}

#[tokio::test]
#[ignore = "needs PINGWAF_TEST_DB_URL pointing at a throwaway PostgreSQL"]
async fn every_model_matches_the_migrated_schema() {
    // One test, not two: a second test would run the migrator concurrently
    // against the same empty database and collide on `seaql_migrations`.
    let db = connected().await;

    verify_response_rate_migration(&db).await;
    verify_ip_group_key_migration(&db).await;
    verify_traffic_defense_upgrade(&db).await;

    probe!(
        &db,
        pingwaf_server::models::agent_blocked_ip::Entity,
        pingwaf_server::models::agent_metric::Entity,
        pingwaf_server::models::agent::Entity,
        pingwaf_server::models::ai_conversation::Entity,
        pingwaf_server::models::ai_message::Entity,
        pingwaf_server::models::ai_setting::Entity,
        pingwaf_server::models::site_ai_bot_policies::Entity,
        pingwaf_server::models::site_ai_crawl_settings::Entity,
        pingwaf_server::models::api_protection_setting::Entity,
        pingwaf_server::models::control_plane_access_log::Entity,
        pingwaf_server::models::site_certificates::Entity,
        pingwaf_server::models::config_backup_target::Entity,
        pingwaf_server::models::config_backup::Entity,
        pingwaf_server::models::config_version::Entity,
        pingwaf_server::models::control_plane_boot::Entity,
        pingwaf_server::models::control_plane_stop::Entity,
        pingwaf_server::models::control_plane_certificate::Entity,
        pingwaf_server::models::host_sample::Entity,
        pingwaf_server::models::instance_setting::Entity,
        pingwaf_server::models::login_history::Entity,
        pingwaf_server::models::mtls_ca::Entity,
        pingwaf_server::models::mtls_client_certificate::Entity,
        pingwaf_server::models::notification_channel::Entity,
        pingwaf_server::models::notification_event::Entity,
        pingwaf_server::models::oidc_provider::Entity,
        pingwaf_server::models::passkey_credential::Entity,
        pingwaf_server::models::passkey_state::Entity,
        pingwaf_server::models::refresh_token::Entity,
        pingwaf_server::models::cache_rules::Entity,
        pingwaf_server::models::ip_groups::Entity,
        pingwaf_server::models::rate_limit_rules::Entity,
        pingwaf_server::models::rule_groups::Entity,
        pingwaf_server::models::rule_subscriptions::Entity,
        pingwaf_server::models::bot_protection::Entity,
        pingwaf_server::models::challenge_settings::Entity,
        pingwaf_server::models::rule::Entity,
        pingwaf_server::models::access_log::Entity,
        pingwaf_server::models::security_event::Entity,
        pingwaf_server::models::site_visitor::Entity,
        pingwaf_server::models::site_routes::Entity,
        pingwaf_server::models::site_ssl::Entity,
        pingwaf_server::models::site_upstream_pools::Entity,
        pingwaf_server::models::site_upstreams::Entity,
        pingwaf_server::models::site::Entity,
        pingwaf_server::models::tunnel_connector::Entity,
        pingwaf_server::models::tunnel_session::Entity,
        pingwaf_server::models::tunnel_setting::Entity,
        pingwaf_server::models::api_key::Entity,
        pingwaf_server::models::user::Entity,
        pingwaf_server::models::visitor_auth_state::Entity,
        pingwaf_server::models::visitor_passkey_state::Entity,
        pingwaf_server::models::visitor_passkey::Entity,
        pingwaf_server::models::visitor_site_grant::Entity,
    );

    // The specific regression 0.33.0 shipped: a model column no migration
    // created. Asserted by name so the failure says which column and why.
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    let row = db
        .query_one(Statement::from_string(
            DatabaseBackend::Postgres,
            "SELECT column_name FROM information_schema.columns \
             WHERE table_name = 'agents' AND column_name = 'tunnel_listener_error'"
                .to_string(),
        ))
        .await
        .expect("read information_schema");
    assert!(
        row.is_some(),
        "agents.tunnel_listener_error is missing: the 0.33.0 regression \
         (a model column no migration creates) has come back"
    );
}

/// Execute migration 111 against an isolated temporary table,
/// using the actual migration implementation.
async fn verify_response_rate_migration(db: &sea_orm::DatabaseConnection) {
    use sea_orm::{
        ConnectionTrait, DatabaseBackend, Statement, TransactionTrait,
    };
    use sea_orm_migration::SchemaManager;

    let migrations = Migrator::migrations();

    let migration = migrations
        .iter()
        .find(|m| m.name().contains("000112_rate_limit_response_counting"))
        .expect("response counting migration is registered");

    let txn = db.begin().await.unwrap();

    txn.execute_unprepared(
        "CREATE TEMP TABLE rate_limit_rules (
            id integer PRIMARY KEY,
            name text NOT NULL,
            enabled boolean NOT NULL DEFAULT TRUE
        ) ON COMMIT DROP",
    )
    .await
    .unwrap();

    txn.execute_unprepared(
        "INSERT INTO rate_limit_rules (id, name, enabled)
         VALUES
            (1, 'existing-enabled-request', TRUE),
            (2, 'existing-disabled-request', FALSE)",
    )
    .await
    .unwrap();

    let manager = SchemaManager::new(&txn);

    // Apply the real migration.
    migration.up(&manager).await.unwrap();

    let rows = txn
        .query_all(Statement::from_string(
            DatabaseBackend::Postgres,
            "SELECT id, counting_mode,
                response_status_codes::text AS statuses,
                enabled
         FROM rate_limit_rules
         ORDER BY id"
                .to_string(),
        ))
        .await
        .unwrap();

    assert_eq!(rows.len(), 2);

    for row in &rows {
        let mode: String = row.try_get("", "counting_mode").unwrap();

        let statuses: String = row.try_get("", "statuses").unwrap();

        assert_eq!(mode, "request");
        assert_eq!(statuses, "[]");
    }

    assert!(rows[0].try_get::<bool>("", "enabled").unwrap());
    assert!(!rows[1].try_get::<bool>("", "enabled").unwrap());

    println!("Migration 111 preserves existing request rules");

    // Insert response rules and an unknown counting mode.
    txn.execute_unprepared(
        "INSERT INTO rate_limit_rules
            (id, name, enabled,
             counting_mode, response_status_codes)
         VALUES
            (3, 'enabled-response', TRUE,
                'response', '[404]'),
            (4, 'disabled-response', FALSE,
                'response', '[403,404]'),
            (5, 'unknown-mode', TRUE,
                'unknown', '[]')",
    )
    .await
    .unwrap();

    // Execute the actual rollback migration.
    migration.down(&manager).await.unwrap();

    let rows = txn
        .query_all(Statement::from_string(
            DatabaseBackend::Postgres,
            "SELECT id, enabled
         FROM rate_limit_rules
         ORDER BY id"
                .to_string(),
        ))
        .await
        .unwrap();

    assert_eq!(rows.len(), 5);

    let expected = [(1, true), (2, false), (3, false), (4, false), (5, false)];

    for (row, (expected_id, expected_enabled)) in rows.iter().zip(expected) {
        let id: i32 = row.try_get("", "id").unwrap();

        let enabled: bool = row.try_get("", "enabled").unwrap();

        assert_eq!(id, expected_id);
        assert_eq!(
            enabled, expected_enabled,
            "unexpected enabled state after rollback for rule {id}"
        );
    }

    println!("Migration 111 rollback safely disables response rules");

    // Verify that the migration can be reapplied.
    migration.up(&manager).await.unwrap();

    let rows = txn
        .query_all(Statement::from_string(
            DatabaseBackend::Postgres,
            "SELECT id, enabled, counting_mode
         FROM rate_limit_rules
         ORDER BY id"
                .to_string(),
        ))
        .await
        .unwrap();

    for row in &rows {
        assert_eq!(
            row.try_get::<String>("", "counting_mode").unwrap(),
            "request"
        );
    }

    for (row, (_, expected_enabled)) in rows.iter().zip(expected) {
        assert_eq!(
            row.try_get::<bool>("", "enabled").unwrap(),
            expected_enabled
        );
    }

    println!("Migration 111 reapplies without reactivating response rules");

    txn.rollback().await.unwrap();
}

/// Exercise backfill and the constraints on a pre-migration IP groups table.
async fn verify_ip_group_key_migration(db: &sea_orm::DatabaseConnection) {
    use sea_orm::{
        ConnectionTrait, DatabaseBackend, Statement, TransactionTrait,
    };
    use sea_orm_migration::SchemaManager;

    let migrations = Migrator::migrations();
    let migration = migrations
        .iter()
        .find(|m| m.name().ends_with("000114_ip_group_key"))
        .expect("IP group key migration is registered");
    let txn = db.begin().await.unwrap();
    // Keep the migration's real index name isolated from the migrated schema.
    txn.execute_unprepared(
        "CREATE TEMP TABLE ip_groups (id uuid PRIMARY KEY, name text NOT NULL) ON COMMIT DROP;
         INSERT INTO ip_groups VALUES
           ('12345678-1111-4000-8000-000000000001', '  Trusted --- Networks  '),
           ('12345678-2222-4000-8000-000000000002', 'Trusted Networks'),
           ('12345678-3333-4000-8000-000000000003', '東京')",
    )
    .await
    .unwrap();
    migration.up(&SchemaManager::new(&txn)).await.unwrap();

    let keys = txn
        .query_all(Statement::from_string(
            DatabaseBackend::Postgres,
            "SELECT group_key FROM ip_groups ORDER BY id".to_string(),
        ))
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.try_get::<String>("", "group_key").unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        keys,
        [
            "trusted_networks-123456781111",
            "trusted_networks-123456782222",
            "ip_group-123456783333",
        ]
    );

    // A savepoint lets each failing statement be checked independently.
    let savepoint = txn.begin().await.unwrap();
    let err = savepoint.execute_unprepared(
        "UPDATE ip_groups SET group_key = NULL WHERE name = 'Trusted Networks'",
    ).await.unwrap_err();
    assert!(err.to_string().contains("null value"));
    savepoint.rollback().await.unwrap();

    let savepoint = txn.begin().await.unwrap();
    let err = savepoint
        .execute_unprepared(
            "UPDATE ip_groups SET group_key = 'trusted_networks-123456781111'
         WHERE name = 'Trusted Networks'",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    ));
    savepoint.rollback().await.unwrap();

    txn.rollback().await.unwrap();
}
/// Check both directions without touching the actual site's rows. The
/// migration creates a helper function, so use a transaction-local schema
/// rather than relying on PostgreSQL's pg_temp search_path for functions.
async fn verify_traffic_defense_upgrade(db: &sea_orm::DatabaseConnection) {
    use sea_orm::{
        ConnectionTrait, DatabaseBackend, Statement, TransactionTrait,
    };
    use sea_orm_migration::SchemaManager;
    let txn = db.begin().await.unwrap();
    txn.execute_unprepared(r#"
        CREATE SCHEMA pwaf_upgrade_fixture;
        SET LOCAL search_path TO pwaf_upgrade_fixture;
        CREATE TABLE sites(id uuid PRIMARY KEY);
        CREATE TABLE challenge_settings (enabled boolean NOT NULL);
        INSERT INTO challenge_settings VALUES(true);
        CREATE TABLE bot_protection (enabled boolean NOT NULL, js_detection boolean NOT NULL);
        INSERT INTO bot_protection VALUES(true,true);
        CREATE TABLE ip_groups (id uuid PRIMARY KEY, subscription_kind text, action text, is_global boolean);
        INSERT INTO ip_groups VALUES
          ('9e770000-0000-4000-8000-000000000001','builtin','allow',true),
          ('9e770000-0000-4000-8000-000000000002','builtin','block',true),
          ('00000000-1111-2222-3333-000000000003',NULL,'allow',true);
    "#).await.unwrap();
    let manager = SchemaManager::new(&txn);
    let migrations = Migrator::migrations();
    let defense = migrations
        .iter()
        .find(|m| m.name().ends_with("000130_traffic_defense"))
        .unwrap();
    let groups = migrations
        .iter()
        .find(|m| m.name().ends_with("000131_reference_groups"))
        .unwrap();
    let urls = migrations
        .iter()
        .find(|m| m.name().ends_with("000132_url_cc"))
        .unwrap();
    defense.up(&manager).await.unwrap();
    groups.up(&manager).await.unwrap();
    urls.up(&manager).await.unwrap();
    let result=txn.query_one(Statement::from_string(DatabaseBackend::Postgres,r#"
        SELECT b.enabled AND b.js_detection AND NOT b.js_detection_active
          AND b.automation_exceptions='[]'::jsonb AND c.enabled AND NOT c.adaptive_enabled
          AND c.adaptive_min_rps=30 AND c.url_cc_rules='[]'::jsonb AND NOT c.adaptive_enforce_extra_signals
          AND (SELECT count(*) FROM ip_groups WHERE apply_access)=2
          AND NOT (SELECT apply_access FROM ip_groups WHERE action='allow' AND subscription_kind='builtin')
          AND pingwaf_log_ip('192.0.2.9') <<= pingwaf_log_ip('192.0.2.0/24')
          AND pingwaf_log_ip('not-an-address') IS NULL AS compatible
        FROM bot_protection b CROSS JOIN challenge_settings c
    "#)).await.unwrap().unwrap();
    assert!(result.try_get::<bool>("", "compatible").unwrap());
    urls.down(&manager).await.unwrap();
    txn.execute_unprepared("SELECT enabled FROM challenge_settings")
        .await
        .unwrap();
    urls.up(&manager).await.unwrap();
    urls.down(&manager).await.unwrap();
    groups.down(&manager).await.unwrap();
    defense.down(&manager).await.unwrap();
    let original = txn
        .query_one(Statement::from_string(
            DatabaseBackend::Postgres,
            "SELECT enabled AND js_detection AS kept FROM bot_protection",
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(original.try_get::<bool>("", "kept").unwrap());
    txn.rollback().await.unwrap();
}
