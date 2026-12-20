//! Restore planning and transactional application for configuration snapshots.
//!
//! Preparation performs every read and validation before a single row is
//! deleted. Application then uses `jsonb_populate_recordset`, so every restored
//! column is actually written and new database columns follow the same path.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbErr, Statement, Value as DbValue,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::capabilities::{
    attached_scope_requirements, path_exception_requirements,
    site_agents_below, ScopeRequirement,
};
use crate::api::error::ApiError;
use crate::api::validation::{
    check_path_exception_fields, check_rule_fields, RuleRowFix,
};
use crate::config_catalog::{
    merge_shallow, normalise_tables, query_rows, rows_for, spec_for,
    tables_for, Filter, TableSpec, VersionScope, INSTANCE_SETTING_KEYS,
};

/// Errors [`prepare_restore`] can produce.
///
/// The distinction exists for DR-03: a capability rejection must reach the
/// operator as a `400 BadRequest` (a validation outcome, exactly like the
/// write-path gate in `api/capabilities.rs`), while everything else stays a
/// storage error. Callers that only carry `DbErr` (the rollback path in
/// `config_history.rs`) convert a rejection into `DbErr::Custom`, which still
/// aborts the transaction before any row is written.
#[derive(Debug)]
pub enum RestoreError {
    Db(DbErr),
    /// The snapshot carries a scope the current agent fleet cannot execute.
    /// The message names the site, the agent, its version and the missing
    /// capability; no row has been written when this is returned.
    AgentTooOld(String),
}

impl From<DbErr> for RestoreError {
    fn from(err: DbErr) -> Self {
        Self::Db(err)
    }
}

impl From<RestoreError> for DbErr {
    fn from(err: RestoreError) -> Self {
        match err {
            RestoreError::Db(db_err) => db_err,
            RestoreError::AgentTooOld(message) => DbErr::Custom(message),
        }
    }
}

impl From<RestoreError> for ApiError {
    fn from(err: RestoreError) -> Self {
        match err {
            RestoreError::Db(db_err) => db_err.into(),
            RestoreError::AgentTooOld(message) => Self::BadRequest(message),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    /// Used only when a restored site refers to an owner that no longer exists.
    pub default_owner_id: Option<Uuid>,
    /// Full deployment restore may remove sites absent from the snapshot.
    /// Ordinary site/global rollback never enables this.
    pub prune_sites: bool,
    /// Ordinary same-instance rollback keeps the current owner. A full backup
    /// restore clears this so the snapshot's ownership is restored when the
    /// original user still exists.
    pub preserve_site_owners: bool,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            default_owner_id: None,
            prune_sites: false,
            preserve_site_owners: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TableChange {
    pub before: usize,
    pub after: usize,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}

#[derive(Debug)]
pub struct PreparedTable {
    pub spec: &'static TableSpec,
    pub rows: Vec<Value>,
    pub change: TableChange,
}

#[derive(Debug)]
pub struct RestorePlan {
    pub scope: VersionScope,
    pub tables: Vec<PreparedTable>,
    pub prune_site_ids: Vec<Uuid>,
    pub owner_changes: Vec<Value>,
    pub warnings: Vec<String>,
    /// DR32-07: rows dropped by [`sanitise_restored_row`] because they fail
    /// the current write-path validation. A skipped row means the restored
    /// state is *not* what the snapshot ran, so the count travels with the
    /// plan, the report and the completion log instead of being silent.
    pub skipped_rows: usize,
}

#[derive(Debug, Default)]
pub struct RestoreReport {
    pub rows_by_table: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
    /// DR32-07: how many snapshot rows were skipped as invalid. Mirrored
    /// from [`RestorePlan::skipped_rows`] so the API response carries it.
    pub skipped_rows: usize,
}

fn quote_ident(identifier: &str) -> String {
    format!("\"{identifier}\"")
}

fn statement<C: ConnectionTrait>(
    db: &C,
    sql: impl Into<String>,
    values: Vec<DbValue>,
) -> Statement {
    Statement::from_sql_and_values(
        db.get_database_backend(),
        sql.into(),
        values,
    )
}

#[derive(Debug, Clone)]
struct ColumnInfo {
    nullable: bool,
    default: Option<Value>,
}

async fn columns_for<C: ConnectionTrait>(
    db: &C,
    table: &str,
) -> Result<BTreeMap<String, ColumnInfo>, DbErr> {
    let rows = db
        .query_all(statement(
            db,
            "SELECT column_name, is_nullable, column_default \
             FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name = $1 \
             ORDER BY ordinal_position",
            vec![table.into()],
        ))
        .await?;
    if rows.is_empty() {
        return Err(DbErr::Custom(format!(
            "configuration table {table} does not exist"
        )));
    }
    let mut columns = BTreeMap::new();
    for row in rows {
        let name = row.try_get::<String>("", "column_name")?;
        let nullable = row.try_get::<String>("", "is_nullable")? == "YES";
        let expression = row.try_get::<Option<String>>("", "column_default")?;
        let default = match expression {
            Some(expression) if !expression.starts_with("NULL::") => {
                // The expression comes from PostgreSQL's own catalog, not from
                // the uploaded document, and is evaluated to a JSON value of
                // the correct type (bool, number, string, jsonb or timestamp).
                let value = db
                    .query_one(statement(
                        db,
                        format!("SELECT to_jsonb({expression}) AS value"),
                        Vec::new(),
                    ))
                    .await?
                    .ok_or_else(|| {
                        DbErr::Custom(
                            "default expression returned no row".into(),
                        )
                    })?
                    .try_get::<Value>("", "value")?;
                Some(value)
            },
            _ => None,
        };
        columns.insert(name, ColumnInfo { nullable, default });
    }
    Ok(columns)
}

fn json_key(row: &Value, key: &str) -> Option<String> {
    row.get(key).map(|value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    })
}

fn required_secret(table: &str, field: &str, row: &Value) -> bool {
    match (table, field) {
        ("site_basic_auth", "credentials")
        | ("site_oidc", "cookie_secret")
        | ("site_visitors", "password_hash")
        | ("notification_channels", "config")
        | ("oidc_providers", "client_secret")
        | ("site_certificates", "key_pem")
        | ("control_plane_certificates", "key_pem") => true,
        ("site_ssl", "key_pem") => row.get("cert_pem").is_some(),
        _ => false,
    }
}

fn is_certificate_table(table: &str) -> bool {
    matches!(
        table,
        "site_ssl"
            | "site_certificates"
            | "mtls_cas"
            | "mtls_client_certificates"
            | "control_plane_certificates"
    )
}

async fn user_exists<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<bool, DbErr> {
    Ok(db
        .query_one(statement(
            db,
            "SELECT 1 AS present FROM users WHERE id = $1",
            vec![id.into()],
        ))
        .await?
        .is_some())
}

fn uuid_field(row: &Value, field: &str) -> Option<Uuid> {
    row.get(field)
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
}

async fn merge_row<C: ConnectionTrait>(
    db: &C,
    spec: &TableSpec,
    schema: i64,
    mut row: Value,
    live: &HashMap<String, Value>,
    options: &RestoreOptions,
    columns: &BTreeMap<String, ColumnInfo>,
) -> Result<Value, DbErr> {
    let base = spec
        .key
        .and_then(|key| json_key(&row, key))
        .and_then(|key| live.get(&key));

    for field in spec.secrets {
        let explicitly_null = row.get(*field).is_some_and(Value::is_null);
        // `key_pem` is nullable on certificate tables: an explicit null can
        // mean "this certificate has no private key", which is a valid state
        // to restore. Non-nullable key columns are still rejected by the
        // column validation below.
        if explicitly_null && *field == "key_pem" {
            continue;
        }
        if explicitly_null && required_secret(spec.name, field, &row) {
            return Err(DbErr::Custom(format!(
                "{}.{field} cannot be restored as an explicit null secret",
                spec.name
            )));
        }
        let missing = row.get(*field).is_none_or(Value::is_null);
        if !missing {
            continue;
        }
        if base.is_none() && required_secret(spec.name, field, &row) {
            return Err(DbErr::Custom(format!(
                "{}.{} cannot be restored without its secret; use an encrypted backup",
                spec.name, field
            )));
        }
        if is_certificate_table(spec.name) {
            let snapshot_cert = row.get("cert_pem").and_then(Value::as_str);
            let live_cert = base
                .and_then(|value| value.get("cert_pem"))
                .and_then(Value::as_str);
            if snapshot_cert.is_some() && snapshot_cert != live_cert {
                return Err(DbErr::Custom(format!(
                    "{} cannot reuse a live private key for a different certificate",
                    spec.name
                )));
            }
        }
    }

    if schema == 1 {
        if spec.name == "site_upstreams" && row.get("name").is_none() {
            row["name"] = json!("");
        }
        if spec.name == "cache_rules" && row.get("disk_quota_mb").is_none() {
            row["disk_quota_mb"] = json!(0);
        }
    }

    // Old schema-2 snapshots also lack these additive fields. Restore
    // their pre-feature behavior, even over a live site with active exceptions.
    let added: &[&str] = match spec.name {
        "challenge_settings" => &[
            "url_cc_rules",
            "adaptive_enforce_extra_signals",
            "adaptive_enabled",
            "adaptive_min_rps",
            "adaptive_latency_ms",
            "adaptive_error_percent",
        ],
        "bot_protection" => &[
            "js_detection_active",
            "automation_exceptions",
            "blocked_tls_fingerprints",
        ],
        "ip_groups" => &["apply_access"],
        _ => &[],
    };
    for &name in added {
        if row.get(name).is_none() {
            if let Some(value) =
                columns.get(name).and_then(|c| c.default.clone())
            {
                row[name] = value;
            }
        }
    }

    let mut merged = base.cloned().unwrap_or_else(|| json!({}));
    merge_shallow(&mut merged, &row);
    for (field, info) in columns {
        if merged.get(field).is_none() && schema == 1 {
            if let Some(default) = &info.default {
                merged[field] = default.clone();
            }
        }
        if merged.get(field).is_none_or(Value::is_null) && !info.nullable {
            return Err(DbErr::Custom(format!(
                "{}.{field} is required and has no safe restored value",
                spec.name
            )));
        }
    }

    match spec.name {
        "sites" => {
            let id = uuid_field(&merged, "id").ok_or_else(|| {
                DbErr::Custom("a restored site has no valid id".into())
            })?;
            if let Some(base) = base.filter(|_| options.preserve_site_owners) {
                merged["user_id"] = base["user_id"].clone();
            } else {
                let original = uuid_field(&merged, "user_id");
                let owner = match original {
                    Some(id) if user_exists(db, id).await? => Some(id),
                    _ => options.default_owner_id,
                };
                let Some(owner) = owner else {
                    return Err(DbErr::Custom(format!(
                        "site {id} needs an explicit owner mapping"
                    )));
                };
                if !user_exists(db, owner).await? {
                    return Err(DbErr::Custom(
                        "the selected default site owner does not exist".into(),
                    ));
                }
                merged["user_id"] = json!(owner);
            }
        },
        "control_plane_certificates" => {
            if let Some(base) = base {
                merged["created_by"] = base["created_by"].clone();
            } else if let Some(created_by) = uuid_field(&merged, "created_by") {
                if !user_exists(db, created_by).await? {
                    merged["created_by"] = Value::Null;
                }
            }
        },
        "site_visitors" => {
            if let Some(previous) = base
                .and_then(|value| value.get("token_version"))
                .and_then(Value::as_i64)
            {
                let restored = merged
                    .get("token_version")
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                merged["token_version"] = json!(previous.max(restored));
            }
        },
        "visitor_passkeys" => {
            if let Some(previous) = base
                .and_then(|value| value.get("counter"))
                .and_then(Value::as_i64)
            {
                let restored = merged
                    .get("counter")
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                merged["counter"] = json!(previous.max(restored));
            }
        },
        "site_upstreams" => {
            if let Some(base) = base {
                merged["health_status"] = base["health_status"].clone();
            } else {
                merged["health_status"] = json!("unknown");
            }
        },
        "ip_groups" => {
            if let Some(base) = base {
                for field in ["last_synced_at", "last_sync_error"] {
                    if base.get(field).is_some() {
                        merged[field] = base[field].clone();
                    }
                }
            }
        },
        _ => {},
    }
    Ok(merged)
}

fn prepared_ids(
    tables: &[PreparedTable],
    table: &str,
    field: &str,
) -> BTreeSet<String> {
    tables
        .iter()
        .find(|prepared| prepared.spec.name == table)
        .map(|prepared| {
            prepared
                .rows
                .iter()
                .filter_map(|row| json_key(row, field))
                .collect()
        })
        .unwrap_or_default()
}

async fn reference_exists<C: ConnectionTrait>(
    db: &C,
    tables: &[PreparedTable],
    table: &str,
    id: &Value,
) -> Result<bool, DbErr> {
    let wanted = match id {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    if prepared_ids(tables, table, "id").contains(&wanted) {
        return Ok(true);
    }
    if tables.iter().any(|prepared| prepared.spec.name == table) {
        // The parent table is itself being replaced, so a row that exists only
        // in the live database cannot validate a reference into the new state.
        return Ok(false);
    }
    let Some(id) = id.as_str().and_then(|raw| Uuid::parse_str(raw).ok()) else {
        return Ok(false);
    };
    let spec = spec_for(table).ok_or_else(|| {
        DbErr::Custom(format!("unknown referenced table {table}"))
    })?;
    Ok(db
        .query_one(statement(
            db,
            format!(
                "SELECT 1 AS present FROM {} WHERE id = $1",
                quote_ident(spec.name)
            ),
            vec![id.into()],
        ))
        .await?
        .is_some())
}

async fn validate_references<C: ConnectionTrait>(
    db: &C,
    tables: &[PreparedTable],
) -> Result<(), DbErr> {
    for prepared in tables {
        for row in &prepared.rows {
            let mut refs = Vec::new();
            match prepared.spec.name {
                "site_oidc" => refs.push(("provider_id", "oidc_providers")),
                "visitor_site_grants" => {
                    refs.push(("visitor_id", "site_visitors"));
                    refs.push(("site_id", "sites"));
                },
                "visitor_passkeys" => {
                    refs.push(("visitor_id", "site_visitors"))
                },
                "ip_group_sites" => refs.push(("ip_group_id", "ip_groups")),
                "site_ssl" => {
                    refs.push(("certificate_id", "site_certificates"))
                },
                // `site_certificate_links.certificate_id` is deliberately
                // NOT validated: a link grants another site's certificate,
                // and restoring one site must not fail (nor cascade a
                // cross-site delete) because that grant points outside the
                // restored scope. Dangling grants are swept in
                // `delete_rows` instead.
                "rules" => refs.push(("group_id", "rule_groups")),
                "site_upstreams" => {
                    refs.push(("pool_id", "site_upstream_pools"))
                },
                "site_routes" => {
                    refs.push(("pool_id", "site_upstream_pools"));
                    refs.push(("ip_group_id", "ip_groups"));
                },
                "mtls_client_certificates" => refs.push(("ca_id", "mtls_cas")),
                "ip_access_rules" => refs.push(("group_id", "ip_groups")),
                "api_protection_settings" => {
                    refs.push(("ip_allowlist_group_id", "ip_groups"));
                },
                "bot_protection" => {
                    refs.push(("verified_ip_group_id", "ip_groups"))
                },
                _ => {},
            }
            for (field, table) in refs {
                let Some(id) = row.get(field).filter(|value| !value.is_null())
                else {
                    continue;
                };
                if !reference_exists(db, tables, table, id).await? {
                    return Err(DbErr::Custom(format!(
                        "{}.{field} refers to a missing {table} row",
                        prepared.spec.name
                    )));
                }
            }
            if prepared.spec.name == "sites" {
                if let Some(groups) =
                    row.get("trusted_proxy_group_ids").and_then(Value::as_array)
                {
                    for id in groups {
                        if !reference_exists(db, tables, "ip_groups", id)
                            .await?
                        {
                            return Err(DbErr::Custom(
                                "sites.trusted_proxy_group_ids refers to a missing IP group"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// What [`sanitise_restored_row`] decided about one snapshot row.
#[derive(Debug, PartialEq, Eq)]
enum RowSanitisation {
    /// The row is valid; restore it as it stands.
    Keep,
    /// The row was repaired in place (historical state the data plane can
    /// no longer express); restore it and report the rewrite.
    Rewritten(&'static str),
    /// The row violates the write-path validation and must not be restored.
    /// The reason is reported as a warning — never silently dropped.
    Skip(String),
}

/// Validates one restored rule or path-exception row against the same
/// checks the write API applies (P0-9): a restore must not bypass
/// `api/rules.rs` and `api/path_exceptions.rs` validation just because the
/// rows arrive from a snapshot instead of a handler.
///
/// `allow`+`off` rules are repaired to `monitor` — the same normalisation
/// migration 000096 and the restore transaction apply — rather than dropped,
/// because that combination is a known historical state, not garbage. Every
/// other violation skips the row and names it in the plan's warnings.
fn sanitise_restored_row(table: &str, row: &mut Value) -> RowSanitisation {
    match table {
        "ip_groups"
            if row.get("apply_access").is_none()
                && row.get("subscription_kind").and_then(Value::as_str)
                    == Some("builtin")
                && row.get("is_global").and_then(Value::as_bool)
                    == Some(true)
                && row.get("action").and_then(Value::as_str)
                    == Some("allow") =>
        {
            row["apply_access"] = json!(false);
            RowSanitisation::Rewritten(
                "built-in IP ranges restored for reference only",
            )
        },
        "challenge_settings"
            if row.get("url_cc_rules").is_some_and(|v| {
                crate::api::url_cc::parse_rules(v).is_err()
            }) =>
        {
            RowSanitisation::Skip("invalid URL CC rules".into())
        },
        "rule_subscriptions" => {
            // A redacted version snapshot recovers its URL in merge_row.
            if row.get("source_url").is_none()
                || crate::api::rule_subscriptions::valid_snapshot(row)
            {
                RowSanitisation::Keep
            } else {
                RowSanitisation::Skip("invalid rule subscription".into())
            }
        },
        "bot_protection"
            if row.get("automation_exceptions").is_some_and(|value| {
                crate::api::bot::validated_exceptions(value.clone()).is_err()
            }) =>
        {
            row["automation_exceptions"] = json!([]);
            RowSanitisation::Rewritten("removed invalid node exceptions")
        },
        "waf_settings" => {
            if row
                .get("auto_ban")
                .and_then(|v| v.get("llm_gateway_enabled"))
                .is_some_and(|flag| !flag.is_boolean())
            {
                return RowSanitisation::Skip(
                    "invalid LLM gateway switch".into(),
                );
            }
            if row.get("auto_ban").is_some_and(|value| {
                value.get("random_path_cc").is_some()
                    && crate::api::waf_settings::read_random_path(value)
                        .is_none()
            }) {
                return RowSanitisation::Skip(
                    "invalid random-path CC settings".into(),
                );
            }
            if row.get("auto_ban").is_some_and(|value| {
                crate::api::waf_settings::read_http_defense(value).is_none()
            }) {
                return RowSanitisation::Skip(
                    "invalid HTTP defense settings".into(),
                );
            }
            let policy = row.get("auto_ban").cloned().and_then(|value| {
                serde_json::from_value::<pingwaf_proto::WafAutoBan>(value).ok()
            });
            if policy.is_some_and(|policy| policy.is_valid()) {
                RowSanitisation::Keep
            } else {
                let policy = if row.get("auto_ban").is_none_or(Value::is_null) {
                    pingwaf_proto::WafAutoBan::LEGACY
                } else {
                    pingwaf_proto::WafAutoBan::RECOMMENDED
                };
                row["auto_ban"] = json!(policy);
                RowSanitisation::Rewritten(
                    "WAF automatic IP ban policy normalised",
                )
            }
        },
        "rules" => {
            let name = json_key(row, "name").unwrap_or_default();
            let expression = json_key(row, "expression").unwrap_or_default();
            let rule_action = json_key(row, "action").unwrap_or_default();
            let rule_mode = json_key(row, "mode").unwrap_or_default();
            let severity =
                row.get("severity").and_then(Value::as_i64).unwrap_or(3) as i32;
            if let Some(target) =
                row.get("skip_rule_id").filter(|value| !value.is_null())
            {
                if !target.as_str().is_some_and(|id| !id.is_empty())
                    || row
                        .get("managed_rule_id")
                        .is_some_and(|id| !id.is_null())
                    || rule_action != "log"
                    || rule_mode != "monitor"
                {
                    return RowSanitisation::Skip(
                        "invalid scoped WAF rule exception".into(),
                    );
                }
            }
            match check_rule_fields(
                &name,
                &expression,
                &rule_action,
                &rule_mode,
                severity,
            ) {
                Ok(RuleRowFix::AllowOffMonitor) => {
                    row["mode"] = json!(crate::models::mode::MONITOR);
                    RowSanitisation::Rewritten(
                        "action=allow with mode=off normalised to monitor",
                    )
                },
                Ok(RuleRowFix::Keep) => RowSanitisation::Keep,
                Err(reason) => RowSanitisation::Skip(reason),
            }
        },
        "site_path_exceptions" => {
            let path = json_key(row, "path").unwrap_or_default();
            let match_type = row.get("match_type").and_then(Value::as_str);
            let empty: Vec<String> = Vec::new();
            let skip_layers: Vec<String> = row
                .get("skip_layers")
                .and_then(Value::as_array)
                .map(|layers| {
                    layers
                        .iter()
                        .filter_map(|layer| layer.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or(empty);
            match check_path_exception_fields(&path, match_type, &skip_layers) {
                Ok((path, match_type, layers)) => {
                    row["path"] = json!(path);
                    row["match_type"] = json!(match_type);
                    row["skip_layers"] = json!(layers);
                    RowSanitisation::Keep
                },
                Err(reason) => RowSanitisation::Skip(reason),
            }
        },
        _ => RowSanitisation::Keep,
    }
}

fn compute_change(
    spec: &TableSpec,
    live: &[Value],
    restored: &[Value],
) -> TableChange {
    let key = |row: &Value| {
        spec.key
            .and_then(|key| json_key(row, key))
            .unwrap_or_else(|| row.to_string())
    };
    let live_by_key: HashMap<String, &Value> =
        live.iter().map(|row| (key(row), row)).collect();
    let restored_by_key: HashMap<String, &Value> =
        restored.iter().map(|row| (key(row), row)).collect();
    let added = restored_by_key
        .keys()
        .filter(|key| !live_by_key.contains_key(*key))
        .count();
    let removed = live_by_key
        .keys()
        .filter(|key| !restored_by_key.contains_key(*key))
        .count();
    let changed = restored_by_key
        .keys()
        .filter(|key| {
            match (live_by_key.get(*key), restored_by_key.get(*key)) {
                (Some(live), Some(restored)) => live != restored,
                _ => false,
            }
        })
        .count();
    TableChange {
        before: live.len(),
        after: restored.len(),
        added,
        removed,
        changed,
    }
}

/// DR-03: scope requirements a restored row imposes on the agent fleet.
///
/// This is the row-to-requirement half of the same decision the write APIs
/// make through `api/capabilities.rs` — a restore must not smuggle in a scope
/// that write path would have rejected. Returns an empty list for rows that
/// carry no gateable scope (including an empty/absent `path`, which is the
/// historical whole-site scope and works on every agent).
fn row_scope_requirements(table: &str, row: &Value) -> Vec<ScopeRequirement> {
    match table {
        "waf_settings" => row
            .get("auto_ban")
            .map(crate::api::waf_settings::read_auto_ban)
            .map(|policy| {
                crate::api::capabilities::auto_ban_requirements(&policy)
            })
            .unwrap_or_default(),
        "rules"
            if row.get("skip_rule_id").and_then(Value::as_str).is_some()
                && row
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true) =>
        {
            vec![crate::api::capabilities::WAF_RULE_EXCEPTION_REQUIREMENT]
        },
        "site_path_exceptions" => {
            let match_type = json_key(row, "match_type").unwrap_or_default();
            let skip_layers: Vec<String> = row
                .get("skip_layers")
                .and_then(Value::as_array)
                .map(|layers| {
                    layers
                        .iter()
                        .filter_map(|layer| layer.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            path_exception_requirements(&match_type, &skip_layers)
        },
        // Optional scopes attached to access/identity rules. `path` is read
        // as `Option` on purpose: an absent column and an explicit empty
        // string both mean "whole site" and impose no requirement.
        "ip_access_rules" | "geo_rules" | "site_basic_auth" | "site_oidc" => {
            let path = row.get("path").and_then(Value::as_str);
            let match_type = json_key(row, "match_type").unwrap_or_default();
            attached_scope_requirements(path, &match_type)
        },
        _ => Vec::new(),
    }
}

/// The rejection message for a restore blocked by an under-capable agent.
/// Site, agent name, agent version, capability and minimum are all named so
/// the operator can act without opening the database.
fn restore_rejection_message(
    site: &str,
    agent: &str,
    version: &str,
    requirement: &ScopeRequirement,
) -> String {
    format!(
        "restore rejected: site {site} needs agent >= {} for {}, \
         but agent {agent} reports {version}",
        requirement.min, requirement.label
    )
}

/// site_id → human-readable label for rejection messages: the domain when
/// the snapshot carries one, the raw id otherwise (a restore without the
/// `sites` table must still be able to name the site it rejects).
fn site_domains_for(site_rows: &[Value]) -> BTreeMap<Uuid, String> {
    site_rows
        .iter()
        .filter_map(|row| {
            let id = uuid_field(row, "id")?;
            let domain = json_key(row, "domain")
                .filter(|domain| !domain.trim().is_empty())
                .unwrap_or_else(|| id.to_string());
            Some((id, domain))
        })
        .collect()
}

/// DR-03 gate: rejects the whole restore when any restored row needs a
/// capability the current fleet cannot deliver.
///
/// Runs inside the caller's transaction, before [`apply_restore`] deletes or
/// inserts anything, so a rejection leaves the live configuration untouched.
/// Rows are grouped per site and requirement and one
/// [`site_agents_below`] query per `(site, min)` decides; the message cites
/// the first agent reported below the bar, the same wording contract as the
/// write-path gate.
async fn ensure_plan_scopes_supported<C: ConnectionTrait>(
    db: &C,
    tables: &[PreparedTable],
) -> Result<(), RestoreError> {
    // site_id -> (min, label) -> first offending row, for the message.
    let mut needed: BTreeMap<
        Uuid,
        BTreeMap<(&'static str, &'static str), String>,
    > = BTreeMap::new();
    let mut site_rows: Vec<Value> = Vec::new();
    for prepared in tables {
        if prepared.spec.name == "sites" {
            site_rows.extend(prepared.rows.iter().cloned());
        }
        for row in &prepared.rows {
            let requirements = row_scope_requirements(prepared.spec.name, row);
            if requirements.is_empty() {
                continue;
            }
            let Some(site_id) = uuid_field(row, "site_id") else {
                continue;
            };
            let row_id = json_key(row, "id").unwrap_or_default();
            for requirement in requirements {
                needed
                    .entry(site_id)
                    .or_default()
                    .entry((requirement.min, requirement.label))
                    .or_insert_with(|| {
                        format!("{} row {row_id}", prepared.spec.name)
                    });
            }
        }
    }
    // One lookup per (site, minimum); agents are few but visibility is a
    // per-agent query, so the queries are deduplicated first — a large
    // restore costs one query per distinct requirement, not per row.
    let mut lookups: BTreeSet<(Uuid, &'static str)> = BTreeSet::new();
    for (site_id, requirements) in &needed {
        for key in requirements.keys() {
            let (min, _) = *key;
            lookups.insert((*site_id, min));
        }
    }
    let mut below_cache: HashMap<(Uuid, &'static str), Vec<(String, String)>> =
        HashMap::new();
    for (site_id, min) in &lookups {
        let below = site_agents_below(db, *site_id, min)
            .await
            .map_err(|err| RestoreError::Db(DbErr::Custom(err.to_string())))?;
        below_cache.insert((*site_id, *min), below);
    }
    let site_domains = site_domains_for(&site_rows);
    for (site_id, requirements) in &needed {
        let site = site_domains
            .get(site_id)
            .cloned()
            .unwrap_or_else(|| site_id.to_string());
        for ((min, label), example) in requirements {
            let (min, label) = (*min, *label);
            let below = &below_cache[&(*site_id, min)];
            if let Some((agent, version)) = below.first() {
                tracing::warn!(
                    site = %site,
                    table_row = %example,
                    requirement_min = min,
                    requirement_label = label,
                    agent = %agent,
                    agent_version = %version,
                    "restore rejected: restored configuration needs a capability the agent fleet cannot deliver"
                );
                return Err(RestoreError::AgentTooOld(
                    restore_rejection_message(
                        &site,
                        agent,
                        version,
                        &ScopeRequirement { min, label },
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Plans a restore and gates it on agent capabilities before anything is
/// written. See [`ensure_plan_scopes_supported`] for the DR-03 rejection.
pub async fn prepare_restore<C: ConnectionTrait>(
    db: &C,
    scope: VersionScope,
    snapshot: &Value,
    options: RestoreOptions,
) -> Result<RestorePlan, RestoreError> {
    let plan = prepare_restore_inner(db, scope, snapshot, options).await?;
    ensure_plan_scopes_supported(db, &plan.tables).await?;
    Ok(plan)
}

async fn prepare_restore_inner<C: ConnectionTrait>(
    db: &C,
    scope: VersionScope,
    snapshot: &Value,
    options: RestoreOptions,
) -> Result<RestorePlan, DbErr> {
    let (schema, tables) = normalise_tables(snapshot, scope)?;
    if scope == VersionScope::Deployment && schema >= 2 {
        let missing: Vec<_> = tables_for(scope)
            .into_iter()
            // Schema 2 predates subscriptions. An omitted new table must
            // leave current subscriptions untouched on an older backup.
            .filter(|spec| {
                spec.name != "rule_subscriptions"
                    && !tables.contains_key(spec.name)
            })
            .map(|spec| spec.name)
            .collect();
        if !missing.is_empty() {
            return Err(DbErr::Custom(format!(
                "deployment snapshot is incomplete; missing tables: {}",
                missing.join(", ")
            )));
        }
    }
    let site_id = scope.column_value();
    let snapshot_site_ids = rows_for(schema, &tables, "sites")?
        .unwrap_or_default()
        .iter()
        .filter_map(|row| json_key(row, "id"))
        .collect::<BTreeSet<_>>();
    let sites_spec = spec_for("sites")
        .ok_or_else(|| DbErr::Custom("sites is not catalogued".into()))?;
    let live_sites = if scope == VersionScope::Deployment {
        query_rows(db, sites_spec, None).await?
    } else {
        Vec::new()
    };
    let retained_site_ids: BTreeSet<Uuid> = if options.prune_sites {
        BTreeSet::new()
    } else {
        live_sites
            .iter()
            .filter_map(|row| uuid_field(row, "id"))
            .filter(|id| !snapshot_site_ids.contains(&id.to_string()))
            .collect()
    };
    let mut prepared = Vec::new();
    let mut owner_changes = Vec::new();
    let mut columns = HashMap::new();
    let mut warnings = Vec::new();
    let mut skipped_rows = 0usize;

    for spec in tables_for(scope) {
        let Some(rows) = rows_for(schema, &tables, spec.name)? else {
            continue;
        };
        let valid_columns = match columns.get(spec.name) {
            Some(columns) => columns,
            None => {
                let loaded = columns_for(db, spec.name).await?;
                columns.insert(spec.name, loaded);
                columns.get(spec.name).ok_or_else(|| {
                    DbErr::Custom("column cache was not populated".into())
                })?
            },
        };
        for row in &rows {
            let object = row.as_object().ok_or_else(|| {
                DbErr::Custom(format!(
                    "{} contains a non-object row",
                    spec.name
                ))
            })?;
            if let Some(unknown) = object
                .keys()
                .find(|field| !valid_columns.contains_key(*field))
            {
                return Err(DbErr::Custom(format!(
                    "{spec_name} contains unknown column {unknown}",
                    spec_name = spec.name
                )));
            }
            if let Some(id) = site_id {
                match spec.filter {
                    Filter::SiteRoot => {
                        if uuid_field(row, "id") != Some(id) {
                            return Err(DbErr::Custom(
                                "snapshot site root does not match its scope"
                                    .into(),
                            ));
                        }
                    },
                    Filter::SiteId
                        if uuid_field(row, "site_id") != Some(id) =>
                    {
                        return Err(DbErr::Custom(format!(
                            "{} contains a row from another site",
                            spec.name
                        )));
                    },
                    _ => {},
                }
            }
            if spec.filter == Filter::InstanceKeys {
                let key =
                    row.get("key").and_then(Value::as_str).unwrap_or_default();
                if !INSTANCE_SETTING_KEYS.contains(&key) {
                    return Err(DbErr::Custom(format!(
                        "instance_settings key {key} is not restorable configuration"
                    )));
                }
            }
        }

        let live_rows = query_rows(db, spec, site_id).await?;
        let live: HashMap<String, Value> = spec
            .key
            .map(|key| {
                live_rows
                    .iter()
                    .filter_map(|row| {
                        json_key(row, key).map(|id| (id, row.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut merged = Vec::with_capacity(rows.len());
        for mut row in rows {
            // Rule and path-exception rows must satisfy the same validation
            // the write API enforces: a restore cannot smuggle in what
            // `api/rules.rs` / `api/path_exceptions.rs` would reject. Invalid
            // rows are skipped and reported, not silently dropped; the
            // historical `allow`+`off` rule state is repaired instead.
            let row_id = json_key(&row, "id").unwrap_or_default();
            match sanitise_restored_row(spec.name, &mut row) {
                RowSanitisation::Keep => {},
                RowSanitisation::Rewritten(what) => warnings.push(format!(
                    "{spec_name} row {row_id}: {what}",
                    spec_name = spec.name
                )),
                RowSanitisation::Skip(reason) => {
                    // Dropping a blocking/challenge rule tightens the site;
                    // dropping an invalid one is different: the restore first
                    // deletes the site's whole rule set, so silently skipping
                    // it would erase a real security rule. Fail the whole
                    // restore instead of reporting success with less cover.
                    if matches!(
                        spec.name,
                        "rule_subscriptions" | "challenge_settings"
                    ) || spec.name == "rules"
                        && matches!(
                            json_key(&row, "action").as_deref(),
                            Some("block" | "challenge" | "js_challenge")
                        )
                    {
                        return Err(DbErr::Custom(format!(
                            "{} row {row_id} is an enforcing rule that cannot be restored ({reason}); restore aborted",
                            spec.name
                        )));
                    }
                    warnings.push(format!(
                        "{spec_name} row {row_id}: invalid ({reason}); skipped",
                        spec_name = spec.name
                    ));
                    // DR32-07: a skipped row means the restored state is not
                    // what the snapshot actually ran. The drop itself stays
                    // (aborting would make older snapshots unrestorable), but
                    // it must be visible: one warn per row here, a counted
                    // summary on the report and the completion log.
                    tracing::warn!(
                        table = spec.name,
                        row_id = %row_id,
                        reason = %reason,
                        "restored row skipped: it fails the current validation"
                    );
                    skipped_rows += 1;
                    continue;
                },
            }
            let restored = merge_row(
                db,
                spec,
                schema,
                row,
                &live,
                &options,
                valid_columns,
            )
            .await?;
            if spec.name == "rule_subscriptions"
                && !crate::api::rule_subscriptions::valid_snapshot(&restored)
            {
                return Err(DbErr::Custom("rule subscription is invalid or missing its source URL; use an encrypted backup".into()));
            }
            if spec.name == "sites" {
                let before = spec
                    .key
                    .and_then(|key| json_key(&restored, key))
                    .and_then(|key| live.get(&key))
                    .and_then(|row| uuid_field(row, "user_id"));
                let after = uuid_field(&restored, "user_id");
                if before != after {
                    owner_changes.push(json!({
                        "site_id": restored["id"].clone(),
                        "from": before,
                        "to": after,
                    }));
                }
            }
            merged.push(restored);
        }
        if spec.filter == Filter::SiteId && !retained_site_ids.is_empty() {
            // A site retained outside an ordinary rollback keeps its complete
            // configuration too, not merely its `sites` root row. These live
            // rows are therefore retained in the replacement plan as well.
            merged.extend(
                live_rows
                    .iter()
                    .filter(|row| {
                        uuid_field(row, "site_id")
                            .is_some_and(|id| retained_site_ids.contains(&id))
                    })
                    .cloned(),
            );
        }
        let change = compute_change(spec, &live_rows, &merged);
        prepared.push(PreparedTable {
            spec,
            rows: merged,
            change,
        });
    }

    validate_references(db, &prepared).await?;

    let mut prune_site_ids = Vec::new();
    if scope == VersionScope::Deployment {
        for row in live_sites {
            if !snapshot_site_ids
                .contains(&json_key(&row, "id").unwrap_or_default())
            {
                if let Some(id) = uuid_field(&row, "id") {
                    if options.prune_sites {
                        prune_site_ids.push(id);
                    } else {
                        warnings.push(format!(
                            "site {id} is absent from the snapshot and was retained"
                        ));
                    }
                }
            }
        }
    }

    Ok(RestorePlan {
        scope,
        tables: prepared,
        prune_site_ids,
        owner_changes,
        warnings,
        skipped_rows,
    })
}

async fn delete_rows(
    txn: &DatabaseTransaction,
    prepared: &PreparedTable,
    site_id: Option<Uuid>,
) -> Result<(), DbErr> {
    let spec = prepared.spec;
    if spec.name == "sites" {
        return Ok(());
    }
    if spec.filter == Filter::Singleton && !prepared.rows.is_empty() {
        // Singleton rows are upserted below; deleting them would lose their
        // identity and any live fields a v1 snapshot needs.
        if spec.name != "api_protection_settings" {
            return Ok(());
        }
    }
    let table = quote_ident(spec.name);
    let mut values = Vec::new();
    let scope_sql = match (spec.filter, site_id) {
        (Filter::SiteId, Some(id)) => {
            values.push(id.into());
            " WHERE site_id = $1"
        },
        (Filter::Singleton, _) => " WHERE id = 1",
        (Filter::InstanceKeys, _) => {
            let keys = INSTANCE_SETTING_KEYS
                .iter()
                .map(|key| format!("'{key}'"))
                .collect::<Vec<_>>()
                .join(",");
            &format!(" WHERE key IN ({keys})")
        },
        _ => "",
    };
    if spec.name == "site_certificates" {
        // Preserve the excluded audit history when replacing certificates.
        let sql = format!(
            "UPDATE certificate_events SET certificate_id = NULL \
             WHERE certificate_id IN (SELECT id FROM {table}{scope_sql})"
        );
        txn.execute(statement(txn, sql, values.clone())).await?;
    }
    txn.execute(statement(
        txn,
        format!("DELETE FROM {table}{scope_sql}"),
        values,
    ))
    .await?;
    if spec.name == "site_certificates" {
        // A site-level restore removes the certificates this site owns, but
        // other sites may hold usage grants (`site_certificate_links`) to
        // them: without the sweep those grants dangle after the certificates
        // are gone. Deployment scope deletes every certificate, so the
        // dangling-link sweep covers the whole table instead. Runs after the
        // delete above, while the removed ids are already gone.
        match site_id {
            Some(id) => {
                txn.execute(statement(
                    txn,
                    "DELETE FROM site_certificate_links \
                     WHERE site_id <> $2 AND certificate_id IN \
                     (SELECT id FROM site_certificates WHERE site_id = $1)",
                    vec![id.into(), id.into()],
                ))
                .await?;
            },
            None => {
                txn.execute(statement(
                    txn,
                    "DELETE FROM site_certificate_links \
                     WHERE certificate_id NOT IN \
                     (SELECT id FROM site_certificates)",
                    Vec::new(),
                ))
                .await?;
            },
        }
    }
    Ok(())
}

async fn insert_rows(
    txn: &DatabaseTransaction,
    spec: &TableSpec,
    rows: &[Value],
) -> Result<(), DbErr> {
    if rows.is_empty() {
        return Ok(());
    }
    let table = quote_ident(spec.name);
    txn.execute(statement(
        txn,
        format!(
            "INSERT INTO {table} SELECT * FROM \
             jsonb_populate_recordset(NULL::{table}, $1::jsonb)"
        ),
        vec![Value::Array(rows.to_vec()).into()],
    ))
    .await?;
    Ok(())
}

async fn upsert_rows(
    txn: &DatabaseTransaction,
    spec: &TableSpec,
    rows: &[Value],
) -> Result<(), DbErr> {
    if rows.is_empty() {
        return Ok(());
    }
    let key = spec.key.ok_or_else(|| {
        DbErr::Custom(format!("{} has no upsert key", spec.name))
    })?;
    let columns = columns_for(txn, spec.name).await?;
    let table = quote_ident(spec.name);
    let conflict = quote_ident(key);
    let assignments = columns
        .keys()
        .filter(|column| *column != key)
        .map(|column| {
            let quoted = quote_ident(column);
            format!("{quoted} = EXCLUDED.{quoted}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "INSERT INTO {table} SELECT * FROM \
         jsonb_populate_recordset(NULL::{table}, $1::jsonb) \
         ON CONFLICT ({conflict}) DO UPDATE SET {assignments}"
    );
    txn.execute(statement(
        txn,
        sql,
        vec![Value::Array(rows.to_vec()).into()],
    ))
    .await?;
    Ok(())
}

pub async fn apply_restore(
    txn: &DatabaseTransaction,
    plan: RestorePlan,
) -> Result<RestoreReport, DbErr> {
    let site_id = plan.scope.column_value();
    let mut by_layer = plan.tables.iter().collect::<Vec<_>>();
    by_layer.sort_by_key(|prepared| std::cmp::Reverse(prepared.spec.layer));
    for prepared in by_layer {
        delete_rows(txn, prepared, site_id).await?;
    }
    for id in &plan.prune_site_ids {
        txn.execute(statement(
            txn,
            "DELETE FROM sites WHERE id = $1",
            vec![(*id).into()],
        ))
        .await?;
    }

    let mut report = RestoreReport {
        rows_by_table: BTreeMap::new(),
        warnings: plan.warnings.clone(),
        skipped_rows: plan.skipped_rows,
    };
    let mut by_layer = plan.tables.iter().collect::<Vec<_>>();
    by_layer.sort_by_key(|prepared| prepared.spec.layer);
    for prepared in by_layer {
        let singleton = prepared.spec.filter == Filter::Singleton;
        let upsert = prepared.spec.name == "sites"
            || prepared.spec.name == "instance_settings"
            || (singleton && !prepared.rows.is_empty());
        if upsert {
            upsert_rows(txn, prepared.spec, &prepared.rows).await?;
        } else {
            insert_rows(txn, prepared.spec, &prepared.rows).await?;
        }
        report
            .rows_by_table
            .insert(prepared.spec.name.to_string(), prepared.rows.len());
    }
    // A backup taken before the allow+off fix can restore a whitelist that
    // the engine would drop. Normalise it here as well as in migration 000096
    // and in the data plane, so a restore cannot reintroduce the regression.
    txn.execute_unprepared(
        "UPDATE rules SET mode = 'monitor' \
         WHERE action = 'allow' AND mode = 'off'",
    )
    .await?;
    // DR32-07: make the gap between the snapshot and what actually came back
    // visible — `skipped` rows failed validation and were dropped.
    let restored: usize = report.rows_by_table.values().sum();
    tracing::info!(
        restored,
        skipped = report.skipped_rows,
        tables = report.rows_by_table.len(),
        "restore applied"
    );
    Ok(report)
}

pub fn preview(plan: &RestorePlan) -> Value {
    json!({
        "scope": plan.scope.as_str(),
        "tables": plan.tables.iter().map(|prepared| {
            json!({
                "table": prepared.spec.name,
                "before": prepared.change.before,
                "after": prepared.change.after,
                "added": prepared.change.added,
                "removed": prepared.change.removed,
                "changed": prepared.change.changed,
            })
        }).collect::<Vec<_>>(),
        "sites_to_remove": plan.prune_site_ids,
        "owner_changes": plan.owner_changes,
        "warnings": plan.warnings,
        "skipped_rows": plan.skipped_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_secrets_fail_closed_for_new_rows() {
        assert!(required_secret("site_oidc", "cookie_secret", &json!({})));
        assert!(required_secret(
            "site_visitors",
            "password_hash",
            &json!({})
        ));
        assert!(required_secret(
            "oidc_providers",
            "client_secret",
            &json!({})
        ));
        assert!(required_secret(
            "site_ssl",
            "key_pem",
            &json!({"cert_pem": "cert"})
        ));
        assert!(!required_secret("site_ssl", "key_pem", &json!({})));
    }

    #[test]
    fn uuid_keys_are_raw_strings_not_json_quoted() {
        let id = Uuid::new_v4();
        assert_eq!(json_key(&json!({"id": id}), "id"), Some(id.to_string()));
    }

    #[test]
    fn prepared_reference_ids_use_raw_uuid_strings() {
        let id = Uuid::new_v4();
        let spec = spec_for("ip_groups").expect("catalogued");
        let prepared = [PreparedTable {
            spec,
            rows: vec![json!({"id": id})],
            change: TableChange {
                before: 0,
                after: 1,
                added: 0,
                removed: 0,
                changed: 0,
            },
        }];
        assert!(prepared_ids(&prepared, "ip_groups", "id")
            .contains(&id.to_string()));
    }

    #[test]
    fn certificate_tables_are_the_only_key_match_checks() {
        assert!(is_certificate_table("site_certificates"));
        assert!(!is_certificate_table("visitor_passkeys"));
    }

    #[test]
    fn restore_validates_http_settings_without_changing_legacy_options() {
        let mut row =
            json!({"auto_ban":pingwaf_proto::WafAutoBan::RECOMMENDED});
        let previous = row.clone();
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("waf_settings", &mut row)
        );
        assert_eq!(row, previous);
        row["auto_ban"]["http_defense"] =
            json!({"errors":{"mode":"block","include_success":false}});
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("waf_settings", &mut row)
        );
        row["auto_ban"]["llm_gateway_enabled"] = json!("true");
        assert!(matches!(
            sanitise_restored_row("waf_settings", &mut row),
            RowSanitisation::Skip(_)
        ));
        row["auto_ban"]["llm_gateway_enabled"] = json!(true);
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("waf_settings", &mut row)
        );
        row["auto_ban"]["http_defense"]["errors"]["mode"] = json!("anything");
        assert!(matches!(
            sanitise_restored_row("waf_settings", &mut row),
            RowSanitisation::Skip(_)
        ));
    }

    fn rule_row(action: &str, mode: &str, expression: &str) -> Value {
        json!({
            "id": Uuid::new_v4(),
            "site_id": Uuid::new_v4(),
            "name": "block admin scanners",
            "expression": expression,
            "action": action,
            "severity": 3,
            "mode": mode,
            "enabled": true,
        })
    }

    /// A fully legal rule row restores untouched.
    #[test]
    fn valid_rule_rows_are_kept() {
        let mut row = rule_row(
            "block",
            "block",
            r#"http.request.uri.path contains "/admin""#,
        );
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("rules", &mut row)
        );
    }

    /// P0-9: the historical `allow`+`off` combination is repaired to
    /// `monitor` — the same normalisation migration 000096 and the restore
    /// transaction apply — instead of being dropped or restored as-is.
    #[test]
    fn allow_off_rules_are_normalised_to_monitor() {
        let mut row = rule_row(
            "allow",
            "off",
            r#"http.request.headers["user-agent"] contains "friend""#,
        );
        match sanitise_restored_row("rules", &mut row) {
            RowSanitisation::Rewritten(_) => {},
            other => panic!("expected a rewrite, got {other:?}"),
        }
        assert_eq!("monitor", row["mode"]);
    }

    #[test]
    fn invalid_rule_rows_are_skipped_and_named() {
        // allow cannot promise enforcement with mode=block.
        let mut row = rule_row(
            "allow",
            "block",
            r#"http.request.headers["user-agent"] contains "friend""#,
        );
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
        // Unknown mode.
        let mut row = rule_row("block", "enforce", r#"true"#);
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
        // Unknown action.
        let mut row = rule_row("quarantine", "block", r#"true"#);
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
        // An expression the data plane would drop.
        let mut row = rule_row("block", "block", "and and");
        assert!(matches!(
            sanitise_restored_row("rules", &mut row),
            RowSanitisation::Skip(_)
        ));
    }

    /// DR32-07: a skipped row is reported, never silent — its reason must be
    /// non-empty, human-readable and free of raw control characters, because
    /// it travels verbatim into the plan warnings, the per-row warn! log and
    /// the console response.
    #[test]
    fn skipped_rows_carry_a_readable_reason() {
        for (action, mode, expression) in [
            ("block", "enforce", r#"true"#),
            ("quarantine", "block", r#"true"#),
            ("block", "block", "and and"),
        ] {
            let mut row = rule_row(action, mode, expression);
            match sanitise_restored_row("rules", &mut row) {
                RowSanitisation::Skip(reason) => {
                    assert!(
                        !reason.trim().is_empty(),
                        "empty reason for {action}/{mode}"
                    );
                    assert!(
                        reason
                            .chars()
                            .all(|c| c.is_ascii_graphic() || c == ' '),
                        "unprintable reason: {reason:?}"
                    );
                },
                other => {
                    panic!("expected Skip for {action}/{mode}, got {other:?}")
                },
            }
        }
    }

    fn exception_row(
        path: &str,
        match_type: &str,
        skip_layers: Value,
    ) -> Value {
        json!({
            "id": Uuid::new_v4(),
            "site_id": Uuid::new_v4(),
            "path": path,
            "match_type": match_type,
            "skip_layers": skip_layers,
            "enabled": true,
        })
    }

    /// A valid path exception is kept, with the list normalisation applied.
    #[test]
    fn valid_path_exceptions_are_kept() {
        let mut row = exception_row(
            "/health",
            "exact",
            json!(["waf", "rate_limit", "waf"]),
        );
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("site_path_exceptions", &mut row)
        );
        assert_eq!(json!(["waf", "rate_limit"]), row["skip_layers"]);
    }

    #[test]
    fn invalid_path_exceptions_are_skipped_and_named() {
        // skip_layers must not be empty — an empty list would restore a row
        // that skips nothing but still looks like a bypass in the console.
        let mut row = exception_row("/health", "exact", json!([]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
        // Unknown layer names are rejected, not ignored.
        let mut row = exception_row("/health", "exact", json!(["everything"]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
        // A regex that does not compile.
        let mut row = exception_row("(", "regex", json!(["waf"]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
        // A wildcard needs one trailing `*`.
        let mut row =
            exception_row("/api/*/status", "wildcard", json!(["waf"]));
        assert!(matches!(
            sanitise_restored_row("site_path_exceptions", &mut row),
            RowSanitisation::Skip(_)
        ));
    }

    /// Tables without row-level validation pass through untouched.
    #[test]
    fn other_tables_are_not_touched() {
        let mut row = json!({"id": 1, "anything": "goes"});
        assert_eq!(
            RowSanitisation::Keep,
            sanitise_restored_row("sites", &mut row)
        );
    }

    fn scope_row(table: &str, path: &str, match_type: &str) -> Value {
        let mut row = json!({
            "id": Uuid::new_v4(),
            "site_id": Uuid::new_v4(),
            "match_type": match_type,
        });
        if !path.is_empty() {
            row["path"] = json!(path);
        }
        if table == "site_path_exceptions" {
            row["skip_layers"] = json!([]);
        }
        row
    }

    /// DR-03: the row-to-requirement mapping must agree with the write-path
    /// gate — a whole-site scope (empty or absent `path`) is ungated, any
    /// non-empty scope needs the path-filter feature, and regex additionally
    /// needs the matcher.
    #[test]
    fn restored_rows_map_to_the_same_requirements_as_the_write_path() {
        for table in [
            "ip_access_rules",
            "geo_rules",
            "site_basic_auth",
            "site_oidc",
        ] {
            // Whole-site scope: no requirement, not even for a 0.32.16 agent.
            assert!(
                row_scope_requirements(table, &scope_row(table, "", "prefix"))
                    .is_empty(),
                "{table} with an empty path must not be gated"
            );
            // No `path` column at all (v1 snapshot shape): not gated either.
            let mut row = scope_row(table, "", "prefix");
            row.as_object_mut()
                .expect("scope_row builds an object")
                .remove("path");
            assert!(
                row_scope_requirements(table, &row).is_empty(),
                "{table} with no path column must not be gated"
            );
            // Non-empty scope: needs the path-filter feature.
            assert_eq!(
                row_scope_requirements(
                    table,
                    &scope_row(table, "/admin", "prefix")
                ),
                vec![ScopeRequirement {
                    min: crate::api::capabilities::MIN_AGENT_PATH_SCOPES,
                    label: crate::api::capabilities::PATH_SCOPE_LABEL
                }],
                "{table} with a scope must require path scopes"
            );
        }

        // A regex path exception needs the matcher.
        let mut row = scope_row("site_path_exceptions", "/api/.*", "regex");
        row["skip_layers"] = json!(["waf"]);
        let requirements = row_scope_requirements("site_path_exceptions", &row);
        assert_eq!(requirements.len(), 2);
        assert_eq!(requirements[0].min, "0.32.21");
        assert_eq!(requirements[1].min, "0.32.20");

        // Plain prefix exception without skip_layers: ungated.
        let row = scope_row("site_path_exceptions", "/health", "prefix");
        assert!(row_scope_requirements("site_path_exceptions", &row).is_empty());

        // Unrelated tables are never gated.
        assert!(row_scope_requirements("rules", &json!({})).is_empty());
    }

    /// DR-03: the rejection names the site, the agent, its version, the
    /// missing capability and the minimum — everything an operator needs to
    /// fix the fleet.
    #[test]
    fn rejection_message_names_site_agent_version_and_minimum() {
        let message = restore_rejection_message(
            "pursearea.cn",
            "edge-1",
            "0.32.16",
            &ScopeRequirement {
                min: "0.32.21",
                label: "canonical path matching",
            },
        );
        assert_eq!(
            message,
            "restore rejected: site pursearea.cn needs agent >= 0.32.21 \
             for canonical path matching, but agent edge-1 reports 0.32.16"
        );
    }

    /// A restored row whose site cannot be resolved still gates on the id.
    #[test]
    fn unknown_sites_fall_back_to_their_id_in_the_rejection() {
        let site_id = Uuid::new_v4();
        let site = site_domains_for(&[json!({
            "id": site_id,
            // No `domain` column: restore rejection must still identify it.
        })]);
        assert_eq!(
            site.get(&site_id).map(String::as_str),
            Some(site_id.to_string().as_str())
        );
    }
}
