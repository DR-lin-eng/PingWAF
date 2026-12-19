//! Per-site subscriptions. Native feeds only provide detection predicates;
//! the operator retains mode, scope and ownership of every local rule.
use crate::api::{
    common::{load_site_read, load_site_write, parse_uuid},
    error::ApiError,
    sites::touch_site,
    state::AppState,
};
use crate::assets::{self, bounded_body};
use crate::auth::AuthUser;
use crate::grpc::notify_config_changed;
use crate::models::{action, mode, rule_subscriptions as feeds, site};
use crate::subscription::is_ip_blocked_for_fetch;
use axum::{
    extract::{Path, State},
    routing::{get, post, put},
    Json, Router,
};
use chrono::Utc;
use pingwaf_proto::{WafConfig, WafRule};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;

const MAX_FEEDS: u64 = 8;
const MAX_RULES: usize = 200;
const MAX_BODY: usize = 512 * 1024;
const MAX_EXPRESSIONS: usize = 128 * 1024;
static FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/sites/{site_id}/rule-subscriptions",
            get(list).post(create),
        )
        .route(
            "/sites/{site_id}/rule-subscriptions/{id}",
            put(change).delete(remove),
        )
        .route("/sites/{site_id}/rule-subscriptions/{id}/sync", post(sync))
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    expression: String,
    #[serde(default = "block")]
    action: String,
    #[serde(default = "severity")]
    severity: u32,
}
fn block() -> String {
    "block".into()
}
fn severity() -> u32 {
    3
}
fn monitor() -> String {
    "monitor".into()
}
fn automatic() -> bool {
    true
}
fn daily() -> i32 {
    1440
}

fn validate_rules(value: Value) -> anyhow::Result<Vec<Rule>> {
    let rules: Vec<Rule> = serde_json::from_value(value)?;
    anyhow::ensure!(
        (1..=MAX_RULES).contains(&rules.len()),
        "expected 1 to 200 rules"
    );
    let mut names = std::collections::HashSet::new();
    let mut total = 0;
    for (i, rule) in rules.iter().enumerate() {
        total += rule.expression.len();
        anyhow::ensure!(
            total <= MAX_EXPRESSIONS,
            "combined expression size exceeds 128 KiB"
        );
        anyhow::ensure!(
            !rule.name.trim().is_empty()
                && rule.name.len() <= 120
                && !rule.name.chars().any(char::is_control)
                && names.insert(&rule.name)
                && (1..=5).contains(&rule.severity)
                && matches!(
                    rule.action.as_str(),
                    "log" | "block" | "challenge" | "js_challenge"
                ),
            "invalid or duplicate rule at position {}",
            i + 1
        );
        anyhow::ensure!(
            super::validation::validate_expression(&rule.expression).is_ok(),
            "invalid expression at position {}",
            i + 1
        );
        let expression =
            pingwaf_waf::rules::parse_expression(&rule.expression)?;
        anyhow::ensure!(
            expression.ip_group_keys().is_empty(),
            "subscription rules must be self-contained"
        );
    }
    Ok(rules)
}

fn parse_body(bytes: &[u8]) -> anyhow::Result<Vec<Rule>> {
    anyhow::ensure!(bytes.len() <= MAX_BODY, "subscription too large");
    let mut document: Value = serde_json::from_slice(bytes)?;
    if let Some(map) = document.as_object_mut() {
        document = map
            .remove("rules")
            .ok_or_else(|| anyhow::anyhow!("missing rules array"))?;
    }
    validate_rules(document)
}

fn url(raw: &str) -> anyhow::Result<reqwest::Url> {
    anyhow::ensure!(raw.len() <= 2048, "source URL too long");
    let parsed = reqwest::Url::parse(raw)?;
    anyhow::ensure!(
        parsed.scheme() == "https"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.port_or_known_default() == Some(443)
            && parsed.fragment().is_none()
            && parsed.query().is_none(),
        "use public HTTPS without credentials, query, fragment or a custom port"
    );
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing host"))?
        .trim_matches(['[', ']']);
    anyhow::ensure!(
        if let Ok(ip) = host.parse::<IpAddr>() {
            !is_ip_blocked_for_fetch(ip)
        } else {
            !crate::notify::login_anomaly::is_private_hostname(host)
                && host.contains('.')
        },
        "non-public source host"
    );
    Ok(parsed)
}

async fn download(raw: &str) -> anyhow::Result<Vec<u8>> {
    let parsed = url(raw)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing host"))?
        .trim_matches(['[', ']']);
    let addresses: Vec<_> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, 443)),
    )
    .await??
    .take(32)
    .collect();
    anyhow::ensure!(
        !addresses.is_empty()
            && addresses.iter().all(|a| !is_ip_blocked_for_fetch(a.ip())),
        "source resolves to a non-public address"
    );
    // Pin the checked addresses for this request. No second DNS resolution,
    // environment proxy, redirects, or user-specified transport settings.
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addresses)
        .user_agent(concat!("PingWAF/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(25))
        .build()?;
    let response = client
        .get(parsed)
        .send()
        .await
        .map_err(|e| e.without_url())?;
    bounded_body(response, MAX_BODY).await
}

pub(crate) fn valid_snapshot(value: &Value) -> bool {
    let Ok(row) = serde_json::from_value::<feeds::Model>(value.clone()) else {
        return false;
    };
    valid_config(&row)
        && match row.kind.as_str() {
            "json" => validate_rules(row.rules).is_ok(),
            "crs" => row.rules == json!([]),
            _ => false,
        }
}

fn valid_config(row: &feeds::Model) -> bool {
    !row.name.trim().is_empty()
        && row.name.len() <= 100
        && !row.name.chars().any(char::is_control)
        && mode::is_valid(&row.mode)
        && (60..=10080).contains(&row.interval_minutes)
        && match row.kind.as_str() {
            "crs" => {
                row.source_url.is_none()
                    && row.auto_update
                    && row.interval_minutes == 1440
            },
            "json" => row.source_url.as_deref().is_some_and(|s| url(s).is_ok()),
            _ => false,
        }
}

fn public(row: feeds::Model) -> Value {
    let mut version = row.version;
    let mut checksum = row.checksum;
    let mut count = row.rules.as_array().map_or(0, Vec::len);
    if row.kind == "crs" {
        if let Some(crs) = assets::crs() {
            version = Some(crs.version.clone());
            checksum = Some(crs.file.sha256.clone());
            count = crs.count;
        } else {
            version = None;
            checksum = None;
        }
    }
    json!({"id":row.id, "name":row.name,"kind":row.kind,"mode":row.mode,
        "source_url":row.source_url,"auto_update":row.auto_update,"interval_minutes":row.interval_minutes,
        "version":version,"checksum":checksum,"rule_count":count,"rules":row.rules,
        "last_checked_at":row.last_checked_at,"last_synced_at":row.last_synced_at,"last_error":row.last_error})
}

async fn list(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site): Path<String>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let site = parse_uuid(&site, "site id")?;
    load_site_read(&state.db, site, &current).await?;
    let rows = feeds::Entity::find()
        .filter(feeds::Column::SiteId.eq(site))
        .order_by_asc(feeds::Column::Name)
        .all(&state.db)
        .await?;
    let mut views: Vec<_> = rows.into_iter().map(public).collect();
    if let Some(view) = views.iter_mut().find(|v| v["kind"] == "crs") {
        let serving = crate::grpc::agents_serving_site(&state.db, site).await?;
        let (synced, online) = state
            .agents
            .coverage("crs", view["checksum"].as_str(), Some(&serving))
            .await;
        view["edges_synced"] = json!(synced);
        view["edges_online"] = json!(online);
    }
    Ok(Json(views))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    kind: String,
    name: String,
    source_url: Option<String>,
    #[serde(default = "monitor")]
    mode: String,
    #[serde(default = "automatic")]
    auto_update: bool,
    #[serde(default = "daily")]
    interval_minutes: i32,
}

async fn create(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site): Path<String>,
    Json(body): Json<Create>,
) -> Result<Json<Value>, ApiError> {
    let site = parse_uuid(&site, "site id")?;
    load_site_write(&state.db, site, &current).await?;
    let mut row = feeds::Model {
        id: Uuid::new_v4(),
        site_id: site,
        kind: body.kind,
        name: body.name.trim().into(),
        source_url: body.source_url,
        mode: body.mode,
        auto_update: body.auto_update,
        interval_minutes: body.interval_minutes,
        version: None,
        checksum: None,
        rules: json!([]),
        last_synced_at: None,
        last_checked_at: None,
        last_error: None,
        updated_at: Utc::now(),
    };
    if !valid_config(&row) {
        return Err(ApiError::BadRequest(
            "invalid rule subscription settings or source".into(),
        ));
    }
    // Nothing is armed until the entire candidate compiles.
    fetch(&mut row, false).await?;
    let txn = state.db.begin().await?;
    site::Entity::find_by_id(site)
        .lock_exclusive()
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("site not found".into()))?;
    let count = feeds::Entity::find()
        .filter(feeds::Column::SiteId.eq(site))
        .count(&txn)
        .await?;
    if count >= MAX_FEEDS {
        return Err(ApiError::BadRequest(
            "at most eight subscriptions per site".into(),
        ));
    }
    let mut duplicate =
        sea_orm::Condition::any().add(feeds::Column::Name.eq(&row.name));
    if row.kind == "crs" {
        duplicate = duplicate.add(feeds::Column::Kind.eq("crs"));
    }
    if feeds::Entity::find()
        .filter(feeds::Column::SiteId.eq(site))
        .filter(duplicate)
        .one(&txn)
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "this subscription already exists".into(),
        ));
    }
    let row = feeds::ActiveModel::from(row).insert(&txn).await?;
    txn.commit().await?;
    publish(&state, site, Some(&current.email)).await?;
    Ok(Json(public(row)))
}

async fn owned(
    state: &AppState,
    current: &AuthUser,
    ids: (String, String),
) -> Result<feeds::Model, ApiError> {
    let site = parse_uuid(&ids.0, "site id")?;
    load_site_write(&state.db, site, current).await?;
    feeds::Entity::find_by_id(parse_uuid(&ids.1, "subscription id")?)
        .filter(feeds::Column::SiteId.eq(site))
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("subscription not found".into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    mode: String,
    auto_update: bool,
    interval_minutes: i32,
}

async fn change(
    State(state): State<AppState>,
    current: AuthUser,
    Path(ids): Path<(String, String)>,
    Json(change): Json<Change>,
) -> Result<Json<Value>, ApiError> {
    let mut row = owned(&state, &current, ids).await?;
    row.mode = change.mode;
    row.interval_minutes = change.interval_minutes;
    row.auto_update = change.auto_update;
    if !valid_config(&row) {
        return Err(ApiError::BadRequest("invalid subscription policy".into()));
    }
    let mut active: feeds::ActiveModel = row.clone().into();
    active.mode = Set(row.mode);
    active.interval_minutes = Set(row.interval_minutes);
    active.auto_update = Set(row.auto_update);
    active.updated_at = Set(Utc::now());
    let updated = active.update(&state.db).await?;
    publish(&state, row.site_id, Some(&current.email)).await?;
    Ok(Json(public(updated)))
}

async fn remove(
    State(state): State<AppState>,
    current: AuthUser,
    Path(ids): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let row = owned(&state, &current, ids).await?;
    feeds::Entity::delete_by_id(row.id)
        .filter(feeds::Column::SiteId.eq(row.site_id))
        .exec(&state.db)
        .await?;
    publish(&state, row.site_id, Some(&current.email)).await?;
    Ok(Json(json!({"removed":true})))
}

async fn sync(
    State(state): State<AppState>,
    current: AuthUser,
    Path(ids): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let row = owned(&state, &current, ids).await?;
    let updated = refresh(&state, row, Some(&current.email), true).await?;
    Ok(Json(public(updated)))
}

async fn fetch(row: &mut feeds::Model, force: bool) -> Result<(), ApiError> {
    let _permit = FETCHES.try_acquire().map_err(|_| {
        ApiError::TooManyRequests("subscription refresh in progress".into())
    })?;
    let invalid = |e: anyhow::Error| {
        ApiError::BadGateway(e.to_string().chars().take(256).collect())
    };
    if row.kind == "crs" {
        let asset = match assets::crs().filter(|_| !force) {
            Some(asset) => asset,
            None => assets::refresh_crs().await.map_err(invalid)?,
        };
        row.version = Some(asset.version.clone());
        row.checksum = Some(asset.file.sha256.clone());
    } else {
        let bytes = download(row.source_url.as_deref().unwrap_or_default())
            .await
            .map_err(invalid)?;
        let (rules, hash) = tokio::task::spawn_blocking(move || {
            let hash = pingwaf_waf::crs::digest(&bytes);
            parse_body(&bytes).map(|rules| (rules, hash))
        })
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .map_err(invalid)?;
        row.version = Some(hash[..12].to_owned());
        row.checksum = Some(hash);
        row.rules = json!(rules);
    }
    row.last_synced_at = Some(Utc::now());
    row.last_checked_at = row.last_synced_at;
    row.last_error = None;
    Ok(())
}

async fn refresh(
    state: &AppState,
    mut row: feeds::Model,
    actor: Option<&str>,
    force: bool,
) -> Result<feeds::Model, ApiError> {
    let old_hash = row.checksum.clone();
    let result = fetch(&mut row, force).await;
    let changed = result.is_ok() && old_hash != row.checksum;
    // Do not replay a stale snapshot after an in-flight delete, restore or edit.
    let txn = state.db.begin().await?;
    let live = feeds::Entity::find_by_id(row.id)
        .lock_exclusive()
        .one(&txn)
        .await?
        .filter(|live| {
            live.site_id == row.site_id
                && live.updated_at == row.updated_at
                && live.source_url == row.source_url
        })
        .ok_or_else(|| {
            ApiError::Conflict("subscription changed during refresh".into())
        })?;
    let mut active: feeds::ActiveModel = live.into();
    active.last_checked_at = Set(Some(Utc::now()));
    active.updated_at = Set(Utc::now());
    match &result {
        Ok(()) => {
            active.rules = Set(row.rules);
            active.version = Set(row.version);
            active.checksum = Set(row.checksum);
            active.last_synced_at = Set(row.last_synced_at);
            active.last_error = Set(None);
        },
        Err(error) => {
            active.last_error =
                Set(Some(error.to_string().chars().take(256).collect()))
        },
    }
    let updated = active.update(&txn).await?;
    txn.commit().await?;
    result?;
    if changed {
        publish(state, row.site_id, actor).await?;
    }
    Ok(updated)
}

async fn publish(
    state: &AppState,
    site: Uuid,
    actor: Option<&str>,
) -> Result<(), ApiError> {
    touch_site(state, site).await?;
    notify_config_changed(state, site, actor).await;
    Ok(())
}

pub(crate) async fn append_rules(
    db: &DatabaseConnection,
    site: Uuid,
    waf: &mut WafConfig,
) -> Result<(), sea_orm::DbErr> {
    let rows = feeds::Entity::find()
        .filter(feeds::Column::SiteId.eq(site))
        .filter(feeds::Column::Mode.ne(mode::OFF))
        .order_by_asc(feeds::Column::Id)
        .limit(MAX_FEEDS)
        .all(db)
        .await?;
    for row in rows {
        if row.kind == "crs" {
            waf.crs_mode = row.mode;
        } else if let Ok(rules) = serde_json::from_value::<Vec<Rule>>(row.rules)
        {
            for rule in rules.into_iter().take(MAX_RULES) {
                if !matches!(
                    rule.action.as_str(),
                    "log" | "block" | "challenge" | "js_challenge"
                ) {
                    continue;
                }
                let id = pingwaf_waf::crs::digest(rule.name.as_bytes());
                waf.custom_rules.push(WafRule {
                    id: format!("sub-{}-{}", row.id, &id[..16]),
                    name: rule.name,
                    expression: rule.expression,
                    action: action::to_proto(&rule.action),
                    severity: rule.severity,
                    enabled: true,
                    mode: mode::to_proto(&row.mode),
                    priority: 1000,
                    ..Default::default()
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn start_updates(state: AppState) {
    tokio::spawn(async move {
        loop {
            if let Err(error) = sync_due(&state).await {
                tracing::warn!(%error,"subscription scan failed");
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    });
}

async fn sync_due(state: &AppState) -> Result<(), sea_orm::DbErr> {
    use sea_orm::{DatabaseBackend, FromQueryResult, Statement};
    let rows=feeds::Model::find_by_statement(Statement::from_sql_and_values(DatabaseBackend::Postgres,r#"
        SELECT * FROM rule_subscriptions WHERE auto_update AND mode <> 'off' AND
        (last_checked_at IS NULL OR last_checked_at + make_interval(mins => CASE WHEN last_error IS NULL THEN interval_minutes ELSE 60 END) <= now()
         OR (kind='crs' AND $1 AND last_error IS NULL))
        ORDER BY last_checked_at NULLS FIRST, id LIMIT 32
    "#,[assets::crs().is_none().into()])).all(&state.db).await?;
    let mut checked_crs = false;
    let mut failed_crs = false;
    for row in rows {
        let crs = row.kind == "crs";
        if crs && failed_crs {
            continue;
        }
        let force = crs && !checked_crs;
        let id = row.id;
        let result = refresh(state, row, None, force).await;
        if crs {
            checked_crs = true;
            failed_crs = result.is_err();
        }
        if let Err(error) = result {
            tracing::warn!(%id, ?error,"rule subscription failed, previous rules retained");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn feed_is_validated_as_one_unit() {
        let good = json!({"name":"Health check","expression":r#"http.request.uri.path eq "/health""#});
        let ok =
            parse_body(&serde_json::to_vec(&json!({"rules":[good]})).unwrap())
                .unwrap();
        assert_eq!(ok[0].severity, 3);
        for invalid in [
            json!([]),
            json!([good, good]),
            json!([good,{"name":"Bad","expression":"("}]),
            json!([{"name":"Bad","expression":"true","action":"allow"}]),
            json!([{"name":"Bad","expression":"true","skip_rule_id":"1"}]),
        ] {
            assert!(validate_rules(invalid).is_err());
        }
    }
    #[test]
    fn sources_are_https_and_public() {
        for source in [
            "http://example.org/rules",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://user@example.org/",
            "https://example.org?key=secret",
            "https://metadata.google.internal/",
        ] {
            assert!(url(source).is_err(), "{source}");
        }
        assert!(url("https://example.org/rules.json").is_ok());
    }
}
