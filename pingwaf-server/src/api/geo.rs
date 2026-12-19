//! Geo restriction management: per-site geographic blocking/allowing.

use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::Json;
use axum::Router;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set, Value,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::capabilities;
use crate::api::common::{
    load_site_read, load_site_write, parse_uuid, query_all,
};
use crate::api::error::ApiError;
use crate::api::sites::touch_site;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::notify_config_changed;
use crate::models::{action, geo_rules, site};

/// Valid geo modes.
mod geo_mode {
    pub const BLOCK_LIST: &str = "block_list";
    pub const ALLOW_LIST: &str = "allow_list";

    pub fn is_valid(mode: &str) -> bool {
        matches!(mode, BLOCK_LIST | ALLOW_LIST)
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateGeoRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub countries: Option<Vec<String>>,
    #[serde(default)]
    pub blocked_asns: Option<Vec<String>>,
    #[serde(default)]
    pub block_unknown: Option<bool>,
    #[serde(default)]
    pub action: Option<String>,
    /// Empty = the whole site.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub match_type: Option<String>,
}

/// How far back the country statistics look.
const STATS_WINDOW_HOURS: i64 = 24;
/// Countries returned by the statistics endpoint.
const STATS_LIMIT: i64 = 20;

/// One country's request count over the trailing window.
#[derive(Debug, Serialize)]
pub struct CountryStat {
    pub country_code: String,
    pub requests: i64,
    /// Recorded security block events in the same window.
    /// Drives the globe's threat layer.
    pub blocked: i64,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/sites/{site_id}/geo", get(get_geo).put(update_geo))
        .route("/sites/{site_id}/geo/stats", get(geo_stats))
        .route("/geo/global-stats", get(geo_global_stats))
}

/// Query parameters for the cross-site country statistics.
#[derive(Debug, Deserialize)]
pub struct GeoStatsQuery {
    /// Look-back window in hours (default 24, capped at 31 days).
    pub hours: Option<i64>,
    /// Maximum number of countries returned (the world map wants far more
    /// granularity than the per-site top-20 bar chart).
    pub limit: Option<i64>,
}

/// `GET /api/v1/sites/{site_id}/geo/stats`
///
/// Requests per country over the last 24 hours, for the bar chart next to the
/// policy editor. Traffic whose country could not be resolved is skipped.
async fn geo_stats(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<CountryStat>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;

    let since =
        chrono::Utc::now() - chrono::Duration::hours(STATS_WINDOW_HOURS);
    country_stats(
        &state,
        "site_id = $1 AND timestamp >= $2",
        vec![id.into(), since.into()],
        STATS_LIMIT,
    )
    .await
}

/// `GET /api/v1/geo/global-stats`
///
/// Requests per country over the trailing window, aggregated across every
/// site the caller may see (administrators: all sites; tenants: the sites
/// they own). Drives the world map on the global traffic page.
async fn geo_global_stats(
    State(state): State<AppState>,
    current: AuthUser,
    Query(params): Query<GeoStatsQuery>,
) -> Result<Json<Vec<CountryStat>>, ApiError> {
    const MAX_HOURS: i64 = 31 * 24;
    const MAX_COUNTRIES: i64 = 250;

    let hours = params
        .hours
        .unwrap_or(STATS_WINDOW_HOURS)
        .clamp(1, MAX_HOURS);
    let limit = params.limit.unwrap_or(100).clamp(1, MAX_COUNTRIES);
    let since = chrono::Utc::now() - chrono::Duration::hours(hours);

    // Same visibility rule the config-push path uses: administrators see
    // everything, tenants see the sites they own.
    let mut scope = "timestamp >= $1".to_string();
    let mut values: Vec<Value> = vec![since.into()];
    if !current.is_admin() {
        let owned: Vec<site::Model> = site::Entity::find()
            .filter(site::Column::UserId.eq(current.id))
            .all(&state.db)
            .await?;
        if owned.is_empty() {
            return Ok(Json(Vec::new()));
        }
        let placeholders: Vec<String> =
            (2..=owned.len() + 1).map(|n| format!("${n}")).collect();
        scope
            .push_str(&format!(" AND site_id IN ({})", placeholders.join(",")));
        for s in &owned {
            values.push(s.id.into());
        }
    }
    country_stats(&state, &scope, values, limit).await
}

/// Apply the same time and site scope to traffic and security events.
async fn country_stats(
    state: &AppState,
    scope: &str,
    mut values: Vec<Value>,
    limit: i64,
) -> Result<Json<Vec<CountryStat>>, ApiError> {
    let country_scope =
        format!("{scope} AND country_code IS NOT NULL AND country_code <> ''");
    let limit_parameter = values.len() + 1;
    let sql = format!(
        "WITH traffic AS ( \
             SELECT country_code, COUNT(*) AS requests FROM access_logs \
             WHERE {country_scope} GROUP BY country_code \
         ), blocks AS ( \
             SELECT country_code, COUNT(*) AS blocked FROM security_events \
             WHERE {country_scope} AND action = 'block' GROUP BY country_code \
         ) \
         SELECT country_code, COALESCE(traffic.requests, 0) AS requests, \
                COALESCE(blocks.blocked, 0) AS blocked \
         FROM traffic FULL JOIN blocks USING (country_code) \
         ORDER BY requests DESC, blocked DESC, country_code ASC LIMIT ${limit_parameter}"
    );
    values.push(limit.into());

    let rows = query_all(&state.db, &sql, values).await?;

    Ok(Json(
        rows.iter()
            .map(|row| CountryStat {
                country_code: row
                    .try_get::<String>("", "country_code")
                    .unwrap_or_default(),
                requests: row
                    .try_get::<i64>("", "requests")
                    .unwrap_or_default(),
                blocked: row.try_get::<i64>("", "blocked").unwrap_or_default(),
            })
            .collect(),
    ))
}

/// `GET /api/v1/sites/{site_id}/geo`
async fn get_geo(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<geo_rules::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;

    let row = find_or_create(&state, id).await?;
    Ok(Json(row))
}

/// `PUT /api/v1/sites/{site_id}/geo`
async fn update_geo(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Json(payload): Json<UpdateGeoRequest>,
) -> Result<Json<geo_rules::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_write(&state.db, id, &current).await?;

    let row = find_or_create(&state, id).await?;
    let stored_path = row.path.clone();
    let stored_match_type = row.match_type.clone();
    let mut active: geo_rules::ActiveModel = row.into();

    if let Some(enabled) = payload.enabled {
        active.enabled = Set(enabled);
    }
    if let Some(mode) = payload.mode {
        if !geo_mode::is_valid(&mode) {
            return Err(ApiError::BadRequest(format!(
                "invalid geo mode '{mode}'; expected block_list or allow_list"
            )));
        }
        active.mode = Set(mode);
    }
    if let Some(countries) = payload.countries {
        let normalised: Vec<String> = countries
            .iter()
            .map(|c| c.trim().to_uppercase())
            .filter(|c| {
                c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic())
            })
            .collect();
        active.countries = Set(normalised);
    }
    if let Some(asns) = payload.blocked_asns {
        let normalised: Vec<String> = asns
            .iter()
            .map(|a| a.trim().to_uppercase())
            .filter(|a| !a.is_empty())
            .collect();
        if normalised.len() > 4096
            || normalised.iter().any(|v| {
                let digits = v.strip_prefix("AS").unwrap_or(v);
                !digits.bytes().all(|b| b.is_ascii_digit())
                    || !matches!(digits.parse::<u32>(), Ok(1..))
            })
        {
            return Err(ApiError::BadRequest(
                "expected up to 4096 ASN numbers between 1 and 4294967295"
                    .into(),
            ));
        }
        active.blocked_asns = Set(normalised);
    }
    if let Some(block_unknown) = payload.block_unknown {
        active.block_unknown = Set(block_unknown);
    }
    if let Some(action_str) = payload.action {
        if !action::is_valid_geo(&action_str) {
            return Err(ApiError::BadRequest(format!(
                "invalid geo action '{action_str}'; expected block, challenge, js_challenge or basic_auth"
            )));
        }
        active.action = Set(action_str);
    }
    if payload.path.is_some() || payload.match_type.is_some() {
        let (path, match_type) =
            crate::api::path_exceptions::validate_optional_path(
                payload.path.as_deref().unwrap_or(&stored_path),
                // A partial update that only rewrites `path` must keep the
                // stored scope type: falling back to `None` here let
                // `validate_optional_path` default the pair to `prefix`, which
                // silently downgraded a regex scope (and skipped the
                // capability gate, which then saw `prefix`).
                Some(
                    payload
                        .match_type
                        .as_deref()
                        .unwrap_or(stored_match_type.as_str()),
                ),
            )?;
        // The gate sees the effective scope (after merging onto the stored
        // row), not the raw payload — a partial update that only sends `path`
        // inherits the stored `match_type`.
        capabilities::ensure_attached_scope_supported(
            &state.db,
            id,
            Some(&path),
            &match_type,
        )
        .await?;
        active.path = Set(path);
        active.match_type = Set(match_type);
    }
    active.updated_at = Set(chrono::Utc::now());

    let updated = active.update(&state.db).await?;
    tracing::info!(site_id = %id, "geo rules updated");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok(Json(updated))
}

/// Finds the geo_rules row for a site, creating a default one if absent.
async fn find_or_create(
    state: &AppState,
    site_id: Uuid,
) -> Result<geo_rules::Model, ApiError> {
    if let Some(row) = geo_rules::Entity::find()
        .filter(geo_rules::Column::SiteId.eq(site_id))
        .one(&state.db)
        .await?
    {
        return Ok(row);
    }

    let now = chrono::Utc::now();
    let model = geo_rules::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site_id),
        enabled: Set(false),
        mode: Set(geo_mode::BLOCK_LIST.to_string()),
        countries: Set(Vec::new()),
        blocked_asns: Set(Vec::new()),
        block_unknown: Set(false),
        action: Set(action::BLOCK.to_string()),
        path: Set(String::new()),
        match_type: Set("prefix".to_string()),
        updated_at: Set(now),
    }
    .insert(&state.db)
    .await?;

    Ok(model)
}
