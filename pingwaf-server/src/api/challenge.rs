//! Challenge/CC protection settings management per site.

use axum::extract::{Path, State};
use axum::routing::get;
use axum::Json;
use axum::Router;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::common::{load_site_read, load_site_write, parse_uuid};
use crate::api::error::ApiError;
use crate::api::sites::touch_site;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::notify_config_changed;
use crate::models::challenge_settings;

/// Valid challenge levels.
pub mod challenge_level {
    pub const NONE: &str = "none";
    pub const NON_INTERACTIVE: &str = "non_interactive";
    pub const MANAGED: &str = "managed";
    pub const INTERACTIVE: &str = "interactive";

    pub fn is_valid(level: &str) -> bool {
        matches!(level, NONE | NON_INTERACTIVE | MANAGED | INTERACTIVE)
    }

    /// Maps to proto `ChallengeLevel` enum.
    pub fn to_proto(level: &str) -> i32 {
        match level {
            NONE => 0,
            NON_INTERACTIVE => 1,
            MANAGED => 2,
            INTERACTIVE => 3,
            _ => 1,
        }
    }
}

#[derive(Debug, Deserialize)]
// axum 0.8 maps a serde `deny_unknown_fields` rejection to **422
// Unprocessable Entity** (not 400), with a plain-text body — keep any
// documentation of this endpoint aligned with that.
#[serde(deny_unknown_fields)]
pub struct UpdateChallengeRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub under_attack_mode: Option<bool>,
    pub url_cc_rules: Option<Vec<pingwaf_proto::UrlCcRule>>,
    pub url_cc_if_updated_at: Option<chrono::DateTime<chrono::Utc>>,
    pub adaptive_enabled: Option<bool>,
    pub adaptive_enforce_extra_signals: Option<bool>,
    pub adaptive_min_rps: Option<i32>,
    pub adaptive_latency_ms: Option<i32>,
    pub adaptive_error_percent: Option<i32>,
    #[serde(default)]
    pub default_level: Option<String>,
    #[serde(default)]
    pub clearance_duration_secs: Option<i32>,
    #[serde(default)]
    pub rate_threshold: Option<i32>,
    #[serde(default)]
    pub exempt_paths: Option<Vec<String>>,
    #[serde(default)]
    pub browser_integrity_check: Option<bool>,
    #[serde(default)]
    pub tls_fingerprint_check: Option<bool>,
    /// Proof-of-work difficulty a quiet visitor solves (leading zero bits).
    #[serde(default)]
    pub base_difficulty: Option<i32>,
    /// Ceiling adaptive difficulty may rise to under pressure.
    #[serde(default)]
    pub max_difficulty: Option<i32>,
    /// Challenge pages issued per host+IP per 60-second window.
    #[serde(default)]
    pub issue_limit_per_min: Option<i32>,
    /// Solution submissions accepted per host+IP per 60-second window.
    #[serde(default)]
    pub verify_limit_per_min: Option<i32>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/sites/{site_id}/challenge",
            get(get_challenge).put(update_challenge),
        )
        .route("/sites/{site_id}/challenge/status", get(status))
        .route(
            "/sites/{site_id}/challenge/random-path-status",
            get(random_path_status),
        )
        .route(
            "/sites/{site_id}/challenge/url-status",
            get(super::url_cc::status),
        )
        .route(
            "/sites/{site_id}/challenge/hot-paths",
            get(super::url_cc::hot_paths),
        )
}

async fn random_path_status(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;
    Ok(Json(state.cache_status.random_path(id).await))
}

async fn status(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;
    Ok(Json(state.cache_status.adaptive(id).await))
}

/// `GET /api/v1/sites/{site_id}/challenge`
async fn get_challenge(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<challenge_settings::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;

    let row = find_or_create(&state, id).await?;
    Ok(Json(row))
}

/// `PUT /api/v1/sites/{site_id}/challenge`
async fn update_challenge(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Json(payload): Json<UpdateChallengeRequest>,
) -> Result<Json<challenge_settings::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_write(&state.db, id, &current).await?;

    let row = find_or_create(&state, id).await?;
    // The current row is kept for cross-field validation: a partial update
    // must be checked against the values it does not touch.
    let existing = row.clone();
    let mut active: challenge_settings::ActiveModel = row.into();

    if let Some(enabled) = payload.enabled {
        active.enabled = Set(enabled);
    }
    if let Some(uam) = payload.under_attack_mode {
        active.under_attack_mode = Set(uam);
        // Under-attack mode is meaningless without the challenge gate: the
        // engine short-circuits to Pass when `enabled` is false, so turning
        // the banner on forces the gate on. Turning it off leaves `enabled`
        // alone — the operator may still want plain CC protection.
        if uam {
            active.enabled = Set(true);
        }
    }
    if let Some(rules) = payload.url_cc_rules {
        super::url_cc::validate(&rules).map_err(ApiError::BadRequest)?;
        active.url_cc_rules = Set(serde_json::json!(rules));
    }
    if let Some(enabled) = payload.adaptive_enforce_extra_signals {
        active.adaptive_enforce_extra_signals = Set(enabled);
    }
    if let Some(enabled) = payload.adaptive_enabled {
        active.adaptive_enabled = Set(enabled);
    }
    for (name, value, min, max) in [
        ("adaptive_min_rps", payload.adaptive_min_rps, 1, 10_000_000),
        (
            "adaptive_latency_ms",
            payload.adaptive_latency_ms,
            20,
            60_000,
        ),
        (
            "adaptive_error_percent",
            payload.adaptive_error_percent,
            1,
            100,
        ),
    ] {
        if value.is_some_and(|v| !(min..=max).contains(&v)) {
            return Err(ApiError::BadRequest(format!(
                "{name} must be between {min} and {max}"
            )));
        }
    }
    if let Some(value) = payload.adaptive_min_rps {
        active.adaptive_min_rps = Set(value);
    }
    if let Some(value) = payload.adaptive_latency_ms {
        active.adaptive_latency_ms = Set(value);
    }
    if let Some(value) = payload.adaptive_error_percent {
        active.adaptive_error_percent = Set(value);
    }
    if let Some(level) = payload.default_level {
        if !challenge_level::is_valid(&level) {
            return Err(ApiError::BadRequest(format!(
                "invalid challenge level '{level}'; expected none, non_interactive, managed, interactive"
            )));
        }
        active.default_level = Set(level);
    }
    if let Some(duration) = payload.clearance_duration_secs {
        if !(60..=86400).contains(&duration) {
            return Err(ApiError::BadRequest(
                "clearance_duration_secs must be between 60 and 86400"
                    .to_string(),
            ));
        }
        active.clearance_duration_secs = Set(duration);
    }
    if let Some(threshold) = payload.rate_threshold {
        if !(1..=10_000_000).contains(&threshold) {
            return Err(ApiError::BadRequest(
                "rate_threshold must be between 1 and 10000000".to_string(),
            ));
        }
        active.rate_threshold = Set(threshold);
    }
    if let Some(paths) = payload.exempt_paths {
        active.exempt_paths = Set(validate_exempt_paths(&paths)?);
    }
    if let Some(bic) = payload.browser_integrity_check {
        active.browser_integrity_check = Set(bic);
    }
    if let Some(tls) = payload.tls_fingerprint_check {
        active.tls_fingerprint_check = Set(tls);
    }
    if let Some(base) = payload.base_difficulty {
        validate_difficulty("base_difficulty", base)?;
        active.base_difficulty = Set(base);
    }
    if let Some(max) = payload.max_difficulty {
        validate_difficulty("max_difficulty", max)?;
        active.max_difficulty = Set(max);
    }
    if payload.base_difficulty.is_some() || payload.max_difficulty.is_some() {
        validate_difficulty_pair(
            payload.base_difficulty.unwrap_or(existing.base_difficulty),
            payload.max_difficulty.unwrap_or(existing.max_difficulty),
        )?;
    }
    if let Some(limit) = payload.issue_limit_per_min {
        validate_limit_per_min("issue_limit_per_min", limit)?;
        active.issue_limit_per_min = Set(limit);
    }
    if let Some(limit) = payload.verify_limit_per_min {
        validate_limit_per_min("verify_limit_per_min", limit)?;
        active.verify_limit_per_min = Set(limit);
    }
    active.updated_at = Set(chrono::Utc::now());

    // An editor replaces the ordered rule list. Check the revision in
    // the same UPDATE so a stale dialog cannot erase another editor's work.
    let updated = if let Some(expected) = payload.url_cc_if_updated_at {
        challenge_settings::Entity::update_many()
            .set(active)
            .filter(challenge_settings::Column::SiteId.eq(id))
            .filter(challenge_settings::Column::UpdatedAt.eq(expected))
            .exec_with_returning(&state.db)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                ApiError::Conflict(
                    "URL CC configuration changed. Refresh before saving."
                        .into(),
                )
            })?
    } else {
        active.update(&state.db).await?
    };
    tracing::info!(site_id = %id, "challenge settings updated");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok(Json(updated))
}

/// Match only parameters owned by the saved policy. User-supplied method
/// and path strings are always bind parameters. The original list index is
/// the only label returned to the edge, including for overlapping prefixes.
fn history_scope(
    policy: &pingwaf_proto::UrlCcPolicy,
    values: &mut Vec<sea_orm::Value>,
) -> String {
    let mut rules: Vec<_> = policy
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled)
        .collect();
    rules.sort_by_key(|(_, r)| std::cmp::Reverse(r.precedence()));
    let mut sql = String::from("CASE");
    for (index, rule) in rules {
        sql.push_str(" WHEN ");
        if rule.method != "*" {
            values.push(rule.method.clone().into());
            sql.push_str(&format!("method=${} AND ", values.len()));
        }
        values.push(rule.path.clone().into());
        let path = values.len();
        if rule.match_type == "exact" {
            sql.push_str(&format!("path=${path}"));
        } else {
            sql.push_str(&format!("(path=${path} OR starts_with(path, rtrim(${path},'/') || '/'))"));
        }
        // Higher-priority static rules shadow a parent adaptive prefix.
        let group = if rule.min_rps > 0 { index as i32 } else { -2 };
        sql.push_str(&format!(" THEN {group}"));
    }
    sql.push_str(" ELSE -2 END");
    sql
}

/// Seed only cold edges. One capped query computes all enabled URL
/// baselines along with the site, regardless of rule count.
pub(crate) async fn historical_baseline(
    db: &sea_orm::DatabaseConnection,
    site: Uuid,
    agent: Uuid,
    revision: i64,
) -> Result<pingwaf_proto::CcBaselineReply, sea_orm::DbErr> {
    static PERMITS: tokio::sync::Semaphore =
        tokio::sync::Semaphore::const_new(2);
    let Ok(_permit) = PERMITS.try_acquire() else {
        return Ok(Default::default());
    };
    let Some(cfg) = challenge_settings::Entity::find()
        .filter(challenge_settings::Column::SiteId.eq(site))
        .filter(challenge_settings::Column::Enabled.eq(true))
        .one(db)
        .await?
    else {
        return Ok(Default::default());
    };
    let policy = super::url_cc::policy(&cfg).filter(|p| {
        revision != 0
            && p.revision == revision
            && p.rules.iter().any(|r| r.enabled && r.min_rps > 0)
    });
    if !cfg.adaptive_enabled && policy.is_none() {
        return Ok(Default::default());
    }
    let mut values = vec![
        site.into(),
        agent.into(),
        i64::from(cfg.adaptive_error_percent).into(),
        cfg.adaptive_latency_ms.into(),
    ];
    let (paths, scope, groups) = if let Some(p) = &policy {
        (",method,CASE WHEN octet_length(path)<=512 THEN split_part(path,'?',1) END AS path",
            history_scope(p,&mut values),"GROUPING SETS ((minute,scope),(minute))")
    } else {
        ("", "-1::integer".to_owned(), "minute,scope")
    };
    let sql = format!(
        r#"
        WITH samples AS MATERIALIZED (
          SELECT a.*, min(timestamp) OVER (PARTITION BY w.finish) AS oldest
          FROM (VALUES (date_trunc('minute',now()) - interval '10 minutes'),
                       (date_trunc('minute',now()) - interval '1 day')) w(finish)
          CROSS JOIN LATERAL (
            SELECT agent_id,timestamp,upstream_status,upstream_latency_ms,status_code {paths}
            FROM access_logs WHERE site_id=$1 AND timestamp<w.finish
              AND timestamp>=w.finish-interval '15 minutes'
            ORDER BY timestamp DESC LIMIT 50001
          ) a
        ), classified AS (
          SELECT date_trunc('minute',timestamp) AS minute,{scope} AS scope,
                 upstream_status,upstream_latency_ms,status_code
          FROM samples
          WHERE agent_id=$2 AND timestamp>=date_trunc('minute',oldest)+interval '1 minute'
        ), healthy AS (
          SELECT coalesce(scope,-1) AS rule_id,count(*)/60.0 AS rate,
                 coalesce(avg(upstream_latency_ms),0) AS latency
          FROM classified
          GROUP BY {groups}
          HAVING count(*)>=5 AND
            count(*) FILTER (WHERE coalesce(upstream_status,status_code)>=500
                               OR status_code IN (403,429) OR upstream_status=429)*100 < count(*)*$3
            AND count(*) FILTER (WHERE upstream_status IN (401,403,404,405))*100 < count(*)*60
            AND count(*) FILTER (WHERE upstream_latency_ms >= $4)*100 < count(*)*20
            AND coalesce(avg(upstream_latency_ms),0)<$4
        )
        SELECT rule_id,count(*) AS minutes,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY rate::float8) AS rps,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY latency::float8) AS latency
        FROM healthy WHERE rule_id>=-1 GROUP BY rule_id
    "#
    );
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    let rows = db
        .query_all(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            sql,
            values,
        ))
        .await?;
    let mut out = pingwaf_proto::CcBaselineReply {
        url_policy_revision: policy.as_ref().map_or(0, |p| p.revision),
        ..Default::default()
    };
    for row in rows {
        let key: i32 = row.try_get("", "rule_id")?;
        let minutes = row.try_get::<i64>("", "minutes")? as u32;
        let rps = row.try_get("", "rps")?;
        let latency_ms = row.try_get("", "latency")?;
        if key == -1 {
            if cfg.adaptive_enabled {
                out.minutes = minutes;
                out.rps = rps;
                out.latency_ms = latency_ms;
            }
        } else {
            out.urls.push(pingwaf_proto::UrlCcBaseline {
                rule_index: key as u32,
                minutes,
                rps,
                latency_ms,
            });
        }
    }
    Ok(out)
}
/// Smallest proof-of-work difficulty the API accepts. Below this the work is
/// decorative; the historical default is 20.
const MIN_DIFFICULTY: i32 = 4;
/// Largest proof-of-work difficulty the API accepts. A browser must still be
/// able to finish the work, so even an explicit request is bounded.
const MAX_DIFFICULTY: i32 = 28;
/// Bounds for the per host+IP per-minute limits. Zero is rejected on purpose:
/// "unlimited" is not a value an operator should be able to store by accident,
/// and the data plane reads a stored 0 as "unset, use the default".
const MIN_LIMIT_PER_MIN: i32 = 1;
const MAX_LIMIT_PER_MIN: i32 = 1_000_000;

/// Validates one difficulty setting.
fn validate_difficulty(field: &str, value: i32) -> Result<(), ApiError> {
    if !(MIN_DIFFICULTY..=MAX_DIFFICULTY).contains(&value) {
        return Err(ApiError::BadRequest(format!(
            "{field} must be between {MIN_DIFFICULTY} and {MAX_DIFFICULTY}"
        )));
    }
    Ok(())
}

/// Validates the adaptive range as a pair. A max below the base would make the
/// adaptive step meaningless, so the two are checked together against the
/// values the update leaves in place.
fn validate_difficulty_pair(base: i32, max: i32) -> Result<(), ApiError> {
    if max < base {
        return Err(ApiError::BadRequest(format!(
            "max_difficulty ({max}) must be greater than or equal to base_difficulty ({base})"
        )));
    }
    Ok(())
}

/// Validates one per-minute per-IP limit.
fn validate_limit_per_min(field: &str, value: i32) -> Result<(), ApiError> {
    if !(MIN_LIMIT_PER_MIN..=MAX_LIMIT_PER_MIN).contains(&value) {
        return Err(ApiError::BadRequest(format!(
            "{field} must be between {MIN_LIMIT_PER_MIN} and {MAX_LIMIT_PER_MIN}"
        )));
    }
    Ok(())
}

/// Upper bounds for `exempt_paths`: a path-bypass list is small by nature,
/// and unbounded entries would let a console payload inflate the rule bundle
/// pushed to every agent.
const MAX_EXEMPT_PATHS: usize = 100;
const MAX_EXEMPT_PATH_LEN: usize = 512;

/// Normalises and validates the `exempt_paths` bypass list.
///
/// Entries are trimmed and blanks dropped; each remaining entry must start
/// with `/`, contain no whitespace or control characters, and fit the
/// per-entry and per-list size caps.
fn validate_exempt_paths(paths: &[String]) -> Result<Vec<String>, ApiError> {
    if paths.len() > MAX_EXEMPT_PATHS {
        return Err(ApiError::BadRequest(format!(
            "exempt_paths accepts at most {MAX_EXEMPT_PATHS} entries"
        )));
    }
    let mut normalised = Vec::with_capacity(paths.len());
    for raw in paths {
        let path = raw.trim();
        if path.is_empty() {
            continue;
        }
        if !path.starts_with('/') {
            return Err(ApiError::BadRequest(format!(
                "invalid exempt path '{path}': must start with '/'"
            )));
        }
        if path.len() > MAX_EXEMPT_PATH_LEN {
            return Err(ApiError::BadRequest(format!(
                "invalid exempt path '{path}': at most {MAX_EXEMPT_PATH_LEN} characters"
            )));
        }
        if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ApiError::BadRequest(format!(
                "invalid exempt path '{path}': whitespace and control characters are not allowed"
            )));
        }
        normalised.push(path.to_string());
    }
    Ok(normalised)
}

/// Finds the challenge_settings row for a site, creating a default one if absent.
async fn find_or_create(
    state: &AppState,
    site_id: Uuid,
) -> Result<challenge_settings::Model, ApiError> {
    if let Some(row) = challenge_settings::Entity::find()
        .filter(challenge_settings::Column::SiteId.eq(site_id))
        .one(&state.db)
        .await?
    {
        return Ok(row);
    }

    let now = chrono::Utc::now();
    let model = challenge_settings::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site_id),
        enabled: Set(false),
        under_attack_mode: Set(false),
        url_cc_rules: Set(serde_json::json!([])),
        adaptive_enabled: Set(false),
        adaptive_enforce_extra_signals: Set(false),
        adaptive_min_rps: Set(30),
        adaptive_latency_ms: Set(800),
        adaptive_error_percent: Set(15),
        default_level: Set(challenge_level::NON_INTERACTIVE.to_string()),
        clearance_duration_secs: Set(1800),
        rate_threshold: Set(100),
        exempt_paths: Set(Vec::new()),
        browser_integrity_check: Set(true),
        tls_fingerprint_check: Set(false),
        base_difficulty: Set(20),
        max_difficulty: Set(24),
        issue_limit_per_min: Set(120),
        verify_limit_per_min: Set(300),
        updated_at: Set(now),
    }
    .insert(&state.db)
    .await?;

    Ok(model)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_scopes_are_bound_and_static_scopes_shadow_prefixes() {
        let rules = vec![
            pingwaf_proto::UrlCcRule {
                path: "/orders".into(),
                method: "*".into(),
                match_type: "prefix".into(),
                enabled: true,
                min_rps: 10,
                ..Default::default()
            },
            pingwaf_proto::UrlCcRule {
                path: "/orders/detail".into(),
                method: "GET".into(),
                match_type: "exact".into(),
                enabled: true,
                ip_rpm: 30,
                ..Default::default()
            },
        ];
        let policy = pingwaf_proto::UrlCcPolicy {
            rules,
            ..Default::default()
        };
        let mut values = vec![];
        let case = history_scope(&policy, &mut values);
        assert_eq!(values.len(), 3);
        assert!(!case.contains("/orders"));
        assert!(case.starts_with("CASE WHEN method=$1 AND path=$2 THEN -2"));
        assert!(case.contains("starts_with(path, rtrim($3"));
        assert!(case.contains("THEN 0 ELSE -2"));
    }

    #[test]
    fn exempt_paths_are_trimmed_and_blanks_dropped() {
        let paths =
            validate_exempt_paths(&[" /a ".to_string(), "  ".to_string()])
                .unwrap();
        assert_eq!(paths, vec!["/a".to_string()]);
        assert!(validate_exempt_paths(&[]).unwrap().is_empty());
    }

    #[test]
    fn exempt_paths_must_start_with_slash() {
        assert!(validate_exempt_paths(&["api/health".to_string()]).is_err());
        assert!(validate_exempt_paths(&["*".to_string()]).is_err());
    }

    #[test]
    fn exempt_paths_reject_whitespace_and_control_chars() {
        assert!(
            validate_exempt_paths(&["/a b".to_string()]).is_err(),
            "embedded whitespace is refused"
        );
        assert!(validate_exempt_paths(&["/a\tb".to_string()]).is_err());
        assert!(
            validate_exempt_paths(&["/a\u{7}b".to_string()]).is_err(),
            "control characters are refused"
        );
    }

    #[test]
    fn difficulty_bounds_are_enforced() {
        assert!(validate_difficulty("base_difficulty", 4).is_ok());
        assert!(validate_difficulty("base_difficulty", 20).is_ok());
        assert!(validate_difficulty("max_difficulty", 28).is_ok());
        assert!(validate_difficulty("base_difficulty", 3).is_err());
        assert!(validate_difficulty("max_difficulty", 29).is_err());
        assert!(validate_difficulty("base_difficulty", -1).is_err());
    }

    #[test]
    fn max_difficulty_must_not_undercut_the_base() {
        assert!(validate_difficulty_pair(20, 24).is_ok());
        assert!(validate_difficulty_pair(20, 20).is_ok());
        assert!(validate_difficulty_pair(24, 20).is_err());
    }

    #[test]
    fn per_minute_limits_must_be_positive_and_bounded() {
        assert!(validate_limit_per_min("issue_limit_per_min", 1).is_ok());
        assert!(validate_limit_per_min("issue_limit_per_min", 120).is_ok());
        assert!(validate_limit_per_min(
            "verify_limit_per_min",
            MAX_LIMIT_PER_MIN
        )
        .is_ok());
        // Zero is the data plane's "unset" marker, not an operator value.
        assert!(validate_limit_per_min("issue_limit_per_min", 0).is_err());
        assert!(validate_limit_per_min(
            "verify_limit_per_min",
            MAX_LIMIT_PER_MIN + 1
        )
        .is_err());
    }

    #[test]
    fn exempt_paths_are_size_capped() {
        let long = format!("/{}", "a".repeat(MAX_EXEMPT_PATH_LEN));
        assert!(validate_exempt_paths(&[long]).is_err());

        let many: Vec<String> =
            (0..=MAX_EXEMPT_PATHS).map(|i| format!("/p{i}")).collect();
        assert!(validate_exempt_paths(&many).is_err());
        let ok: Vec<String> =
            (0..MAX_EXEMPT_PATHS).map(|i| format!("/p{i}")).collect();
        assert_eq!(validate_exempt_paths(&ok).unwrap().len(), MAX_EXEMPT_PATHS);
    }
}
