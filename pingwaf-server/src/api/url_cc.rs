//! Per-URL protection and a capped, site-scoped view of recent hot paths.
use super::{
    common::{load_site_read, parse_uuid, query_all},
    error::ApiError,
    state::AppState,
};
use crate::{auth::AuthUser, models::challenge_settings};
use axum::{
    extract::{Path, State},
    Json,
};
use pingwaf_proto::{UrlCcPolicy, UrlCcRule, MAX_URL_CC_RULES};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{json, Value};

pub(super) fn validate(rules: &[UrlCcRule]) -> Result<(), String> {
    if rules.len() > MAX_URL_CC_RULES {
        return Err("at most 32 URL CC rules per site".into());
    }
    let mut scopes = std::collections::HashSet::new();
    for (index, rule) in rules.iter().enumerate() {
        let err = |why: &str| format!("URL CC rule {}: {why}", index + 1);
        if rule.name.trim().is_empty()
            || rule.name.len() > 100
            || rule.name.chars().any(char::is_control)
        {
            return Err(err("expected a name of 1 to 100 bytes"));
        }
        if !matches!(
            rule.method.as_str(),
            "*" | "GET"
                | "HEAD"
                | "POST"
                | "PUT"
                | "PATCH"
                | "DELETE"
                | "OPTIONS"
        ) || !matches!(rule.match_type.as_str(), "exact" | "prefix")
            || !matches!(
                rule.mode.as_str(),
                "monitor" | "throttle" | "challenge"
            )
        {
            return Err(err("unsupported method, match_type or mode"));
        }
        let path = &rule.path;
        if !path.starts_with('/')
            || path.len() > 512
            || path.contains(['?', '#', '*', '\\', '%'])
            || path.chars().any(|c| c.is_control() || c.is_whitespace())
            || (rule.match_type == "prefix"
                && path.len() > 1
                && path.ends_with('/'))
            || pingwaf_waf::normalize::canonical_scope_path(path).as_deref()
                != Some(path.as_str())
        {
            return Err(err("use a canonical path up to 512 bytes without a query, wildcard or fragment"));
        }
        if !scopes.insert((&rule.method, &rule.match_type, path)) {
            return Err(err("duplicate scope"));
        }
        if rule.max_inflight > 1_000_000
            || [rule.ip_rpm, rule.max_rps, rule.min_rps]
                .into_iter()
                .any(|value| value > 10_000_000)
            || (rule.ip_rpm | rule.max_rps | rule.max_inflight | rule.min_rps)
                == 0
        {
            return Err(err(
                "enable at least one limit, within the allowed range",
            ));
        }
    }
    Ok(())
}

pub(crate) fn parse_rules(value: &Value) -> Result<Vec<UrlCcRule>, String> {
    let rules: Vec<UrlCcRule> =
        serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    validate(&rules)?;
    Ok(rules)
}

pub(crate) fn policy(c: &challenge_settings::Model) -> Option<UrlCcPolicy> {
    if !c.enabled {
        return None;
    }
    let rules = match parse_rules(&c.url_cc_rules) {
        Ok(rules) => rules,
        Err(error) => {
            tracing::error!(site_id=%c.site_id,%error,"invalid stored URL CC rules");
            return None;
        },
    };
    rules.iter().any(|r| r.enabled).then(|| UrlCcPolicy {
        revision: c.updated_at.timestamp_micros(),
        rules,
        latency_ms: c.adaptive_latency_ms.clamp(20, 60_000) as u32,
        error_percent: c.adaptive_error_percent.clamp(1, 100) as u32,
    })
}

pub(super) async fn status(
    State(state): State<AppState>,
    user: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &user).await?;
    let cfg = challenge_settings::Entity::find()
        .filter(challenge_settings::Column::SiteId.eq(id))
        .one(&state.db)
        .await?;
    let Some(policy) = cfg.as_ref().and_then(policy) else {
        return Ok(Json(vec![]));
    };
    Ok(Json(state.cache_status.url_cc(id, &policy).await))
}

/// Only read a bounded slice of the existing (site_id,timestamp) index.
/// No query values, headers or client identities leave this query.
pub(super) async fn hot_paths(
    State(state): State<AppState>,
    user: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &user).await?;
    let _permit = super::defense_analytics::historical_permit().await?;
    let rows = query_all(&state.db, r#"
        WITH recent AS MATERIALIZED (
          SELECT method,CASE WHEN octet_length(path) <=512 THEN split_part(split_part(path,'?',1),'#',1) END AS path,
            date_trunc('second',timestamp) AS second, client_ip, upstream_status, upstream_latency_ms,
            (upstream_addr IS NULL AND response_headers->>'x-pingwaf-mitigated' IN ('block','challenge')) AS filtered
          FROM access_logs
          WHERE site_id=$1 AND timestamp>=now()-interval '5 minutes' AND timestamp<now()
          ORDER BY timestamp DESC LIMIT 20001
        ), sampled AS (
          SELECT *,count(*) OVER(PARTITION BY method,path,second) AS per_sec
          FROM (SELECT * FROM recent LIMIT 20000) r
          WHERE path LIKE '/%'
        )
        SELECT method,path,count(*) AS hits,count(DISTINCT client_ip) AS ips,max(per_sec) AS peak_rps,
          count(*) FILTER(WHERE filtered) AS filtered,
          count(*) FILTER(WHERE upstream_status >= 500 OR upstream_status=429) AS errors,
          count(*) FILTER(WHERE upstream_status IN (401,403,404,405)) AS rejected,
          round(avg(coalesce(upstream_latency_ms,0)) FILTER (WHERE upstream_status IS NOT NULL))::bigint AS latency_ms,
          (SELECT count(*)>20000 FROM recent) AS truncated
        FROM sampled GROUP BY method,path ORDER BY hits DESC,method,path LIMIT 10
    "#,vec![id.into()]).await?;
    let mut truncated = false;
    let mut items = Vec::new();
    for row in rows {
        truncated = row.try_get("", "truncated")?;
        let method: String = row.try_get("", "method")?;
        let path: String = row.try_get("", "path")?;
        let latency_ms: Option<i64> = row.try_get("", "latency_ms")?;
        let mut item =
            json!({"method":method,"path":path,"latency_ms":latency_ms});
        for key in ["hits", "ips", "peak_rps", "filtered", "errors", "rejected"]
        {
            item[key] = json!(row.try_get::<i64>("", key)?);
        }
        items.push(item);
    }
    Ok(Json(json!({"truncated":truncated,"items":items})))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> UrlCcRule {
        UrlCcRule {
            name: "checkout".into(),
            enabled: true,
            method: "POST".into(),
            path: "/checkout".into(),
            match_type: "exact".into(),
            mode: "monitor".into(),
            ip_rpm: 20,
            ..Default::default()
        }
    }

    #[test]
    fn url_config_is_strict_and_round_trips() {
        assert!(validate(&[]).is_ok());
        assert_eq!(parse_rules(&json!([rule()])).unwrap(), vec![rule()]);
        assert!(validate(&[rule(), rule()]).is_err());
        assert!(validate(&vec![rule(); 33]).is_err());
        assert!(validate(&[UrlCcRule {
            ip_rpm: 0,
            ..rule()
        }])
        .is_err());
        assert!(validate(&[UrlCcRule {
            min_rps: 10_000_001,
            ..rule()
        }])
        .is_err());
        let mut bad = json!([rule()]);
        bad[0]["allow"] = json!(true);
        assert!(parse_rules(&bad).is_err());
        for path in [
            "", "login", "/a?q=1", "/a#x", "/*", "/a//b", "/a/../b", "/v a",
            "/a%20b",
        ] {
            assert!(
                validate(&[UrlCcRule {
                    path: path.into(),
                    ..rule()
                }])
                .is_err(),
                "{path}"
            );
        }
        assert!(validate(&[
            rule(),
            UrlCcRule {
                method: "*".into(),
                ..rule()
            }
        ])
        .is_ok());
    }
}
