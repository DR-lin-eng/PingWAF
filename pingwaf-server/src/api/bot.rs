//! Bot protection settings management per site.

use axum::extract::{Path, State};
use axum::routing::get;
use axum::Json;
use axum::Router;
use pingwaf_proto::control_plane::AutomationException;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::common::{load_site_read, load_site_write, parse_uuid};
use crate::api::error::ApiError;
use crate::api::sites::touch_site;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::notify_config_changed;
use crate::models::bot_protection;

/// Valid bot protection actions.
fn is_valid_action(action: &str) -> bool {
    matches!(
        action,
        "block" | "challenge" | "js_challenge" | "log" | "allow"
    )
}

#[derive(Debug, Deserialize)]
pub struct UpdateBotRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub ua_analysis: Option<bool>,
    #[serde(default)]
    pub js_detection: Option<bool>,
    #[serde(default)]
    pub tls_fingerprint: Option<bool>,
    #[serde(default)]
    pub behavioral_analysis: Option<bool>,
    pub automation_exceptions: Option<serde_json::Value>,
    pub blocked_tls_fingerprints: Option<Vec<String>>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub known_bots_whitelist: Option<serde_json::Value>,
    #[serde(default)]
    pub ip_verification_enabled: Option<bool>,
    #[serde(default)]
    pub dns_verification_enabled: Option<bool>,
    /// IP group treated as verified bot networks. A value replaces the
    /// reference (an empty string clears it); omission leaves it unchanged.
    #[serde(default)]
    pub verified_ip_group_id: Option<String>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/sites/{site_id}/bot-protection",
            get(get_bot).put(update_bot),
        )
        .route("/sites/{site_id}/bot-protection/tls-samples", get(samples))
}

async fn samples(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<String>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;
    Ok(Json(state.cache_status.tls_samples(id).await))
}

/// `GET /api/v1/sites/{site_id}/bot-protection`
async fn get_bot(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<bot_protection::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;

    let row = find_or_create(&state, id).await?;
    Ok(Json(row))
}

/// `PUT /api/v1/sites/{site_id}/bot-protection`
async fn update_bot(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Json(payload): Json<UpdateBotRequest>,
) -> Result<Json<bot_protection::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_write(&state.db, id, &current).await?;

    let row = find_or_create(&state, id).await?;
    let mut active: bot_protection::ActiveModel = row.into();

    if let Some(enabled) = payload.enabled {
        active.enabled = Set(enabled);
    }
    if let Some(ua) = payload.ua_analysis {
        active.ua_analysis = Set(ua);
    }
    if let Some(js) = payload.js_detection {
        active.js_detection = Set(js);
    }
    if let Some(tls) = payload.tls_fingerprint {
        active.tls_fingerprint = Set(tls);
    }
    if let Some(behavioral) = payload.behavioral_analysis {
        active.behavioral_analysis = Set(behavioral);
    }
    if let Some(exceptions) = payload.automation_exceptions {
        let validated = validated_exceptions(exceptions)?;
        active.automation_exceptions = Set(serde_json::json!(validated));
    }
    if let Some(mut fingerprints) = payload.blocked_tls_fingerprints {
        if fingerprints.len() > 256
            || fingerprints.iter().any(|f| {
                f.len() != 64 || !f.bytes().all(|c| c.is_ascii_hexdigit())
            })
        {
            return Err(ApiError::BadRequest(
                "expected up to 256 SHA-256 TLS fingerprints".into(),
            ));
        }
        for value in &mut fingerprints {
            value.make_ascii_lowercase();
        }
        fingerprints.sort_unstable();
        fingerprints.dedup();
        active.blocked_tls_fingerprints = Set(fingerprints);
    }
    if let Some(action) = payload.action {
        if !is_valid_action(&action) {
            return Err(ApiError::BadRequest(format!(
                "unknown bot action '{action}'"
            )));
        }
        active.action = Set(action);
    }
    if let Some(whitelist) = payload.known_bots_whitelist {
        if !whitelist.as_array().is_some_and(|items| {
            items.len() <= 256
                && items.iter().all(|v| {
                    v.as_str()
                        .is_some_and(|s| !s.trim().is_empty() && s.len() <= 256)
                })
        }) {
            return Err(ApiError::BadRequest(
                "known_bots_whitelist must contain up to 256 non-empty strings (max 256 bytes each)".to_string(),
            ));
        }
        active.known_bots_whitelist = Set(whitelist);
    }
    if let Some(enabled) = payload.ip_verification_enabled {
        active.ip_verification_enabled = Set(enabled);
    }
    if let Some(enabled) = payload.dns_verification_enabled {
        active.dns_verification_enabled = Set(enabled);
    }
    if let Some(group) = payload.verified_ip_group_id {
        if group.is_empty() {
            active.verified_ip_group_id = Set(None);
        } else {
            let group_id = parse_uuid(&group, "verified ip group id")?;
            ensure_verified_group_usable(&state, id, group_id).await?;
            active.verified_ip_group_id = Set(Some(group_id));
        }
    }
    active.updated_at = Set(chrono::Utc::now());

    let updated = active.update(&state.db).await?;
    tracing::info!(site_id = %id, "bot protection updated");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok(Json(updated))
}

/// Ensures the IP group referenced as the verified-bot source is usable: it
/// must exist, be enabled and be reachable by this site (global or linked).
async fn ensure_verified_group_usable(
    state: &AppState,
    site_id: Uuid,
    group_id: Uuid,
) -> Result<(), ApiError> {
    let group = crate::models::ip_groups::Entity::find_by_id(group_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("ip group not found".to_string()))?;
    if !group.enabled {
        return Err(ApiError::BadRequest(
            "the referenced ip group is disabled".to_string(),
        ));
    }
    if group.is_global {
        return Ok(());
    }
    let linked = crate::models::ip_group_sites::Entity::find()
        .filter(crate::models::ip_group_sites::Column::SiteId.eq(site_id))
        .filter(crate::models::ip_group_sites::Column::IpGroupId.eq(group_id))
        .one(&state.db)
        .await?
        .is_some();
    if !linked {
        return Err(ApiError::BadRequest(
            "the referenced ip group is not linked to this site".to_string(),
        ));
    }
    Ok(())
}

/// Finds the bot_protection row for a site, creating a default one if absent.
async fn find_or_create(
    state: &AppState,
    site_id: Uuid,
) -> Result<bot_protection::Model, ApiError> {
    if let Some(row) = bot_protection::Entity::find()
        .filter(bot_protection::Column::SiteId.eq(site_id))
        .one(&state.db)
        .await?
    {
        return Ok(row);
    }

    let now = chrono::Utc::now();
    let model = bot_protection::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(site_id),
        enabled: Set(false),
        ua_analysis: Set(true),
        js_detection: Set(false),
        automation_exceptions: Set(serde_json::json!([])),
        blocked_tls_fingerprints: Set(Vec::new()),
        tls_fingerprint: Set(false),
        behavioral_analysis: Set(false),
        action: Set("challenge".to_string()),
        known_bots_whitelist: Set(serde_json::json!([])),
        verified_ip_group_id: Set(None),
        ip_verification_enabled: Set(false),
        dns_verification_enabled: Set(false),
        updated_at: Set(now),
    }
    .insert(&state.db)
    .await?;

    Ok(model)
}
/// Node reporting exemptions are deliberately narrower than access rules.
/// Never trust a claimed UA/header, a wildcard, or a path prefix.
pub(crate) fn validated_exceptions(
    value: serde_json::Value,
) -> Result<Vec<AutomationException>, ApiError> {
    use std::net::IpAddr;
    let mut rules: Vec<AutomationException> = serde_json::from_value(value)
        .map_err(|_| {
            ApiError::BadRequest("invalid automation_exceptions".into())
        })?;
    if rules.len() > 64 {
        return Err(ApiError::BadRequest(
            "at most 64 automation exceptions".into(),
        ));
    }
    for rule in &mut rules {
        let net = rule
            .cidr
            .trim()
            .parse::<ipnet::IpNet>()
            .or_else(|_| {
                rule.cidr.trim().parse::<IpAddr>().map(ipnet::IpNet::from)
            })
            .map_err(|_| {
                ApiError::BadRequest(
                    "expected an IPv4/IPv6 address or CIDR".into(),
                )
            })?;
        if net.prefix_len() == 0
            || matches!(net.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() && net.prefix_len() <= 96)
        {
            return Err(ApiError::BadRequest(
                "automation cannot trust every address".into(),
            ));
        }
        rule.cidr = net.trunc().to_string();
        let path = &rule.path;
        if !matches!(
            rule.method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "HEAD"
        ) || path.len() > 512
            || !path.starts_with('/')
            || path.contains("//")
            || path.split('/').any(|part| matches!(part, ".." | "."))
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b))
        {
            return Err(ApiError::BadRequest("automation requires GET/HEAD/POST/PUT/PATCH and an exact, unencoded path".into()));
        }
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn node_exceptions_are_narrow_and_canonical() {
        let parse = |ip: &str, path: &str| {
            validated_exceptions(serde_json::json!([{
                "cidr": ip, "path": path, "method":"POST", "skip_cc": false
            }]))
        };
        assert_eq!(
            parse("2001:db8::1", "/agent/report").unwrap()[0].cidr,
            "2001:db8::1/128"
        );
        for ip in ["invalid", "0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"] {
            assert!(parse(ip, "/report").is_err());
        }
        for path in [
            "/a/../report",
            "/report?x",
            "/report*",
            "/%2e",
            "//agent",
            "agent",
        ] {
            assert!(parse("192.0.2.4", path).is_err());
        }
    }
}
