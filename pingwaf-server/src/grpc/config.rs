//! Translates database rows into the protocol messages agents consume.
//!
//! Everything the agents need — WAF rules, rate limits, cache policy, upstreams
//! and TLS material — is assembled here, which keeps the gRPC service layer free
//! of SQL and lets the REST API reuse the exact same builder when it pushes a
//! configuration update to a connected agent.

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};
use pingwaf_proto::control_plane::{
    AiBotPolicy, AiCrawlConfig, BasicAuthConfig, BasicAuthCredential,
    BotProtectionConfig, CacheRule, CacheTypeCategory, CacheTypePolicy,
    ChallengeConfig, CustomErrorPage, FailoverMode, GeoConfig,
    GlobalCacheSettings, HealthCheckConfig, IpAccessRule, IpGroupSnapshot,
    LogSettings, OidcAccessRule, OidcConfig, OidcHeaderClaim, PathException,
    PathMatchType, RateLimitRule, ResponseReplaceConfig, ResponseReplaceRule,
    RewriteOperation, RewriteRule, RouteConfig, RuleBundle, RuleOverride,
    ServerHeaderConfig, Site, SiteCacheSettings, SiteConfig, SitePolicy,
    SslConfig, UpstreamConfig, UpstreamPeer, WafConfig, WafRule,
};
use prost::Message;
use prost_types::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DbErr, EntityTrait,
    QueryFilter, QueryOrder,
};
use uuid::Uuid;

use crate::api::challenge::challenge_level;
use crate::api::ip_rules::ip_action;
use crate::api::site_basic_auth as site_basic_auth_api;
use crate::api::site_oidc as site_oidc_api;
use crate::api::ssl::uncovered_site_hostnames;
use crate::api::waf_settings::{
    clamp_body_stage_timeout_secs, DEFAULT_BODY_STAGE_TIMEOUT_SECS,
    MAX_BODY_STAGE_TIMEOUT_SECS,
};
use crate::models::{
    acme_challenge, action, bot_protection, cache_rules, certificate_links,
    challenge_settings, characteristic, client_cert_status, defense_settings,
    error_pages, geo_rules, ip_access_rules, ip_groups, mode,
    mtls_client_certificate, oidc_provider, path_exceptions, rate_limit_rules,
    rewrite_rules, rule, rule_groups, site, site_basic_auth, site_certificates,
    site_oidc, site_oidc as site_oidc_model, site_routes, site_ssl,
    site_status, site_upstream_pools, site_upstreams, waf_settings,
};
use crate::pki::mtls::normalise_fingerprint;

/// `pingwaf.WafMode` values from control_plane.proto.
///
/// The numbers are spelled out instead of referencing the generated enum
/// variants: prost strips a value prefix that matches the enum name, and the
/// control plane should not depend on that naming rule.
// `off` is never *derived* any more (a site without a posture row floors at
// monitor); the value stays declared so the enum is complete and the tests can
// pin that only an explicit settings row produces it.
#[allow(dead_code)]
const WAF_MODE_OFF: i32 = 0;
const WAF_MODE_MONITOR: i32 = 1;
const WAF_MODE_BLOCK: i32 = 2;

/// Converts a `DateTime<Utc>` into the protocol's timestamp.
pub fn to_timestamp(value: DateTime<Utc>) -> Option<Timestamp> {
    Some(Timestamp {
        seconds: value.timestamp(),
        nanos: value.timestamp_subsec_nanos() as i32,
    })
}

/// `to_timestamp` for "now".
pub fn now_timestamp() -> Option<Timestamp> {
    to_timestamp(Utc::now())
}

/// Converts a protocol timestamp back into a `DateTime<Utc>`, defaulting to the
/// current time when the agent omitted it.
pub fn from_timestamp(value: Option<&Timestamp>) -> DateTime<Utc> {
    match value {
        Some(ts) => Utc
            .timestamp_opt(ts.seconds, ts.nanos.max(0) as u32)
            .single()
            .unwrap_or_else(Utc::now),
        None => Utc::now(),
    }
}

/// Maps the persisted site status onto `pingwaf.SiteStatusEnum`.
///
/// The numeric values are used directly because prost's variant naming for
/// prefixed enum entries is not something the control plane should depend on.
pub fn site_status_proto(status: &str) -> i32 {
    match status {
        site_status::ACTIVE => 0,  // SITE_STATUS_ACTIVE
        site_status::PAUSED => 1,  // SITE_STATUS_PAUSED
        site_status::PENDING => 2, // SITE_STATUS_PENDING
        _ => 0,
    }
}

/// Maps the persisted forwarding mode onto `pingwaf.ForwardedHeadersMode`.
pub fn forwarded_headers_proto(value: &str) -> i32 {
    match value {
        "append" => 1,  // SITE_FORWARDED_HEADERS_APPEND
        "replace" => 2, // SITE_FORWARDED_HEADERS_REPLACE
        "off" => 3,     // SITE_FORWARDED_HEADERS_OFF
        // Empty or unknown rows predate the column: let the agent keep its
        // legacy default instead of forcing a mode.
        _ => 0, // SITE_FORWARDED_HEADERS_UNSPECIFIED
    }
}

/// Maps the persisted ACME challenge type onto `pingwaf.AcmeChallengeType`.
pub fn acme_challenge_proto(challenge: Option<&str>) -> i32 {
    match challenge {
        Some(acme_challenge::DNS_01) => 1, // ACME_DNS_01
        _ => 0,                            // ACME_HTTP_01
    }
}

/// FNV-1a over 64 bits; used to fingerprint a configuration without pulling in
/// a hashing crate.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Stable 16-hex-character fingerprint of any protobuf message.
pub fn fingerprint<T: Message>(message: &T) -> String {
    let mut buf = Vec::with_capacity(message.encoded_len());
    // `encode` only fails when the buffer is too small, which cannot happen for
    // a `Vec` sized with `encoded_len()`.
    let _ = message.encode(&mut buf);
    format!("{:016x}", fnv1a64(&buf))
}

/// Flattens a JSON object into the `map<string, string>` shape the protocol
/// expects; non-object or non-string values are stringified.
fn json_to_string_map(
    value: &Option<serde_json::Value>,
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(serde_json::Value::Object(object)) = value {
        for (key, raw) in object {
            let text = match raw {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            map.insert(key.clone(), text);
        }
    }
    map
}

/// Loads the WAF rule rows of a site, ordered by priority then name so that the
/// fingerprint does not change between otherwise identical configurations.
async fn load_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rule::Model>, sea_orm::DbErr> {
    rule::Entity::find()
        .filter(rule::Column::SiteId.eq(site_id))
        .order_by_asc(rule::Column::Priority)
        .order_by_asc(rule::Column::Name)
        .all(db)
        .await
}

async fn load_rule_groups(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rule_groups::Model>, sea_orm::DbErr> {
    rule_groups::Entity::find()
        .filter(rule_groups::Column::SiteId.eq(site_id))
        .order_by_asc(rule_groups::Column::Priority)
        .all(db)
        .await
}

async fn load_rate_limits(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rate_limit_rules::Model>, sea_orm::DbErr> {
    rate_limit_rules::Entity::find()
        .filter(rate_limit_rules::Column::SiteId.eq(site_id))
        .order_by_asc(rate_limit_rules::Column::Priority)
        .all(db)
        .await
}

async fn load_cache_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<cache_rules::Model>, sea_orm::DbErr> {
    cache_rules::Entity::find()
        .filter(cache_rules::Column::SiteId.eq(site_id))
        // The console numbers the list in this order; without an explicit
        // ORDER BY PostgreSQL is free to return rows in any order, so the
        // number would not match the data plane's first-match evaluation.
        .order_by_asc(cache_rules::Column::Name)
        .order_by_asc(cache_rules::Column::Id)
        .all(db)
        .await
}

async fn load_upstreams(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<site_upstreams::Model>, sea_orm::DbErr> {
    site_upstreams::Entity::find()
        .filter(site_upstreams::Column::SiteId.eq(site_id))
        .order_by_desc(site_upstreams::Column::Weight)
        .all(db)
        .await
}

async fn load_pools(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<site_upstream_pools::Model>, sea_orm::DbErr> {
    site_upstream_pools::Entity::find()
        .filter(site_upstream_pools::Column::SiteId.eq(site_id))
        .order_by_desc(site_upstream_pools::Column::IsDefault)
        .order_by_asc(site_upstream_pools::Column::CreatedAt)
        .all(db)
        .await
}

async fn load_routes(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<site_routes::Model>, sea_orm::DbErr> {
    site_routes::Entity::find()
        .filter(site_routes::Column::SiteId.eq(site_id))
        .order_by_desc(site_routes::Column::Priority)
        .order_by_asc(site_routes::Column::CreatedAt)
        .all(db)
        .await
}

/// Enabled path exceptions for a site, in a stable order so the pushed bundle
/// hash only changes when the rules do.
async fn load_path_exceptions(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<path_exceptions::Model>, sea_orm::DbErr> {
    path_exceptions::Entity::find()
        .filter(path_exceptions::Column::SiteId.eq(site_id))
        .filter(path_exceptions::Column::Enabled.eq(true))
        .order_by_asc(path_exceptions::Column::Path)
        .order_by_asc(path_exceptions::Column::Id)
        .all(db)
        .await
}

fn path_match_type(raw: &str) -> i32 {
    match raw {
        "exact" => PathMatchType::PathMatchExact as i32,
        "wildcard" => PathMatchType::PathMatchWildcard as i32,
        // Unknown values (a row written by a newer control plane) fall back to
        // prefix, matching what an older agent does with the enum value.
        "regex" => PathMatchType::PathMatchRegex as i32,
        _ => PathMatchType::PathMatchPrefix as i32,
    }
}

fn path_exceptions_to_proto(
    rows: &[path_exceptions::Model],
) -> Vec<PathException> {
    rows.iter()
        .map(|row| PathException {
            id: row.id.to_string(),
            path: row.path.clone(),
            match_type: path_match_type(&row.match_type),
            skip_layers: row.skip_layers.clone(),
            enabled: row.enabled,
            log_hits: row.log_hits,
            note: row.note.clone().unwrap_or_default(),
        })
        .collect()
}

async fn load_ssl(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<site_ssl::Model>, sea_orm::DbErr> {
    site_ssl::Entity::find()
        .filter(site_ssl::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

/// The certificates a site can reach, split by how it reaches them.
///
/// Both halves matter and for different reasons: the posture row may *select* a
/// certificate of either kind, and a linked one is also the fallback material
/// when the site has none of its own (see [`pick_linked_certificate`]).
struct SiteCertificates {
    /// Rows owned by this site (`site_certificates.site_id`).
    own: Vec<site_certificates::Model>,
    /// Rows granted through `site_certificate_links`.
    linked: Vec<site_certificates::Model>,
}

impl SiteCertificates {
    /// Every row the site can select, owned first.
    fn selectable(&self) -> impl Iterator<Item = &site_certificates::Model> {
        self.own.iter().chain(self.linked.iter())
    }
}

async fn load_certificates(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<SiteCertificates, sea_orm::DbErr> {
    // Own certificates plus the ones shared through `site_certificate_links`;
    // the posture row may select either. One link query and one certificate
    // query, then the ownership split is a field comparison — the alternative
    // (a second certificate query for the linked half) would read the same rows
    // twice.
    let linked_ids: Vec<Uuid> = certificate_links::Entity::find()
        .filter(certificate_links::Column::SiteId.eq(site_id))
        .all(db)
        .await?
        .into_iter()
        .map(|link| link.certificate_id)
        .collect();
    let mut condition =
        Condition::any().add(site_certificates::Column::SiteId.eq(site_id));
    if !linked_ids.is_empty() {
        condition =
            condition.add(site_certificates::Column::Id.is_in(linked_ids));
    }
    let rows = site_certificates::Entity::find()
        .filter(condition)
        .order_by_desc(site_certificates::Column::UpdatedAt)
        .all(db)
        .await?;

    let mut certificates = SiteCertificates {
        own: Vec::with_capacity(rows.len()),
        linked: Vec::new(),
    };
    for row in rows {
        if row.site_id == Some(site_id) {
            certificates.own.push(row);
        } else {
            certificates.linked.push(row);
        }
    }
    Ok(certificates)
}

async fn load_ip_access_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<ip_access_rules::Model>, sea_orm::DbErr> {
    ip_access_rules::Entity::find()
        .filter(ip_access_rules::Column::SiteId.eq(site_id))
        .filter(ip_access_rules::Column::Enabled.eq(true))
        .order_by_asc(ip_access_rules::Column::Priority)
        .all(db)
        .await
}

/// Loads the enabled IP groups referenced by the given access rules.
///
/// Group-backed rules expand against these rows at bundle time, so a group
/// update reaches agents without touching the rules themselves.
async fn load_referenced_groups(
    db: &DatabaseConnection,
    rules: &[ip_access_rules::Model],
) -> Result<HashMap<Uuid, ip_groups::Model>, sea_orm::DbErr> {
    let ids: Vec<Uuid> = rules.iter().filter_map(|r| r.group_id).collect();
    load_enabled_groups(db, ids).await
}

/// Loads the enabled IP groups gating the given routes. A group that is
/// missing or disabled expands to nothing, which drops the route from the
/// pushed config — the API refuses such writes, so this only happens after an
/// out-of-band change.
async fn load_route_groups(
    db: &DatabaseConnection,
    routes: &[site_routes::Model],
) -> Result<HashMap<Uuid, ip_groups::Model>, sea_orm::DbErr> {
    let ids: Vec<Uuid> = routes.iter().filter_map(|r| r.ip_group_id).collect();
    load_enabled_groups(db, ids).await
}

async fn load_enabled_groups(
    db: &DatabaseConnection,
    ids: Vec<Uuid>,
) -> Result<HashMap<Uuid, ip_groups::Model>, sea_orm::DbErr> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = ip_groups::Entity::find()
        .filter(ip_groups::Column::Enabled.eq(true))
        .filter(ip_groups::Column::Id.is_in(ids))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|g| (g.id, g)).collect())
}

async fn load_geo_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<geo_rules::Model>, sea_orm::DbErr> {
    geo_rules::Entity::find()
        .filter(geo_rules::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

async fn load_challenge_settings(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<challenge_settings::Model>, sea_orm::DbErr> {
    challenge_settings::Entity::find()
        .filter(challenge_settings::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

async fn load_waf_settings(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<waf_settings::Model>, sea_orm::DbErr> {
    waf_settings::Entity::find()
        .filter(waf_settings::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

async fn load_basic_auth(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<site_basic_auth::Model>, sea_orm::DbErr> {
    site_basic_auth::Entity::find()
        .filter(site_basic_auth::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

async fn load_oidc(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<site_oidc::Model>, sea_orm::DbErr> {
    site_oidc::Entity::find()
        .filter(site_oidc::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

/// The site's gate together with the provider it points at.
///
/// Two reads rather than a join: the provider is a single row by primary key
/// and this runs once per site per config push, so the second query is
/// cheaper than the machinery a join would add to the entity.
async fn load_oidc_with_provider(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<
    (Option<site_oidc::Model>, Option<oidc_provider::Model>),
    sea_orm::DbErr,
> {
    let row = load_oidc(db, site_id).await?;
    let provider = match row.as_ref().and_then(|row| row.provider_id) {
        Some(provider_id) => {
            oidc_provider::Entity::find_by_id(provider_id)
                .one(db)
                .await?
        },
        None => None,
    };
    Ok((row, provider))
}

async fn load_rewrite_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rewrite_rules::Model>, sea_orm::DbErr> {
    rewrite_rules::Entity::find()
        .filter(rewrite_rules::Column::SiteId.eq(site_id))
        .filter(rewrite_rules::Column::Enabled.eq(true))
        .order_by_asc(rewrite_rules::Column::Priority)
        .all(db)
        .await
}

/// Loads the enabled global error pages.
///
/// Error pages are deployment-wide, so every site's bundle carries the same
/// list; the data plane picks the template matching the status code it is about
/// to return.
async fn load_error_pages(
    db: &DatabaseConnection,
) -> Result<Vec<error_pages::Model>, sea_orm::DbErr> {
    error_pages::Entity::find()
        .filter(error_pages::Column::Enabled.eq(true))
        .order_by_asc(error_pages::Column::StatusCode)
        .all(db)
        .await
}

/// Turns a stored WAF rule into its protocol representation.
///
/// A seeded row mirroring a managed rule carries its stable `PINGWAF-*` id as
/// the proto id (instead of the row's UUID) so that overrides and telemetry
/// name the same rule the engine evaluates. Custom rules keep their UUID.
pub fn rule_to_proto(row: &rule::Model) -> WafRule {
    WafRule {
        id: row
            .managed_rule_id
            .clone()
            .unwrap_or_else(|| row.id.to_string()),
        name: row.name.clone(),
        description: row.description.clone().unwrap_or_default(),
        expression: row.expression.clone(),
        action: action::to_proto(&row.action),
        severity: row.severity.max(0) as u32,
        tags: row.tags.clone(),
        enabled: row.enabled,
        mode: mode::to_proto(&row.mode),
        priority: row.priority.max(0) as u32,
    }
}

fn rate_limit_to_proto(row: &rate_limit_rules::Model) -> RateLimitRule {
    let counting_mode = match row.counting_mode.as_str() {
        "request" => 0,
        "response" => 1,
        _ => -1,
    };

    let mut response_status_codes: Vec<u32> =
        serde_json::from_value(row.response_status_codes.clone())
            .unwrap_or_default();

    response_status_codes.sort_unstable();
    response_status_codes.dedup();

    let valid_response_rule = counting_mode == 1
        && !response_status_codes.is_empty()
        && response_status_codes
            .iter()
            .all(|code| (200..=599).contains(code))
        && matches!(
            row.action.as_str(),
            "log" | "challenge" | "js_challenge" | "block"
        )
        && row.period_seconds > 0
        && row.threshold > 0
        && row.mitigation_timeout_seconds >= 0;

    if counting_mode == 0 {
        response_status_codes.clear();
    }

    RateLimitRule {
        counting_mode,
        response_status_codes,
        response_enabled: row.enabled && valid_response_rule,
        id: row.id.to_string(),
        name: row.name.clone(),
        expression: row.expression.clone(),
        exception_expression: row.exception_expression.clone(),
        characteristics: row
            .characteristics
            .iter()
            .map(|value| characteristic::to_proto(value))
            .collect(),
        characteristic_params: row
            .characteristics
            .iter()
            .map(|value| characteristic::to_param(value))
            .collect(),
        period_seconds: row.period_seconds.max(0) as u32,
        threshold: row.threshold.max(0) as u32,
        action: action::to_proto(&row.action),
        mitigation_timeout_seconds: row.mitigation_timeout_seconds.max(0)
            as u32,
        // Legacy agents must never enforce response-mode
        // rules as ordinary request-based rate limits.
        enabled: row.enabled && counting_mode == 0,
        priority: row.priority.max(0) as u32,
    }
}

/// Turns a stored cache rule into its protocol representation.
///
/// `site_quota_mb` is the disk budget the agent enforces for the site; it is
/// carried on every rule because the budget is site-wide, and the agent applies
/// what it reads per hostname.
fn cache_rule_to_proto(
    row: &cache_rules::Model,
    site_quota_mb: i32,
) -> CacheRule {
    CacheRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        match_expression: row.match_expression.clone(),
        edge_ttl_seconds: row.edge_ttl_seconds.max(0) as u32,
        browser_ttl_seconds: row.browser_ttl_seconds.max(0) as u32,
        disk_quota_mb: site_quota_mb.max(0) as u32,
        cache_eligible: row.cache_eligible,
        cache_key_headers: Vec::new(),
        respect_origin_headers: row.respect_origin,
        stale_while_revalidate_seconds: 0,
        enabled: row.enabled,
    }
}

/// Maps the site's cache-limit columns onto the proto message; `None` when
/// the site overrides nothing (no cap, no type map), which keeps old bundles
/// byte-identical.
fn site_cache_settings_to_proto(
    site: &site::Model,
) -> Option<SiteCacheSettings> {
    let type_limits: Option<std::collections::HashMap<String, u32>> = site
        .cache_type_limits_mb
        .as_ref()
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .map(|limits: std::collections::HashMap<String, i32>| {
            limits
                .into_iter()
                .map(|(key, value)| (key, value.max(0) as u32))
                .collect()
        });
    let type_policy: Option<CacheTypePolicy> = site
        .cache_type_policy
        .as_ref()
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .map(cache_type_policy_to_proto);
    // The image policy rides on the same bundle message: it is a per-site
    // cache-adjacent setting, and an old agent ignores the new field.
    let image_optimization =
        image_optimization_to_proto(site.image_optimization.as_ref());
    if site.cache_max_file_size_mb.is_none()
        && type_limits.is_none()
        && type_policy.is_none()
        && image_optimization.is_none()
        && !site.response_compression_enabled
    {
        return None;
    }
    Some(SiteCacheSettings {
        max_file_size_mb: site
            .cache_max_file_size_mb
            .map(|value| value.max(0) as u32),
        type_max_file_size_mb: type_limits.unwrap_or_default(),
        type_policy,
        image_optimization,
        response_compression_enabled: site.response_compression_enabled,
    })
}

/// Maps the stored image-optimization JSON onto its proto message.
///
/// An unparsable document (hand-edited row, an old writer) is dropped rather
/// than failing the whole bundle: the site then keeps its originals.
fn image_optimization_to_proto(
    value: Option<&serde_json::Value>,
) -> Option<pingwaf_proto::control_plane::ImageOptimization> {
    let value = value?;
    let policy: crate::api::cache::ImageOptimization =
        serde_json::from_value(value.clone()).ok()?;
    Some(pingwaf_proto::control_plane::ImageOptimization {
        enabled: policy.enabled,
        formats: policy.formats,
        png_quality: policy.png_quality,
        jpeg_quality: policy.jpeg_quality,
        avif_quality: policy.avif_quality,
        webp_quality: policy.webp_quality,
        avif_speed: policy.avif_speed,
    })
}

/// Converts the stored policy JSON into its proto form. `None` categories
/// (a partial policy written by an older writer) are skipped — the data
/// plane then leaves that family unmanaged.
fn cache_type_policy_to_proto(
    policy: crate::api::cache::CacheTypePolicy,
) -> CacheTypePolicy {
    let category =
        |c: crate::api::cache::CacheTypeCategory| CacheTypeCategory {
            enabled: Some(c.enabled),
            edge_ttl_seconds: Some(c.edge_ttl_seconds),
            browser_ttl_seconds: Some(c.browser_ttl_seconds),
            extensions: c
                .extensions
                .into_iter()
                .map(|extension| extension.to_lowercase())
                .collect(),
        };
    CacheTypePolicy {
        web_assets: Some(category(policy.web_assets)),
        image: Some(category(policy.image)),
        media: Some(category(policy.media)),
        other: Some(category(policy.other)),
        html: Some(category(policy.html)),
    }
}

/// The hostnames a site answers for, as certificate coverage measures them.
///
/// Borrowed rather than copied: the bundle builder already holds the site row,
/// and the coverage check runs once per site.
#[derive(Clone, Copy)]
struct SiteHosts<'a> {
    domain: &'a str,
    alternate: &'a [String],
}

/// The linked certificate that covers most of a site's hostnames, if any.
///
/// `site_certificate_links` says a site *may* serve a certificate; it does not
/// say which of several grants it should serve, so the material is chosen the
/// way an operator would read the warning list: the certificate naming the
/// fewest hostnames this site does not serve wins, because those are the ones
/// whose TLS handshake would fail.
///
/// Candidates must be servable — a complete PEM pair — and must cover at least
/// one of the site's hostnames:
///
/// - a linked ACME row that has not been issued yet has nothing to serve, and
///   must not shadow a usable grant;
/// - a certificate covering *none* of the site's hostnames is worse than no
///   certificate at all (a browser rejects the name instead of failing the
///   handshake), so it is skipped with a warning rather than injected.
///
/// Ties keep the first candidate in query order (`updated_at` descending) and
/// log the rest: two certificates covering a site equally well is an operator
/// decision the control plane should not make silently.
fn pick_linked_certificate<'a>(
    site: SiteHosts<'_>,
    linked: &'a [site_certificates::Model],
) -> Option<&'a site_certificates::Model> {
    let served_count = std::iter::once(site.domain)
        .chain(site.alternate.iter().map(String::as_str))
        .filter(|host| !host.is_empty())
        .count();

    let mut best: Option<(&site_certificates::Model, usize)> = None;
    for cert in linked {
        let servable = cert
            .cert_pem
            .as_deref()
            .is_some_and(|pem| !pem.trim().is_empty())
            && cert
                .key_pem
                .as_deref()
                .is_some_and(|pem| !pem.trim().is_empty());
        if !servable {
            continue;
        }
        // "Covers the most" is measured on the *site* side: the hostnames this
        // certificate cannot validate are the ones whose handshake would fail.
        let uncovered =
            uncovered_site_hostnames(&cert.domain, site.domain, site.alternate)
                .len();
        if uncovered >= served_count {
            tracing::warn!(
                site_domain = %site.domain,
                cert_id = %cert.id,
                domain = %cert.domain,
                "linked certificate covers none of the site hostnames; not serving it"
            );
            continue;
        }
        match best {
            None => best = Some((cert, uncovered)),
            Some((_, kept_uncovered)) if uncovered < kept_uncovered => {
                best = Some((cert, uncovered));
            },
            Some((kept, kept_uncovered)) if uncovered == kept_uncovered => {
                tracing::warn!(
                    site_domain = %site.domain,
                    kept = %kept.id,
                    ignored = %cert.id,
                    "two linked certificates cover this site equally well; serving the newest"
                );
            },
            Some(_) => {},
        }
    }
    best.map(|(cert, _)| cert)
}

fn ssl_to_proto(
    row: &site_ssl::Model,
    certs: &SiteCertificates,
    site: SiteHosts<'_>,
    mtls: &MtlsPush,
) -> SslConfig {
    // The posture row selects a certificate but does not copy its material:
    // the PEM of an uploaded certificate and every ACME setting (email,
    // challenge type, DNS provider config) live on the `site_certificates`
    // row only, so they are backfilled here for the agent.
    let selected = row
        .certificate_id
        .and_then(|id| certs.selectable().find(|cert| cert.id == id));
    // A selected certificate row wins over the legacy inline copy on
    // `site_ssl`. Preferring the inline PEM made a switch look ignored on
    // installations that predate the certificate table (their `site_ssl` row
    // still carries the old material).
    let mut cert_pem = selected
        .and_then(|cert| cert.cert_pem.clone())
        .or_else(|| row.cert_pem.clone())
        .unwrap_or_default();
    let mut key_pem = selected
        .and_then(|cert| cert.key_pem.clone())
        .or_else(|| row.key_pem.clone())
        .unwrap_or_default();
    let acme_email = row
        .acme_email
        .clone()
        .or_else(|| selected.and_then(|cert| cert.acme_email.clone()))
        .unwrap_or_default();
    let auto_renew =
        row.auto_renew || selected.is_some_and(|cert| cert.auto_renew);
    let acme_enabled = auto_renew && !acme_email.is_empty();
    let acme_challenge_type = acme_challenge_proto(
        row.acme_challenge_type.as_deref().or_else(|| {
            selected
                .as_ref()
                .map(|cert| cert.acme_challenge_type.as_str())
        }),
    );
    let acme_dns_provider = row
        .acme_dns_provider
        .clone()
        .or_else(|| selected.and_then(|cert| cert.acme_dns_provider.clone()))
        .unwrap_or_default();
    let acme_dns_config =
        json_to_string_map(&row.acme_dns_config.clone().or_else(|| {
            selected.and_then(|cert| cert.acme_dns_config.clone())
        }));
    let mut certificate_id = row
        .certificate_id
        .or(selected.map(|cert| cert.id))
        .map(|id| id.to_string())
        .unwrap_or_default();

    // Sharing, data plane side: a site that owns no material of its own serves
    // the best certificate linked to it. `site_certificate_links` used to grant
    // *selection* only, so a site that never picked a certificate out of its
    // grants served none — one uploaded PEM shared with three sites took effect
    // on the one site that selected it.
    //
    // The priority is the site's own intent first:
    //   1. the certificate its posture selects (or the legacy inline PEM),
    //   2. a linked certificate, but only when the site asked for neither an
    //      ACME order (`acme_enabled`) nor a generated certificate
    //      (`self_signed`),
    //   3. nothing, which leaves the handshake to fail as it did before.
    //
    // An injected certificate never creates an ACME order: `acme_enabled` stays
    // false, so a using site cannot renew a certificate it does not own.
    if cert_pem.trim().is_empty() && !acme_enabled && !row.self_signed {
        if let Some(cert) = pick_linked_certificate(site, &certs.linked) {
            cert_pem = cert.cert_pem.clone().unwrap_or_default();
            key_pem = cert.key_pem.clone().unwrap_or_default();
            // The edge attributes its certificate events through this id, and
            // the material really is that row's.
            certificate_id = cert.id.to_string();
            tracing::debug!(
                site_domain = %site.domain,
                cert_id = %cert.id,
                domain = %cert.domain,
                "serving a linked certificate"
            );
        }
    }

    SslConfig {
        cert_pem,
        key_pem,
        acme_enabled,
        acme_email,
        acme_challenge_type,
        acme_dns_provider,
        acme_dns_config,
        acme_issuer_agent_id: selected
            .and_then(|cert| cert.acme_issuer_agent_id)
            .map(|id| id.to_string())
            .unwrap_or_default(),
        min_tls_version: row.min_tls_version.clone(),
        hsts_enabled: row.hsts_enabled,
        hsts_max_age: row.hsts_max_age.max(0) as u32,
        always_use_https: row.always_use_https,
        enabled: row.https_enabled,
        max_tls_version: row.max_tls_version.clone().unwrap_or_default(),
        pq_mode: row.pq_mode.clone(),
        self_signed: row.self_signed,
        mtls_enabled: row.mtls_enabled,
        mtls_client_ca: row.mtls_client_ca.clone().unwrap_or_default(),
        certificate_id,
        // Revocations and the expected organization come from the managed-CA
        // tables loaded by the caller.
        mtls_revoked_fingerprints: mtls.revoked_fingerprints.clone(),
        mtls_organization: row.mtls_organization.clone().unwrap_or_default(),
        // Turning mTLS on means clients must present a certificate.
        mtls_require_client_cert: row.mtls_enabled
            && row.mtls_require_client_cert,
        http1_enabled: Some(row.http1_enabled),
        http2_enabled: Some(row.http2_enabled),
    }
}

/// The mTLS material a site adds to the pushed configuration that is not stored
/// on `site_ssl`: the fingerprints the edge rejects.
///
/// The trust anchor itself travels as `SslConfig.mtls_client_ca`; the edge
/// unions the anchors of every mTLS site into the shared TLS listener.
#[derive(Debug, Default, Clone)]
pub struct MtlsPush {
    pub revoked_fingerprints: Vec<String>,
}

/// Loads the mTLS material pushed to agents for one site.
///
/// Only revoked certificates are pushed: the edge compares the fingerprint of
/// whatever the client presents against this list, so it stays small.
async fn load_mtls(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<MtlsPush, sea_orm::DbErr> {
    let revoked = mtls_client_certificate::Entity::find()
        .filter(mtls_client_certificate::Column::SiteId.eq(site_id))
        .filter(
            mtls_client_certificate::Column::Status
                .eq(client_cert_status::REVOKED),
        )
        .all(db)
        .await?;
    Ok(MtlsPush {
        revoked_fingerprints: revoked
            .into_iter()
            .map(|row| normalise_fingerprint(&row.fingerprint_sha256))
            .collect(),
    })
}

/// Turns origin pools into one `UpstreamConfig` per pool.
///
/// Pools without nodes are skipped: an empty upstream would make the agent
/// build a proxy with no peers to send traffic to.
fn pools_to_proto(
    pools: &[site_upstream_pools::Model],
    upstreams: &[site_upstreams::Model],
    site_default: Option<bool>,
) -> Vec<UpstreamConfig> {
    let mut configs = Vec::with_capacity(pools.len());
    for pool in pools {
        let peers: Vec<UpstreamPeer> = upstreams
            .iter()
            .filter(|row| row.pool_id == pool.id)
            .map(|row| UpstreamPeer {
                address: row.address.clone(),
                weight: row.weight.max(0) as u32,
                tls: row.tls,
            })
            .collect();
        if peers.is_empty() {
            continue;
        }
        // The agent synthesizes the data-plane probe URL from this message;
        // stored values are clamped so a bad row can never produce a
        // zero-frequency or zero-timeout probe.
        let health_check = if pool.health_check_enabled {
            Some(HealthCheckConfig {
                enabled: true,
                path: if pool.health_check_path.starts_with('/') {
                    pool.health_check_path.clone()
                } else {
                    "/".to_string()
                },
                interval_seconds: pool.health_check_interval_seconds.max(1)
                    as u32,
                timeout_ms: pool.health_check_timeout_ms.max(1) as u32,
                unhealthy_threshold: pool
                    .health_check_unhealthy_threshold
                    .max(1) as u32,
                healthy_threshold: pool.health_check_healthy_threshold.max(1)
                    as u32,
            })
        } else {
            None
        };
        configs.push(UpstreamConfig {
            name: pool.name.clone(),
            peers,
            // LB_ROUND_ROBIN — the legacy enum, superseded by `algo`.
            algorithm: 0,
            health_check,
            connection_timeout_ms: 0,
            read_timeout_ms: 0,
            write_timeout_ms: 0,
            pool_id: pool.id.to_string(),
            algo: pool.lb_algorithm.clone(),
            sni: pool.sni.clone().unwrap_or_default(),
            // Three-level cascade, resolved top-down: the pool's own pin
            // wins; a pool without one takes the site-wide default; when
            // both are unset the wire value stays `NULL` and the agent
            // fills in the deployment-wide default from
            // `RuleBundle.origin_verify_cert`.
            verify_cert: pool.verify_cert.or(site_default),
            is_default: pool.is_default,
            // Passed through verbatim: the column carries the same three
            // values the data plane parses, and the CHECK constraint keeps
            // anything else out of the row.
            address_family: pool.address_family.clone(),
            // Empty for a direct origin. When set, the data plane resolves
            // the peers through the tunnel connector instead of dialing them.
            tunnel_id: pool
                .tunnel_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            pq_mode: pool.pq_mode.clone(),
        });
    }
    configs
}

/// Names the pools that dial a `$host` SNI while certificate verification is
/// off, so the config builder can log the combination once per build.
///
/// `effective_verify` is what a pool without its own pin runs with — the
/// site-level default, or the deployment-wide value when the site row leaves
/// it unset. A pool that pins `Some(false)` counts the same way; a pin of
/// `Some(true)` or a `None` wire value under a strict effective default does
/// not. Not part of the wire format: purely an observability aid.
fn host_sni_without_verification(
    pools: &[site_upstream_pools::Model],
    effective_verify: Option<bool>,
) -> Vec<String> {
    pools
        .iter()
        .filter(|pool| {
            pool.sni.as_deref() == Some("$host")
                && pool.verify_cert.or(effective_verify) == Some(false)
        })
        .map(|pool| pool.name.clone())
        .collect()
}

/// Turns stored routes into their protocol representation, dropping routes
/// that are disabled or point at a pool without nodes (the agent would have
/// no upstream to serve them with). The path is passed through verbatim; the
/// data plane adds the `=`/`~` marker pingap's location syntax expects.
///
/// A route gated on an IP group carries the group's ranges; a gate that no
/// longer resolves (group deleted or disabled behind the API's back) drops the
/// route rather than turning it into a match-everything location.
fn routes_to_proto(
    routes: &[site_routes::Model],
    pools: &[site_upstream_pools::Model],
    upstreams: &[site_upstreams::Model],
    groups: &HashMap<Uuid, ip_groups::Model>,
) -> Vec<RouteConfig> {
    let served: HashSet<Uuid> = pools
        .iter()
        .filter(|pool| upstreams.iter().any(|row| row.pool_id == pool.id))
        .map(|pool| pool.id)
        .collect();
    routes
        .iter()
        .filter(|route| route.enabled && served.contains(&route.pool_id))
        .filter_map(|route| {
            let ip_ranges = match route.ip_group_id {
                Some(group_id) => match groups.get(&group_id) {
                    Some(group) => group.ip_ranges.clone(),
                    None => {
                        tracing::warn!(
                            route = %route.id,
                            group = %group_id,
                            "route IP group is missing or disabled; route dropped",
                        );
                        return None;
                    },
                },
                None => Vec::new(),
            };
            Some(RouteConfig {
                id: route.id.to_string(),
                name: route.name.clone(),
                match_type: route.match_type.clone(),
                path: route.path.clone(),
                priority: route.priority,
                enabled: route.enabled,
                pool_id: route.pool_id.to_string(),
                ip_ranges,
                strip_prefix: route.strip_prefix,
                rewrite_path: route.rewrite_path.clone().unwrap_or_default(),
                upstream_host: route.upstream_host.clone().unwrap_or_default(),
            })
        })
        .collect()
}

/// Builds the site's WAF configuration from the enabled rules, merged with
/// the site's `waf_settings` posture row when present. A missing row keeps
/// the historical behavior: the mode is derived from the rules and the
/// paranoia level stays at the default.
///
/// The engine switch is explicit (`waf_settings.waf_enabled`, default on);
/// the evaluation mode and paranoia level come from the posture row's
/// explicit columns. The rule-derived mode is only the legacy fallback for
/// sites whose posture row has not been created yet — and that fallback
/// **floors at monitor**, never `off` (see [`waf_config_to_proto`]).
fn waf_config_to_proto(
    rules: &[WafRule],
    managed: &[WafRule],
    _groups: &[rule_groups::Model],
    settings: Option<&waf_settings::Model>,
) -> WafConfig {
    // Detection switches see both populations: a managed-linked seed row
    // (e.g. the scanner rule, tag `bot`) no longer travels as a custom rule,
    // but its tags must keep enabling the family switch on the engine.
    let active: Vec<&WafRule> = rules
        .iter()
        .chain(managed.iter())
        .filter(|r| r.enabled)
        .collect();

    // A posture row is the only source of `off`: without one, a site lands on
    // `monitor` at worst. The old derivation fell through to `off` when no
    // enabled rule carried an explicit mode, which made an unconfigured site
    // *weaker than monitor* — the engine returned `Pass` before evaluating
    // anything, so not even the always-loaded managed ruleset produced an
    // event. `off` is an operator decision (the `mode` column or
    // `waf_enabled`), never something to infer from an empty rule list.
    // `block` still wins when a rule asks for it.
    let derived_mode = if active.iter().any(|r| r.mode == WAF_MODE_BLOCK) {
        WAF_MODE_BLOCK
    } else {
        WAF_MODE_MONITOR
    };
    let mode = settings
        .map(|s| mode::to_proto(&s.mode))
        .unwrap_or(derived_mode);

    let has_tag = |needle: &str| {
        active.iter().any(|rule| {
            rule.tags
                .iter()
                .any(|tag| tag.to_ascii_lowercase().contains(needle))
        })
    };

    let (
        waf_enabled,
        advanced_mode,
        paranoia_level,
        monitor_categories,
        monitor_stacks,
        monitor_managed_rules,
        body_stage_timeout_secs,
    ) = settings
        .map(|s| {
            (
                s.waf_enabled,
                s.advanced_mode,
                s.paranoia_level,
                s.monitor_categories.clone(),
                s.monitor_stacks.clone(),
                s.monitor_managed_rules.clone(),
                // A row written before the column existed (or edited
                // out of band) can carry 0 or exceed the ceiling; clamp it
                // here as well so the data plane never receives a window
                // outside 1-30, whatever the row says.
                clamp_body_stage_timeout_secs(s.body_stage_timeout_secs),
            )
        })
        .unwrap_or_else(|| {
            (
                true,
                false,
                2,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                DEFAULT_BODY_STAGE_TIMEOUT_SECS,
            )
        });

    // A managed-linked seed row can carry the restore-path `monitor` mode.
    // Its rule no longer travels as a custom rule, so forward that per-rule
    // downgrade through `monitor_managed_rules`; otherwise the always-loaded
    // managed rule would enforce block and the restore would silently
    // promote the site.
    let mut monitor_managed_rules = monitor_managed_rules;
    for rule in managed {
        if rule.enabled
            && rule.mode == WAF_MODE_MONITOR
            && !monitor_managed_rules.contains(&rule.id)
        {
            monitor_managed_rules.push(rule.id.clone());
        }
    }

    // The engine switch is explicit; rules only feed the mode fallback and
    // the per-category switches below.
    let enabled = waf_enabled;

    WafConfig {
        auto_ban: Some(
            settings
                .map(|row| {
                    crate::api::waf_settings::read_auto_ban(&row.auto_ban)
                })
                .unwrap_or(pingwaf_proto::WafAutoBan::RECOMMENDED),
        ),
        rule_exceptions: Vec::new(),
        enabled,
        mode,
        // Detection sensitivity is a site-level setting; it is deliberately
        // decoupled from rule severity.
        paranoia_level: paranoia_level.clamp(1, 4) as u32,
        sqli_detection: has_tag("sqli") || has_tag("sql-injection"),
        xss_detection: has_tag("xss"),
        rce_detection: has_tag("rce") || has_tag("command-injection"),
        lfi_detection: has_tag("lfi") || has_tag("file-inclusion"),
        ssrf_detection: has_tag("ssrf"),
        bot_detection: has_tag("bot"),
        crs_mode: String::new(),
        custom_rules: rules.to_vec(),
        // Built-in managed rules travel as overrides, not `custom_rules`: the
        // data plane always loads the managed set, so a built-in rule switched
        // to `off` (or disabled) must be carried as an explicit override or it
        // would keep being evaluated and logged on the agent. `managed` holds
        // exactly the rows whose `managed_rule_id` maps them onto a managed
        // rule, with the proto id set to the stable `PINGWAF-*` id by
        // `rule_to_proto`; custom rules keep their `custom_rules` path and are
        // filtered engine-side.
        managed_overrides: managed
            .iter()
            .filter(|r| !r.enabled || r.mode == WAF_MODE_OFF)
            .map(|r| RuleOverride {
                rule_id: r.id.clone(),
                // `enabled = false` is the minimal "off" expression; the
                // override carries no monitor downgrade (that stays on
                // `monitor_managed_rules`).
                ..Default::default()
            })
            .collect(),
        ml_enabled: false,
        ml_model_path: String::new(),
        ml_threshold: 0.0,
        anomaly_threshold: 0,
        advanced_mode,
        monitor_categories,
        monitor_stacks,
        monitor_managed_rules,
        // The body-withholding window is a site-level WAF setting, not a
        // downstream connection timeout: it bounds how long a body may be
        // held while it is being inspected, which the listener cannot vary
        // per host.
        body_stage_timeout_secs: body_stage_timeout_secs
            .clamp(1, MAX_BODY_STAGE_TIMEOUT_SECS)
            as u32,
    }
}

/// Converts a stored IP access rule into its protocol representation.
///
/// Group-backed rules expand to the referenced group's live ranges while
/// keeping the rule's own action and note; rules with neither a resolvable
/// group nor their own ranges are skipped (they would match nothing).
fn ip_access_rule_to_proto(
    row: &ip_access_rules::Model,
    groups: &HashMap<Uuid, ip_groups::Model>,
    compact: bool,
) -> Option<IpAccessRule> {
    let mut ip_ranges = row.ip_ranges.clone();
    let mut group_key = String::new();
    if let Some(group) = row.group_id.and_then(|gid| groups.get(&gid)) {
        if compact {
            // The ranges travel once in `SiteConfig.ip_groups`.
            group_key = group.group_key.clone();
            ip_ranges = Vec::new();
        } else {
            ip_ranges = group.ip_ranges.clone();
        }
    } else if ip_ranges.is_empty() {
        return None;
    }
    Some(IpAccessRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        ip_ranges,
        action: ip_action::to_proto(&row.action),
        note: row.note.clone().unwrap_or_default(),
        enabled: row.enabled,
        path: row.path.clone(),
        match_type: path_match_type(&row.match_type),
        group_key,
    })
}

/// Converts an IP group row into the same `IpAccessRule` proto message so that
/// agents can apply group-level allow/block lists alongside per-site rules.
fn ip_group_to_proto(row: &ip_groups::Model, compact: bool) -> IpAccessRule {
    IpAccessRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        ip_ranges: if compact {
            Vec::new()
        } else {
            row.ip_ranges.clone()
        },
        action: ip_action::to_proto(&row.action),
        note: row.description.clone().unwrap_or_default(),
        enabled: row.enabled,
        // Group rules are fleet-wide and have no per-site path scope.
        path: String::new(),
        match_type: PathMatchType::PathMatchPrefix as i32,
        group_key: if compact {
            row.group_key.clone()
        } else {
            String::new()
        },
    }
}

/// Converts stored geo rules into the protocol representation.
fn geo_to_proto(row: Option<&geo_rules::Model>) -> GeoConfig {
    match row {
        Some(g) => GeoConfig {
            enabled: g.enabled,
            blocked_countries: if g.mode == "block_list" {
                g.countries.clone()
            } else {
                Vec::new()
            },
            allowed_countries: if g.mode == "allow_list" {
                g.countries.clone()
            } else {
                Vec::new()
            },
            blocked_asns: g.blocked_asns.clone(),
            block_unknown: g.block_unknown,
            action: action::to_proto(&g.action),
            path: g.path.clone(),
            match_type: path_match_type(&g.match_type),
        },
        None => GeoConfig {
            enabled: false,
            blocked_countries: Vec::new(),
            allowed_countries: Vec::new(),
            blocked_asns: Vec::new(),
            block_unknown: false,
            action: action::to_proto(action::BLOCK),
            path: String::new(),
            match_type: PathMatchType::PathMatchPrefix as i32,
        },
    }
}

/// Converts stored challenge settings into the protocol representation.
fn challenge_to_proto(
    row: Option<&challenge_settings::Model>,
) -> ChallengeConfig {
    match row {
        Some(c) => ChallengeConfig {
            enabled: c.enabled,
            under_attack_mode: c.under_attack_mode,
            url_cc: crate::api::url_cc::policy(c),
            adaptive_cc: c.adaptive_enabled.then_some(
                pingwaf_proto::control_plane::AdaptiveCcConfig {
                    enforce_extra_signals: c.adaptive_enforce_extra_signals,
                    min_rps: c.adaptive_min_rps.clamp(1, 10_000_000) as u32,
                    latency_ms: c.adaptive_latency_ms.clamp(20, 60_000) as u32,
                    error_percent: c.adaptive_error_percent.clamp(1, 100)
                        as u32,
                },
            ),
            default_level: challenge_level::to_proto(&c.default_level),
            clearance_duration_seconds: c.clearance_duration_secs.max(0) as u32,
            exempt_paths: c.exempt_paths.clone(),
            request_threshold: c.rate_threshold.max(0) as u32,
            browser_integrity_check: c.browser_integrity_check,
            tls_fingerprint_check: c.tls_fingerprint_check,
            base_difficulty: c.base_difficulty.max(0) as u32,
            max_difficulty: c.max_difficulty.max(0) as u32,
            issue_limit_per_minute: c.issue_limit_per_min.max(0) as u32,
            verify_limit_per_minute: c.verify_limit_per_min.max(0) as u32,
        },
        None => ChallengeConfig {
            enabled: false,
            under_attack_mode: false,
            adaptive_cc: None,
            url_cc: None,
            default_level: 0,
            clearance_duration_seconds: 0,
            exempt_paths: Vec::new(),
            request_threshold: 0,
            browser_integrity_check: false,
            tls_fingerprint_check: false,
            // A site that never saved challenge settings keeps the defaults
            // every other site runs with; the agent treats 0 as "unset", but
            // stating them keeps the bundle readable.
            base_difficulty: 0,
            max_difficulty: 0,
            issue_limit_per_minute: 0,
            verify_limit_per_minute: 0,
        },
    }
}

/// Converts the site's basic auth row into the protocol representation.
///
/// The agent receives `Authorization` payloads the way a client would send
/// them — `Basic <base64(user:password)>` — so the password never has to be
/// encoded on the request path. A row that cannot be decoded ships disabled
/// rather than failing the whole bundle: an unreadable credential list must
/// not lock the site out.
fn basic_auth_to_proto(
    row: Option<&site_basic_auth::Model>,
) -> Option<BasicAuthConfig> {
    let row = row?;
    let credentials = match site_basic_auth_api::stored_credentials(row) {
        Ok(credentials) => credentials,
        Err(error) => {
            tracing::warn!(
                site_id = %row.site_id,
                error = %error,
                "basic auth credentials are unreadable; shipping the gate disabled"
            );
            Vec::new()
        },
    };
    let credentials: Vec<BasicAuthCredential> = credentials
        .iter()
        .map(|credential| BasicAuthCredential {
            username: credential.username.clone(),
            authorization: BASE64_STANDARD.encode(format!(
                "{}:{}",
                credential.username, credential.password
            )),
        })
        .collect();
    Some(BasicAuthConfig {
        enabled: row.enabled && !credentials.is_empty(),
        realm: row.realm.clone(),
        credentials,
        delay_seconds: row.delay_seconds.max(0) as u32,
        hide_credentials: row.hide_credentials,
        path: row.path.clone(),
        match_type: path_match_type(&row.match_type),
    })
}

/// Reads the site's OIDC settings into their protocol shape.
///
/// A site without a row ships `None` rather than a disabled `OidcConfig`: the
/// bundle is fingerprinted over its own encoding, so emitting a defaulted
/// message for every site would change the hash of every site that has never
/// touched OIDC and push a full re-sync on upgrade. `enabled` is passed through
/// as stored — the API refuses to enable a gate with missing credentials, so
/// there is no second opinion to give here.
///
/// A row whose JSON columns cannot be decoded ships disabled with a warning,
/// matching `basic_auth_to_proto`: unreadable settings must not fail the whole
/// bundle and lock the site out.
fn oidc_to_proto(
    row: Option<&site_oidc::Model>,
    provider: Option<&oidc_provider::Model>,
) -> Option<OidcConfig> {
    let row = row?;
    let disabled = || {
        Some(OidcConfig {
            enabled: false,
            ..OidcConfig::default()
        })
    };
    // Which ways in the site offers. An unknown value is a row a newer build
    // wrote; refusing to guess is the safe reading, and it ships disabled.
    let auth_mode = match site_oidc_model::AuthMode::parse(&row.auth_mode) {
        Some(mode) => mode,
        None => {
            tracing::warn!(
                site_id = %row.site_id,
                auth_mode = %row.auth_mode,
                "oidc auth_mode is unknown; shipping the gate disabled"
            );
            return disabled();
        },
    };
    // The provider is only required by the modes that use it. A `local` site
    // signs visitors in against an account on this deployment, so a missing
    // provider is not an incomplete configuration there — and requiring one
    // would make the mode unusable.
    //
    // A missing provider that the mode *does* need means the site cannot
    // authenticate anyone at all (the row predates the choice, or the foreign
    // key was `SET NULL` by a delete), so the gate ships disabled rather than
    // half-built.
    if auth_mode.allows_oidc() && provider.is_none() {
        if row.enabled {
            tracing::warn!(
                site_id = %row.site_id,
                "oidc provider is missing; shipping the gate disabled"
            );
        }
        return disabled();
    }
    // The fields the provider contributes, empty when there is no provider —
    // the plugin only reads them on the flows that have one.
    let (scopes, provider_usable, issuer, client_id, client_secret) =
        match provider {
            Some(provider) => {
                let scopes = match site_oidc_api::decode_scopes(
                    &provider.scopes,
                ) {
                    Ok(scopes) => scopes,
                    Err(error) => {
                        tracing::warn!(
                            site_id = %row.site_id,
                            provider_id = %provider.id,
                            error = %error,
                            "oidc scopes are unreadable; shipping the gate disabled"
                        );
                        return disabled();
                    },
                };
                let usable = provider.enabled
                    && !provider.issuer.trim().is_empty()
                    && !provider.client_id.trim().is_empty();
                (
                    scopes,
                    usable,
                    provider.issuer.clone(),
                    provider.client_id.clone(),
                    provider.client_secret.clone(),
                )
            },
            None => (
                Vec::new(),
                true,
                String::new(),
                String::new(),
                String::new(),
            ),
        };
    let claims_to_headers = match site_oidc_api::decode_claims(
        &row.claims_to_headers,
    ) {
        Ok(claims) => claims,
        Err(error) => {
            tracing::warn!(
                site_id = %row.site_id,
                error = %error,
                "oidc claims_to_headers are unreadable; shipping the gate disabled"
            );
            return disabled();
        },
    };
    let access_rules = match site_oidc_api::decode_access_rules(
        &row.access_rules,
    ) {
        Ok(rules) => rules,
        Err(error) => {
            tracing::warn!(
                site_id = %row.site_id,
                error = %error,
                "oidc access_rules are unreadable; shipping the gate disabled"
            );
            return disabled();
        },
    };
    // The API refuses to enable a gate without its required fields, but a row
    // can also be written straight into the database (or predate a validation
    // rule). An enabled gate that the plugin cannot build would leave the site
    // with no authentication at all, which is worse than the outage it avoids,
    // so the same fields are checked here and a broken row ships disabled —
    // exactly what `basic_auth_to_proto` does with an undecodable credential
    // list.
    let cookie_secret_ok = row.cookie_secret.chars().count()
        >= site_oidc_api::MIN_COOKIE_SECRET_LEN;
    // The session key is needed by both flows (each seals its own session with
    // it), so it is required regardless of the mode.
    let usable = cookie_secret_ok && provider_usable;
    // An enforcing mode with no rules denies everyone; the API refuses to
    // store it, so reaching here means the row was written directly. Shipping
    // it would lock the site out with no way back through the dashboard.
    let mode = site_oidc_model::AccessMode::parse(&row.access_mode);
    let mode_is_usable = match mode {
        Some(site_oidc_model::AccessMode::AllowAll) => true,
        Some(_) => !access_rules.is_empty(),
        // An unknown mode is a value a newer build wrote. Enforcing nothing is
        // the safe reading: the alternative would be to guess at a permission.
        None => {
            tracing::warn!(
                site_id = %row.site_id,
                access_mode = %row.access_mode,
                "oidc access_mode is unknown; shipping the gate disabled"
            );
            false
        },
    };
    if row.enabled && !(usable && mode_is_usable) {
        tracing::warn!(
            site_id = %row.site_id,
            "oidc settings are incomplete; shipping the gate disabled"
        );
    }
    Some(OidcConfig {
        enabled: row.enabled && usable && mode_is_usable,
        issuer,
        client_id,
        client_secret,
        cookie_secret: row.cookie_secret.clone(),
        redirect_path: row.redirect_path.clone(),
        logout_path: row.logout_path.clone(),
        redirect_url: row.redirect_url.clone(),
        scopes,
        cookie_name: row.cookie_name.clone(),
        // The plugin rejects a session TTL under a minute and would then fail to
        // build, taking the whole gate down; a zero or negative stored value (only
        // reachable by writing the row directly) falls back to the default instead.
        session_ttl_seconds: if row.session_ttl_seconds
            < site_oidc_api::MIN_SESSION_TTL_SECONDS
        {
            site_oidc_api::DEFAULT_SESSION_TTL_SECONDS as u32
        } else {
            row.session_ttl_seconds as u32
        },
        claims_to_headers: claims_to_headers
            .into_iter()
            .map(|claim| OidcHeaderClaim {
                claim: claim.claim,
                header: claim.header,
            })
            .collect(),
        access_mode: row.access_mode.clone(),
        access_rules: access_rules
            .into_iter()
            .map(|rule| OidcAccessRule {
                claim: rule.claim,
                operator: rule.operator,
                value: rule.value,
            })
            .collect(),
        auth_mode: row.auth_mode.clone(),
        path: row.path.clone(),
        match_type: path_match_type(&row.match_type),
    })
}

async fn load_bot_protection(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<bot_protection::Model>, sea_orm::DbErr> {
    bot_protection::Entity::find()
        .filter(bot_protection::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

/// Expands the IP group referenced by the bot protection row into the CIDR
/// ranges the agent should treat as verified bot networks. Only enabled rows
/// with IP verification turned on produce ranges.
async fn load_verified_bot_ranges(
    db: &DatabaseConnection,
    row: Option<&bot_protection::Model>,
) -> Result<Vec<String>, sea_orm::DbErr> {
    let Some(gid) = row
        .filter(|row| row.ip_verification_enabled)
        .and_then(|row| row.verified_ip_group_id)
    else {
        return Ok(Vec::new());
    };
    let Some(row) = row else {
        return Ok(Vec::new());
    };
    let ranges = crate::api::ip_groups::available_to_site(row.site_id)
        .filter(ip_groups::Column::Id.eq(gid))
        .one(db)
        .await?
        .map(|group| group.ip_ranges)
        .unwrap_or_default();
    Ok(ranges)
}

/// Converts stored bot protection settings into the protocol representation.
///
/// The whitelist is stored as a JSON array of strings; malformed entries are
/// skipped so a bad edit in the control plane can never break agent config.
fn bot_protection_to_proto(
    row: Option<&bot_protection::Model>,
    verified_bot_ranges: Vec<String>,
) -> BotProtectionConfig {
    let Some(row) = row else {
        return BotProtectionConfig {
            enabled: false,
            action: 0,
            known_bots_whitelist: Vec::new(),
            ip_verification_enabled: false,
            dns_verification_enabled: false,
            verified_bot_ranges,
            ..Default::default()
        };
    };

    let known_bots_whitelist = row
        .known_bots_whitelist
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();

    BotProtectionConfig {
        enabled: row.enabled && row.ua_analysis,
        detectors_enabled: Some(row.enabled),
        ua_analysis: Some(row.ua_analysis),
        js_detection: row.js_detection,
        tls_fingerprint: row.tls_fingerprint,
        behavioral_analysis: row.behavioral_analysis,
        blocked_tls_fingerprints: row.blocked_tls_fingerprints.clone(),
        automation_exceptions: crate::api::bot::validated_exceptions(
            row.automation_exceptions.clone(),
        )
        .unwrap_or_default(),
        action: action::to_proto(&row.action),
        known_bots_whitelist,
        ip_verification_enabled: row.ip_verification_enabled,
        dns_verification_enabled: row.dns_verification_enabled,
        verified_bot_ranges,
    }
}

/// Converts a stored rewrite rule into its protocol representation.
fn rewrite_rule_to_proto(row: &rewrite_rules::Model) -> RewriteRule {
    RewriteRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        match_expression: row.condition_expr.clone(),
        direction: if row.direction == "response" { 1 } else { 0 },
        operations: parse_operations(&row.operations),
        enabled: row.enabled,
        priority: row.priority.max(0) as u32,
    }
}

/// Parses the stored operations JSON array into proto operations. The console
/// stores `{type, name, value}` objects whose semantics depend on the type
/// (pattern/replacement for `regex_replace_path` and `replace_body`); they
/// pass through verbatim so the data plane sees exactly what was configured.
fn parse_operations(ops: &serde_json::Value) -> Vec<RewriteOperation> {
    let Some(items) = ops.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let r#type = obj
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if r#type.is_empty() {
                return None;
            }
            Some(RewriteOperation {
                r#type,
                name: obj
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                value: obj
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                // `replace_body` extras, stored by the console as plain
                // booleans; absent on older rows, which keeps the historical
                // literal match-all behaviour.
                is_regex: obj.get("is_regex").and_then(|v| v.as_bool()),
                greedy: obj.get("greedy").and_then(|v| v.as_bool()),
                status_code: obj
                    .get("status_code")
                    .and_then(|v| v.as_u64())
                    .map(|code| code as u32),
                preserve_query: obj
                    .get("preserve_query")
                    .and_then(|v| v.as_bool()),
            })
        })
        .collect()
}

/// Converts a stored error page into its protocol representation.
fn error_page_to_proto(row: &error_pages::Model) -> CustomErrorPage {
    CustomErrorPage {
        id: row.id.to_string(),
        status_code: row.status_code.max(0) as u32,
        content_type: row.content_type.clone(),
        body_template: row.body_template.clone(),
        name: row.name.clone(),
        enabled: row.enabled,
        scope: row.scope.clone(),
    }
}

/// Builds the complete [`RuleBundle`] for one site.
///
/// Returns the IP group snapshots the site references alongside the bundle:
/// `build_site_config` deduplicates them into `SiteConfig.ip_groups` for
/// compact bundles, and the legacy bundle carries them per site.
pub async fn build_rule_bundle_with_groups(
    db: &DatabaseConnection,
    site_row: &site::Model,
    compact: bool,
) -> Result<(RuleBundle, Vec<IpGroupSnapshot>), sea_orm::DbErr> {
    let rules_rows = load_rules(db, site_row.id).await?;
    let groups = load_rule_groups(db, site_row.id).await?;
    let rate_limits = load_rate_limits(db, site_row.id).await?;
    let caches = load_cache_rules(db, site_row.id).await?;
    let upstreams = load_upstreams(db, site_row.id).await?;
    let pools = load_pools(db, site_row.id).await?;
    let routes = load_routes(db, site_row.id).await?;
    let route_groups = load_route_groups(db, &routes).await?;
    let ssl = load_ssl(db, site_row.id).await?;
    let ip_rules = load_ip_access_rules(db, site_row.id).await?;
    let ip_groups = crate::api::ip_groups::available_to_site(site_row.id)
        .all(db)
        .await?;
    let ip_group_snapshots: Vec<IpGroupSnapshot> = ip_groups
        .iter()
        .map(|group| IpGroupSnapshot {
            group_key: group.group_key.clone(),
            ip_ranges: group.ip_ranges.clone(),
        })
        .collect();
    let referenced_groups = load_referenced_groups(db, &ip_rules).await?;
    let geo = load_geo_rules(db, site_row.id).await?;
    let challenge = load_challenge_settings(db, site_row.id).await?;
    let waf_settings = load_waf_settings(db, site_row.id).await?;
    let basic_auth = load_basic_auth(db, site_row.id).await?;
    let (oidc, oidc_provider_row) =
        load_oidc_with_provider(db, site_row.id).await?;
    let rewrites = load_rewrite_rules(db, site_row.id).await?;
    let err_pages = load_error_pages(db).await?;
    let certificates = load_certificates(db, site_row.id).await?;
    let path_exceptions = load_path_exceptions(db, site_row.id).await?;
    let bot = load_bot_protection(db, site_row.id).await?;
    let verified_bot_ranges =
        load_verified_bot_ranges(db, bot.as_ref()).await?;
    let ai_crawl = load_ai_crawl(db, site_row, &routes).await?;
    let mtls = load_mtls(db, site_row.id).await?;
    // A missing settings row means observation mode was never switched on, so
    // the data plane keeps enforcing; the failover default likewise falls
    // back to fail-open.
    let defense_row = defense_settings::Entity::find_by_id(1).one(db).await?;
    let observation_mode =
        defense_row.as_ref().is_some_and(|row| row.observation_mode);
    let default_fail_open =
        defense_row.as_ref().is_none_or(|row| row.default_fail_open);
    // Every bundle carries the complete domain → failover policy registry so
    // the agent can resolve a site's disconnected behaviour even for hosts
    // whose rule bundle was never synced.
    let site_policies = load_site_policies(db).await?;
    // Global cache ceiling + site-level cache limits; both optional so an
    // old row shape (or a read failure short of an error) degrades to the
    // agent-side defaults.
    let cache_settings_row = crate::api::cache_settings::load(db).await.ok();
    let global_cache =
        cache_settings_row.as_ref().map(|row| GlobalCacheSettings {
            max_file_size_mb: Some(row.max_file_size_mb.max(0) as u32),
            max_space_mb: Some(row.max_space_mb.max(0) as u32),
            master_enabled: Some(row.master_enabled),
            default_edge_ttl_seconds: Some(
                row.default_edge_ttl_seconds.max(0) as u32
            ),
        });
    let site_cache_settings = site_cache_settings_to_proto(site_row);
    // Deployment-wide origin certificate check. A read failure leaves the
    // field unset, which the agent reads as "keep the historical lenient
    // behaviour" — never as "verify strictly", because that would 502 every
    // HTTPS origin with a certificate outside the system trust store.
    let origin_verify_cert = crate::api::origin_settings::load(db)
        .await
        .ok()
        .map(|row| row.verify_cert);
    // A `$host` SNI resolves at request time from the client's Host header,
    // so an attacker can send any Host and have the pool dial an origin with
    // that name in SNI. Without certificate verification that name is never
    // checked — a deployment-wide `verify_cert = false` makes every `$host`
    // pool dial blind. Not a blocker (the global switch is an operator's
    // choice), but every config build that produces the combination says so
    // once, so the situation cannot stay silent. Warning, not blocking.
    let unpinned_verify = site_row.origin_verify_cert.or(origin_verify_cert);
    for pool in host_sni_without_verification(&pools, unpinned_verify) {
        tracing::warn!(
            site_id = %site_row.id,
            pool = %pool,
            "$host SNI runs without origin certificate verification"
        );
    }
    // Deployment-wide access-log filtering. A read failure leaves the field
    // unset, which the agent reads as "never skip logging" (fail-open), the
    // same degradation an old server without the field produces.
    let server_header = crate::api::server_header_settings::load(db)
        .await
        .ok()
        .map(|setting| ServerHeaderConfig {
            mode: setting.mode,
            value: setting.value,
        });
    // Deployment-wide request-body cap. A read failure leaves the field
    // unset, which makes the data plane keep its historical 16 MB default.
    let client_max_body_size =
        crate::api::proxy_settings::load_bytes(db).await.ok();
    let log_settings =
        crate::api::log_retention::load(db)
            .await
            .ok()
            .map(|row| LogSettings {
                skip_static_access_logs: Some(row.skip_static_access_logs),
                static_suffixes: row.static_suffixes,
            });

    // Groups control which custom rules are delivered. They are not a second
    // master switch: disabling the last group must not turn off the managed
    // ruleset (or the whole engine) with it.
    let enabled_groups: HashSet<Uuid> = groups
        .iter()
        .filter(|group| group.enabled)
        .map(|group| group.id)
        .collect();
    // Seed rows that mirror a managed rule (`managed_rule_id` set) are
    // override-only: the managed engine already evaluates that detection, and
    // shipping the row as a custom rule would judge the same payload twice and
    // dodge the managed rule's category/stack monitor switches. They are also
    // deliberately exempt from the group gate — the built-in group being
    // disabled must not mute an operator's per-rule off switch on the managed
    // set (disabling groups is not a master switch for managed rules either
    // way).
    let managed_rules: Vec<WafRule> = rules_rows
        .iter()
        .filter(|rule| rule.managed_rule_id.is_some())
        .map(rule_to_proto)
        .collect();
    let custom_rules: Vec<WafRule> = rules_rows
        .iter()
        .filter(|rule| {
            rule.managed_rule_id.is_none()
                && rule.skip_rule_id.is_none()
                && rule
                    .group_id
                    .is_none_or(|group_id| enabled_groups.contains(&group_id))
        })
        .map(rule_to_proto)
        .collect();

    let mut waf = waf_config_to_proto(
        &custom_rules,
        &managed_rules,
        &groups,
        waf_settings.as_ref(),
    );
    // Only operator settings and local rules determine the site master
    // mode. A remote feed must never elevate a monitor-only deployment.
    crate::api::rule_subscriptions::append_rules(db, site_row.id, &mut waf)
        .await?;
    waf.rule_exceptions = rules_rows
        .iter()
        .filter(|row| {
            row.enabled
                && row.action == action::LOG
                && row.mode == mode::MONITOR
                && row.managed_rule_id.is_none()
                && row.group_id.is_none_or(|id| enabled_groups.contains(&id))
        })
        .filter_map(|row| {
            Some(pingwaf_proto::WafRuleException {
                target_rule_id: row.skip_rule_id.clone()?,
                expression: row.expression.clone(),
            })
        })
        .collect();

    // The complete tunnel policy rides in every bundle (like `site_policies`),
    // so one per-site push is enough for the edge to learn a tunnel that was
    // created after it connected.
    let (tunnels, tunnel_settings) =
        crate::tunnel_policy::bundle_tunnels(db).await?;

    let mut bundle = RuleBundle {
        site_id: site_row.id.to_string(),
        // Filled in below, once every other field is final.
        config_hash: String::new(),
        updated_at: to_timestamp(site_row.updated_at),
        waf: Some(waf),
        rate_limit_rules: rate_limits.iter().map(rate_limit_to_proto).collect(),
        ip_groups: if compact {
            Vec::new()
        } else {
            ip_group_snapshots.clone()
        },
        ip_group_keys: if compact {
            ip_groups
                .iter()
                .map(|group| group.group_key.clone())
                .collect()
        } else {
            Vec::new()
        },
        ip_access_rules: ip_rules
            .iter()
            .filter_map(|row| {
                ip_access_rule_to_proto(row, &referenced_groups, compact)
            })
            .chain(
                ip_groups
                    .iter()
                    .filter(|group| group.apply_access)
                    .map(|row| ip_group_to_proto(row, compact)),
            )
            .collect(),
        geo: Some(geo_to_proto(geo.as_ref())),
        cache_rules: caches
            .iter()
            .map(|row| cache_rule_to_proto(row, site_row.cache_quota_mb))
            .collect(),
        challenge: Some(challenge_to_proto(challenge.as_ref())),
        rewrite_rules: rewrites.iter().map(rewrite_rule_to_proto).collect(),
        error_pages: err_pages.iter().map(error_page_to_proto).collect(),
        ssl: ssl.as_ref().map(|row| {
            ssl_to_proto(
                row,
                &certificates,
                SiteHosts {
                    domain: &site_row.domain,
                    alternate: &site_row.alternate_domains,
                },
                &mtls,
            )
        }),
        upstreams: pools_to_proto(
            &pools,
            &upstreams,
            site_row.origin_verify_cert,
        ),
        routes: routes_to_proto(&routes, &pools, &upstreams, &route_groups),
        bot_protection: Some(bot_protection_to_proto(
            bot.as_ref(),
            verified_bot_ranges,
        )),
        basic_auth: basic_auth_to_proto(basic_auth.as_ref()),
        observation_mode,
        site_policies,
        default_fail_open: Some(default_fail_open),
        global_cache,
        cache_settings: site_cache_settings,
        origin_verify_cert,
        response_replace: response_replace_to_proto(site_row),
        ai_crawl,
        oidc: oidc_to_proto(oidc.as_ref(), oidc_provider_row.as_ref()),
        log_settings,
        path_exceptions: path_exceptions_to_proto(&path_exceptions),
        tunnels,
        tunnel_settings: Some(tunnel_settings),
        server_header,
        client_max_body_size,
    };

    bundle.config_hash = fingerprint(&bundle);
    Ok((bundle, ip_group_snapshots))
}

/// Builds a legacy (per-site ranges) [`RuleBundle`], for the unused
/// `SyncRules` stream and the configuration-history snapshot.
pub async fn build_rule_bundle(
    db: &DatabaseConnection,
    site_row: &site::Model,
) -> Result<RuleBundle, sea_orm::DbErr> {
    build_rule_bundle_with_groups(db, site_row, false)
        .await
        .map(|(bundle, _)| bundle)
}

/// Reads the site's AI crawler policy into its protocol shape.
///
/// The file bodies are rendered here — configuration-build time, once per
/// changed bundle — so neither file is assembled on the request path. A mode
/// of `off` sends empty bodies, which the data plane reads as "do not serve
/// the file".
async fn load_ai_crawl(
    db: &DatabaseConnection,
    site_row: &site::Model,
    routes: &[site_routes::Model],
) -> Result<Option<AiCrawlConfig>, DbErr> {
    let settings = crate::api::ai_crawl::load_settings(db, site_row.id)
        .await
        .map_err(|err| {
        DbErr::Custom(format!("ai_crawl settings: {err}"))
    })?;
    let policies = crate::api::ai_crawl::load_policies(db, site_row.id)
        .await
        .map_err(|err| {
        DbErr::Custom(format!("ai_crawl policies: {err}"))
    })?;

    let robots_body =
        render_ai_file(&settings.robots_mode, &settings.robots_body, || {
            crate::api::ai_crawl::render_robots(
                &settings,
                &policies,
                &site_row.domain,
            )
        });
    let llms_body =
        render_ai_file(&settings.llms_mode, &settings.llms_body, || {
            crate::api::ai_crawl::render_llms(
                &settings, &policies, site_row, routes,
            )
        });

    let policies = policies
        .iter()
        .filter_map(|policy| {
            let bot = crate::api::ai_crawl::find_bot(&policy.bot_id)?;
            Some(AiBotPolicy {
                id: bot.id.to_string(),
                ua_substrings: bot
                    .ua_substrings
                    .iter()
                    .map(|pattern| (*pattern).to_string())
                    .collect(),
                category: bot.category.to_string(),
                action: if policy.action == "inherit" {
                    settings.default_action.clone()
                } else {
                    policy.action.clone()
                },
            })
        })
        .collect();

    Ok(Some(AiCrawlConfig {
        enabled: settings.enabled,
        default_action: settings.default_action,
        robots_body,
        llms_body,
        cache_max_age: settings.cache_max_age.max(0) as u32,
        policies,
    }))
}

/// The body a generated file serves: empty when the mode is `off`, the
/// operator's text when they wrote one, the template otherwise.
fn render_ai_file(
    mode: &str,
    custom: &str,
    render: impl FnOnce() -> String,
) -> String {
    if mode != "generate" {
        return String::new();
    }
    let body = if custom.trim().is_empty() {
        render()
    } else {
        custom.to_string()
    };
    // A site with thousands of routes produces an llms.txt past the cap the
    // API enforces on hand-written bodies; truncate on a char boundary so the
    // pushed bundle never carries an oversized file.
    truncate_ai_body(body, crate::api::ai_crawl::MAX_FILE_BYTES)
}

/// Caps a generated file at `max` bytes without splitting a UTF-8 sequence.
fn truncate_ai_body(mut body: String, max: usize) -> String {
    if body.len() <= max {
        return body;
    }
    let mut cut = max;
    while cut > 0 && !body.is_char_boundary(cut) {
        cut -= 1;
    }
    body.truncate(cut);
    tracing::warn!(
        bytes = cut,
        "generated robots/llms body exceeded the size cap and was truncated"
    );
    body
}

/// Reads the site's response replacement policy into its protocol shape.
///
/// A row whose document does not parse contributes nothing: one malformed
/// policy must not cost the site every other rule in its bundle. The write path
/// validates the shape, so this only fires for hand-edited data.
fn response_replace_to_proto(
    site_row: &site::Model,
) -> Option<ResponseReplaceConfig> {
    let stored = site_row.response_replace.as_ref()?;
    // `ResponseReplaceConfig` is both the stored model and the protocol
    // message, so the model side is named explicitly here.
    let Some(parsed) = crate::models::ResponseReplaceConfig::from_json(stored)
    else {
        tracing::warn!(
            site = %site_row.domain,
            "response_replace is not a valid policy document; ignoring it"
        );
        return None;
    };
    if parsed.rules.is_empty() {
        return None;
    }
    Some(ResponseReplaceConfig {
        path: parsed.path,
        status_codes: parsed.status_codes.into_iter().map(u32::from).collect(),
        rules: parsed
            .rules
            .into_iter()
            .map(|rule| ResponseReplaceRule {
                pattern: rule.pattern,
                replacement: rule.replacement,
                is_regex: rule.is_regex,
            })
            .collect(),
    })
}

/// Maps a `sites.failover_policy` string onto the proto enum; unknown values
/// degrade to `inherit`, matching the agent-side fallback direction.
fn failover_mode_of(policy: &str) -> FailoverMode {
    match policy {
        "open" => FailoverMode::FailoverOpen,
        "closed" => FailoverMode::FailoverClosed,
        _ => FailoverMode::FailoverInherit,
    }
}

/// Builds the complete domain → failover-policy registry across all sites.
/// One lightweight query; the result rides in every `RuleBundle`.
async fn load_site_policies(
    db: &DatabaseConnection,
) -> Result<Vec<SitePolicy>, sea_orm::DbErr> {
    let rows = site::Entity::find()
        .order_by_asc(site::Column::Domain)
        .all(db)
        .await?;
    Ok(rows
        .iter()
        .map(|row| SitePolicy {
            domain: row.domain.clone(),
            alternate_domains: row.alternate_domains.clone(),
            mode: failover_mode_of(&row.failover_policy) as i32,
        })
        .collect())
}

/// Merges a site's hand-entered trusted-proxy ranges with the ranges of the
/// IP groups it references. Only enabled groups contribute (a disabled group
/// stops widening the trust scope); duplicates are removed. Agents receive
/// only the merged flat list, so the data plane stays group-agnostic.
fn merge_trusted_proxy_ranges(
    site_ranges: &[String],
    group_ids: &[Uuid],
    groups: &HashMap<Uuid, Vec<String>>,
) -> Vec<String> {
    let mut merged = site_ranges.to_vec();
    for group_id in group_ids {
        if let Some(ranges) = groups.get(group_id) {
            merged.extend(ranges.iter().cloned());
        }
    }
    merged.sort();
    merged.dedup();
    merged
}

/// Builds a [`SiteConfig`] for the given sites, or for every site when
/// `site_ids` is `None`.
pub async fn build_site_config(
    db: &DatabaseConnection,
    site_ids: Option<&[Uuid]>,
    compact: bool,
) -> Result<SiteConfig, sea_orm::DbErr> {
    let mut query = site::Entity::find().order_by_asc(site::Column::Domain);
    if let Some(ids) = site_ids {
        if ids.is_empty() {
            // Nothing requested: return an empty configuration instead of
            // accidentally serving every site.
            let mut config = SiteConfig {
                sites: Vec::new(),
                updated_at: to_timestamp(Utc.timestamp_opt(0, 0).unwrap()),
                config_hash: String::new(),
                server_header: crate::api::server_header_settings::load(db)
                    .await
                    .ok()
                    .map(|value| ServerHeaderConfig {
                        mode: value.mode,
                        value: value.value,
                    }),
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
            };
            config.config_hash = fingerprint(&config);
            return Ok(config);
        }
        query = query.filter(site::Column::Id.is_in(ids.iter().copied()));
    }
    let rows = query.all(db).await?;

    // Resolve every trusted-proxy IP group the sites reference in one query;
    // disabled groups are skipped so they stop widening the trust scope.
    let mut group_ids: Vec<Uuid> = rows
        .iter()
        .flat_map(|row| row.trusted_proxy_group_ids.iter().copied())
        .collect();
    group_ids.sort();
    group_ids.dedup();
    let group_ranges: HashMap<Uuid, Vec<String>> = if group_ids.is_empty() {
        HashMap::new()
    } else {
        ip_groups::Entity::find()
            .filter(ip_groups::Column::Enabled.eq(true))
            .filter(ip_groups::Column::Id.is_in(group_ids))
            .all(db)
            .await?
            .into_iter()
            .map(|group| (group.id, group.ip_ranges))
            .collect()
    };

    let mut sites = Vec::with_capacity(rows.len());
    let mut updated_at = Utc.timestamp_opt(0, 0).unwrap();
    // Compact bundles send every group's ranges once at the top level; the
    // per-site bundles carry only the keys they may reference.
    let mut top_level_groups = std::collections::BTreeMap::new();
    for row in &rows {
        let (bundle, groups) =
            build_rule_bundle_with_groups(db, row, compact).await?;
        if compact {
            for group in groups {
                top_level_groups.insert(group.group_key.clone(), group);
            }
        }
        if row.updated_at > updated_at {
            updated_at = row.updated_at;
        }
        sites.push(Site {
            id: row.id.to_string(),
            name: row.name.clone(),
            domain: row.domain.clone(),
            alternate_domains: row.alternate_domains.clone(),
            status: site_status_proto(&row.status),
            rules: Some(bundle),
            trust_proxy_headers: row.trust_proxy_headers,
            trusted_header: row.trusted_header.clone(),
            trust_last_hop: row.trust_last_hop,
            forwarded_headers: forwarded_headers_proto(&row.forwarded_headers),
            downstream_timeout_secs:
                crate::defaults::normalize_site_downstream_timeout_secs(
                    row.downstream_timeout_secs,
                ),
            trusted_proxy_ranges: merge_trusted_proxy_ranges(
                &row.trusted_proxy_ranges,
                &row.trusted_proxy_group_ids,
                &group_ranges,
            ),
        });
    }

    let mut config = SiteConfig {
        sites,
        updated_at: to_timestamp(updated_at),
        config_hash: String::new(),
        server_header: crate::api::server_header_settings::load(db)
            .await
            .ok()
            .map(|value| ServerHeaderConfig {
                mode: value.mode,
                value: value.value,
            }),
        ip_groups: if compact {
            top_level_groups.into_values().collect()
        } else {
            Vec::new()
        },
        upstream_pq_mode: crate::api::tls_settings::load(db)
            .await
            .map(|settings| settings.upstream_pq_mode)
            .unwrap_or_default(),
    };
    config.config_hash = fingerprint(&config);
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::route_match_type;

    #[test]
    fn forwarded_headers_proto_maps_three_modes() {
        assert_eq!(forwarded_headers_proto("append"), 1);
        assert_eq!(forwarded_headers_proto("replace"), 2);
        assert_eq!(forwarded_headers_proto("off"), 3);
        // Rows that predate the column keep the agent's legacy default.
        assert_eq!(forwarded_headers_proto(""), 0);
        assert_eq!(forwarded_headers_proto("unknown"), 0);
    }

    /// The per-site compression switch must travel in the site cache
    /// settings, including when it is the only non-default field: otherwise
    /// the bundle would omit the settings and the edge would never see it.
    #[test]
    fn response_compression_reaches_the_site_cache_settings() {
        let timestamp = Utc::now();
        let mut site = crate::models::site::Model {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            name: "site".to_string(),
            domain: "example.com".to_string(),
            alternate_domains: Vec::new(),
            target_tags: Vec::new(),
            status: "active".to_string(),
            plan: "free".to_string(),
            cache_quota_mb: 1024,
            cache_max_file_size_mb: None,
            cache_type_limits_mb: None,
            cache_type_policy: None,
            image_optimization: None,
            response_compression_enabled: false,
            trust_proxy_headers: false,
            trusted_header: crate::models::trusted_header::DEFAULT.to_string(),
            trust_last_hop: true,
            failover_policy: "inherit".to_string(),
            trusted_proxy_ranges: Vec::new(),
            forwarded_headers: "append".to_string(),
            trusted_proxy_group_ids: Vec::new(),
            origin_verify_cert: None,
            downstream_timeout_secs: 60,
            response_replace: None,
            created_at: timestamp,
            updated_at: timestamp,
        };
        // Every cache field at its default: the bundle stays absent, so an
        // older agent sees exactly what it saw before the field existed.
        assert!(site_cache_settings_to_proto(&site).is_none());

        site.response_compression_enabled = true;
        let proto = site_cache_settings_to_proto(&site).expect("settings");
        assert!(proto.response_compression_enabled);
    }

    #[test]
    fn the_image_policy_reaches_the_bundle() {
        // Never configured: the field is absent, an old agent is unaffected.
        assert!(image_optimization_to_proto(None).is_none());
        // Unparsable (a hand-edited row): dropped, not fatal.
        assert!(image_optimization_to_proto(Some(
            &serde_json::json!({"enabled": "yes"})
        ))
        .is_none());
        // Configured: every knob travels.
        let value = serde_json::json!({
            "enabled": true,
            "formats": ["avif", "webp"],
            "png_quality": 91,
            "jpeg_quality": 82,
            "avif_quality": 73,
            "avif_speed": 5
        });
        let proto = image_optimization_to_proto(Some(&value)).expect("policy");
        assert!(proto.enabled);
        assert_eq!(proto.formats, vec!["avif".to_string(), "webp".to_string()]);
        assert_eq!(proto.png_quality, 91);
        assert_eq!(proto.jpeg_quality, 82);
        assert_eq!(proto.avif_quality, 73);
        assert_eq!(proto.avif_speed, 5);
        // A disabled policy is still sent: "configured off" differs from
        // "never configured" only in the console, and the data plane ignores
        // it either way.
        let off = image_optimization_to_proto(Some(&serde_json::json!({
            "enabled": false
        })))
        .expect("disabled policy");
        assert!(!off.enabled);
    }

    #[test]
    fn timestamps_roundtrip() {
        let value = Utc::now();
        let ts = to_timestamp(value).expect("timestamp");
        let back = from_timestamp(Some(&ts));
        assert_eq!(back.timestamp(), value.timestamp());
        assert!(from_timestamp(None) <= Utc::now());
    }

    #[test]
    fn status_mappings_match_the_proto() {
        assert_eq!(site_status_proto(site_status::ACTIVE), 0);
        assert_eq!(site_status_proto(site_status::PAUSED), 1);
        assert_eq!(site_status_proto(site_status::PENDING), 2);
        assert_eq!(acme_challenge_proto(Some(acme_challenge::DNS_01)), 1);
        assert_eq!(acme_challenge_proto(Some(acme_challenge::HTTP_01)), 0);
        assert_eq!(acme_challenge_proto(None), 0);
    }

    /// Issue #133: a 109k-CIDR global group, duplicated per site and again in
    /// the site's IP access rules, pushed the bundle past tonic's 4 MiB
    /// default and the agent could never sync. The limits and the compact
    /// bundle both have to keep this below `MAX_GRPC_MESSAGE_SIZE`.
    #[test]
    fn a_large_ip_group_exceeds_the_old_grpc_limit() {
        let ranges: Vec<String> = (0..109_205)
            .map(|i| {
                format!("10.{}.{}.0/24", (i / 65_536) % 256, (i / 256) % 256)
            })
            .collect();
        let bundle = RuleBundle {
            ip_groups: vec![IpGroupSnapshot {
                group_key: "shield".to_string(),
                ip_ranges: ranges.clone(),
            }],
            ip_access_rules: vec![IpAccessRule {
                id: "shield".to_string(),
                name: "IP Shield Blacklist".to_string(),
                ip_ranges: ranges,
                ..Default::default()
            }],
            ..Default::default()
        };
        let config = SiteConfig {
            sites: (0..3)
                .map(|i| Site {
                    id: format!("site-{i}"),
                    name: format!("site-{i}"),
                    domain: format!("s{i}.example.com"),
                    rules: Some(bundle.clone()),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let encoded = config.encoded_len();
        assert!(
            encoded > 4 * 1024 * 1024,
            "the regression needs a bundle over the old 4 MiB default, got {encoded}"
        );
        assert!(encoded < pingwaf_proto::MAX_GRPC_MESSAGE_SIZE);
    }

    /// Compact bundles reference the group by key and send its ranges once
    /// in `SiteConfig.ip_groups`; the legacy form embeds them per site.
    #[test]
    fn compact_ip_groups_carry_the_key_not_the_ranges() {
        let group =
            ip_group_model(Uuid::new_v4(), &["10.0.0.0/8", "192.168.0.0/16"]);
        let legacy = ip_group_to_proto(&group, false);
        assert_eq!(legacy.ip_ranges, group.ip_ranges);
        assert!(legacy.group_key.is_empty());

        let compact = ip_group_to_proto(&group, true);
        assert!(compact.ip_ranges.is_empty());
        assert_eq!(compact.group_key, group.group_key);
    }

    /// The compact form sends a 109k-CIDR group once for the whole bundle
    /// instead of once per site (and again in each site's access rules).
    #[test]
    fn a_compact_bundle_keeps_one_copy_of_a_large_group() {
        let ranges: Vec<String> = (0..109_205)
            .map(|i| {
                format!("10.{}.{}.0/24", (i / 65_536) % 256, (i / 256) % 256)
            })
            .collect();
        let sites: Vec<Site> = (0..3)
            .map(|i| Site {
                id: format!("site-{i}"),
                name: format!("site-{i}"),
                domain: format!("s{i}.example.com"),
                rules: Some(RuleBundle {
                    ip_group_keys: vec!["shield".to_string()],
                    ip_access_rules: vec![IpAccessRule {
                        id: "shield".to_string(),
                        name: "IP Shield Blacklist".to_string(),
                        group_key: "shield".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            })
            .collect();
        let config = SiteConfig {
            sites,
            ip_groups: vec![IpGroupSnapshot {
                group_key: "shield".to_string(),
                ip_ranges: ranges,
            }],
            ..Default::default()
        };
        let encoded = config.encoded_len();
        assert!(
            encoded < 2 * 1024 * 1024,
            "compact bundle must carry the group once, got {encoded}"
        );
    }

    #[test]
    fn fingerprints_are_stable_and_order_sensitive() {
        let bundle = RuleBundle {
            site_id: Uuid::nil().to_string(),
            ..Default::default()
        };
        assert_eq!(fingerprint(&bundle), fingerprint(&bundle));
        assert_eq!(fingerprint(&bundle).len(), 16);

        let mut other = bundle.clone();
        other.site_id = Uuid::new_v4().to_string();
        assert_ne!(fingerprint(&bundle), fingerprint(&other));
    }

    #[test]
    fn failover_fields_change_the_fingerprint() {
        let bundle = RuleBundle {
            site_id: Uuid::nil().to_string(),
            ..Default::default()
        };

        // A site switching its policy must re-push its bundle.
        let mut per_site = bundle.clone();
        per_site.site_policies = vec![SitePolicy {
            domain: "shop.example.com".to_string(),
            alternate_domains: vec!["m.shop.example.com".to_string()],
            mode: failover_mode_of("closed") as i32,
        }];
        assert_ne!(fingerprint(&bundle), fingerprint(&per_site));
        // INHERIT degrades to the same encoding as the field's absence, so a
        // no-op edit does not manufacture a spurious hash change.
        let mut inherit = bundle.clone();
        inherit.site_policies = vec![SitePolicy {
            domain: "shop.example.com".to_string(),
            alternate_domains: Vec::new(),
            mode: failover_mode_of("inherit") as i32,
        }];
        assert_ne!(fingerprint(&bundle), fingerprint(&inherit));

        // The global default is `optional`: set is encoded, unset is not.
        let mut default_open = bundle.clone();
        default_open.default_fail_open = Some(false);
        assert_ne!(fingerprint(&bundle), fingerprint(&default_open));
    }

    #[test]
    fn unknown_failover_policies_degrade_to_inherit() {
        assert_eq!(failover_mode_of("open"), FailoverMode::FailoverOpen);
        assert_eq!(failover_mode_of("closed"), FailoverMode::FailoverClosed);
        for policy in ["inherit", "", "bogus"] {
            assert_eq!(failover_mode_of(policy), FailoverMode::FailoverInherit);
        }
    }

    #[test]
    fn json_objects_become_string_maps() {
        let value = serde_json::json!({ "token": "abc", "retries": 3 });
        let map = json_to_string_map(&Some(value));
        assert_eq!(map.get("token").map(String::as_str), Some("abc"));
        assert_eq!(map.get("retries").map(String::as_str), Some("3"));
        assert!(json_to_string_map(&None).is_empty());
    }

    fn bot_row(enabled: bool, ua_analysis: bool) -> bot_protection::Model {
        bot_protection::Model {
            id: Uuid::new_v4(),
            site_id: Uuid::nil(),
            enabled,
            ua_analysis,
            js_detection: true,
            automation_exceptions: serde_json::json!([]),
            blocked_tls_fingerprints: Vec::new(),
            tls_fingerprint: false,
            behavioral_analysis: false,
            action: "challenge".to_string(),
            known_bots_whitelist: serde_json::json!([
                "Googlebot",
                1,
                "bingbot"
            ]),
            verified_ip_group_id: None,
            ip_verification_enabled: false,
            dns_verification_enabled: false,
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn bot_protection_proto_skips_malformed_whitelist_entries() {
        let row = bot_row(true, true);
        let proto = bot_protection_to_proto(Some(&row), Vec::new());
        assert!(proto.enabled);
        assert_eq!(proto.action, action::to_proto("challenge"));
        assert_eq!(
            proto.known_bots_whitelist,
            vec!["Googlebot".to_string(), "bingbot".to_string()]
        );

        // Other detectors stay enabled independently of UA analysis.
        let row = bot_row(true, false);
        let proto = bot_protection_to_proto(Some(&row), Vec::new());
        assert!(!proto.enabled, "legacy agents must not run UA checks");
        assert_eq!(proto.detectors_enabled, Some(true));
        assert!(proto.js_detection);
        assert_eq!(proto.ua_analysis, Some(false));

        // No row yet: disabled defaults.
        let proto = bot_protection_to_proto(None, Vec::new());
        assert!(!proto.enabled);
        assert!(proto.known_bots_whitelist.is_empty());
    }

    #[test]
    fn bot_protection_proto_carries_verification_flags() {
        let mut row = bot_row(true, true);
        row.ip_verification_enabled = true;
        row.dns_verification_enabled = true;
        let proto = bot_protection_to_proto(
            Some(&row),
            vec!["192.168.0.0/16".to_string()],
        );
        assert!(proto.ip_verification_enabled);
        assert!(proto.dns_verification_enabled);
        assert_eq!(
            proto.verified_bot_ranges,
            vec!["192.168.0.0/16".to_string()]
        );
    }

    #[test]
    fn waf_config_emits_off_overrides_for_builtin_rules_only() {
        let base = rule::Model {
            id: Uuid::new_v4(),
            group_id: None,
            site_id: Uuid::nil(),
            name: "r".into(),
            description: None,
            expression: "true".into(),
            action: action::BLOCK.into(),
            severity: 3,
            tags: vec!["sqli".into()],
            enabled: true,
            mode: mode::MONITOR.into(),
            priority: 0,
            managed_rule_id: None,
            skip_rule_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        // A managed-linked seed rule switched off emits a disable override,
        // whether via `mode = off` or `enabled = false`. The override names
        // the stable managed id, not the row's UUID — the engine knows no
        // rule by the UUID, so that is what makes the switch bite.
        let mut off_builtin = base.clone();
        off_builtin.managed_rule_id = Some("PINGWAF-1010".into());
        off_builtin.mode = mode::OFF.into();
        let proto = rule_to_proto(&off_builtin);
        assert_eq!(proto.id, "PINGWAF-1010");
        let config = waf_config_to_proto(&[], &[proto], &[], None);
        assert_eq!(config.managed_overrides.len(), 1);
        assert_eq!(config.managed_overrides[0].rule_id, "PINGWAF-1010");
        assert!(!config.managed_overrides[0].enabled);

        let mut disabled_builtin = off_builtin.clone();
        disabled_builtin.mode = mode::MONITOR.into();
        disabled_builtin.enabled = false;
        let config = waf_config_to_proto(
            &[],
            &[rule_to_proto(&disabled_builtin)],
            &[],
            None,
        );
        assert_eq!(config.managed_overrides.len(), 1);
        assert_eq!(config.managed_overrides[0].rule_id, "PINGWAF-1010");

        // Enabled built-in rules produce no override.
        let mut on_builtin = off_builtin.clone();
        on_builtin.enabled = true;
        on_builtin.mode = mode::MONITOR.into();
        let config =
            waf_config_to_proto(&[], &[rule_to_proto(&on_builtin)], &[], None);
        assert!(config.managed_overrides.is_empty());

        // A disabled custom rule never produces an override — custom rules
        // travel through `custom_rules` and are filtered engine-side. Its
        // proto id stays the row UUID.
        let mut off_custom = base.clone();
        off_custom.enabled = false;
        off_custom.mode = mode::OFF.into();
        let custom_proto = rule_to_proto(&off_custom);
        assert_eq!(custom_proto.id, off_custom.id.to_string());
        let config = waf_config_to_proto(&[custom_proto], &[], &[], None);
        assert!(config.managed_overrides.is_empty());
        assert_eq!(config.custom_rules.len(), 1);
    }

    #[test]
    fn managed_linked_seed_rows_never_enter_custom_rules() {
        // The original defect: seed rows duplicating managed rules travelled
        // as custom rules, so every site evaluated the same payload twice and
        // the UUID-vs-`PINGWAF-*` id assumption made managed_overrides
        // permanently empty.
        let seed = rule::Model {
            managed_rule_id: Some("PINGWAF-1002".into()),
            skip_rule_id: None,
            name: "SQL 注入检测".into(),
            expression: "cf.waf.score.sqli ge 40".into(),
            tags: vec!["sqli".into()],
            ..waf_rule_row()
        };
        let custom = rule::Model {
            name: "自定义规则".into(),
            ..waf_rule_row()
        };
        let rows = [seed, custom];

        let managed: Vec<WafRule> = rows
            .iter()
            .filter(|r| r.managed_rule_id.is_some())
            .map(rule_to_proto)
            .collect();
        let custom_rules: Vec<WafRule> = rows
            .iter()
            .filter(|r| r.managed_rule_id.is_none())
            .map(rule_to_proto)
            .collect();
        let config = waf_config_to_proto(&custom_rules, &managed, &[], None);
        // Only the genuinely custom rule is pushed; the seed survives solely
        // as (empty) override control over the managed rule.
        assert_eq!(config.custom_rules.len(), 1);
        assert_eq!(config.custom_rules[0].name, "自定义规则");
        assert!(config.managed_overrides.is_empty());
        // The seed's tags still drive the family detection switch.
        assert!(config.sqli_detection);
    }

    #[test]
    fn a_monitor_seed_forwards_the_managed_downgrade() {
        let mut seed = rule::Model {
            managed_rule_id: Some("PINGWAF-1002".into()),
            skip_rule_id: None,
            name: "SQL 注入检测".into(),
            ..waf_rule_row()
        };
        seed.mode = mode::MONITOR.into();
        let managed = vec![rule_to_proto(&seed)];
        let config = waf_config_to_proto(&[], &managed, &[], None);
        assert_eq!(config.monitor_managed_rules, vec!["PINGWAF-1002"]);
        assert!(config.managed_overrides.is_empty());
    }

    fn waf_rule_row() -> rule::Model {
        rule::Model {
            id: Uuid::new_v4(),
            group_id: None,
            site_id: Uuid::nil(),
            name: String::new(),
            description: None,
            expression: "true".into(),
            action: action::BLOCK.into(),
            severity: 3,
            tags: Vec::new(),
            enabled: true,
            mode: mode::MONITOR.into(),
            priority: 0,
            managed_rule_id: None,
            skip_rule_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn waf_mode_follows_the_strongest_rule() {
        let base = rule::Model {
            id: Uuid::new_v4(),
            group_id: None,
            site_id: Uuid::nil(),
            name: "r".into(),
            description: None,
            expression: "true".into(),
            action: action::BLOCK.into(),
            severity: 3,
            tags: vec!["sqli".into()],
            enabled: true,
            mode: mode::MONITOR.into(),
            priority: 0,
            managed_rule_id: None,
            skip_rule_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let monitoring = vec![rule_to_proto(&base)];
        let config = waf_config_to_proto(&monitoring, &[], &[], None);
        assert!(config.enabled);
        assert_eq!(config.mode, WAF_MODE_MONITOR);
        assert!(config.sqli_detection);
        // Without a posture row the paranoia level stays at the default
        // instead of riding on rule severity.
        assert_eq!(config.paranoia_level, 2);
        assert!(!config.advanced_mode);
        assert!(config.monitor_categories.is_empty());
        assert!(config.monitor_stacks.is_empty());

        let mut blocking = base.clone();
        blocking.mode = mode::BLOCK.into();
        let config =
            waf_config_to_proto(&[rule_to_proto(&blocking)], &[], &[], None);
        assert_eq!(config.mode, WAF_MODE_BLOCK);

        let mut disabled = base.clone();
        disabled.enabled = false;
        let config =
            waf_config_to_proto(&[rule_to_proto(&disabled)], &[], &[], None);
        // The engine switch is explicit now: a disabled rule only drops the
        // derived mode to its floor, the managed engine itself stays on. The
        // floor is monitor — a site without a posture row never loses
        // detection entirely just because nobody configured a rule.
        assert!(config.enabled);
        assert_eq!(config.mode, WAF_MODE_MONITOR);

        // An explicit off switch turns the config off regardless of rules.
        let mut off =
            waf_settings_row(Uuid::nil(), true, Vec::new(), Vec::new());
        off.waf_enabled = false;
        let config = waf_config_to_proto(&monitoring, &[], &[], Some(&off));
        assert!(!config.enabled);
    }

    fn waf_settings_row(
        site_id: Uuid,
        advanced_mode: bool,
        categories: Vec<String>,
        stacks: Vec<String>,
    ) -> waf_settings::Model {
        waf_settings_row_with_rules(
            site_id,
            advanced_mode,
            categories,
            stacks,
            Vec::new(),
        )
    }

    fn waf_settings_row_with_rules(
        site_id: Uuid,
        advanced_mode: bool,
        categories: Vec<String>,
        stacks: Vec<String>,
        managed_rules: Vec<String>,
    ) -> waf_settings::Model {
        waf_settings::Model {
            id: Uuid::new_v4(),
            site_id,
            waf_enabled: true,
            mode: mode::OFF.into(),
            paranoia_level: 2,
            advanced_mode,
            monitor_categories: categories,
            monitor_stacks: stacks,
            monitor_managed_rules: managed_rules,
            body_stage_timeout_secs: DEFAULT_BODY_STAGE_TIMEOUT_SECS,
            auto_ban: serde_json::json!(pingwaf_proto::WafAutoBan::RECOMMENDED),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn waf_config_merges_site_settings() {
        let base = rule::Model {
            id: Uuid::new_v4(),
            group_id: None,
            site_id: Uuid::nil(),
            name: "r".into(),
            description: None,
            expression: "true".into(),
            action: action::BLOCK.into(),
            severity: 2,
            tags: vec!["sql-injection".into()],
            enabled: true,
            mode: mode::MONITOR.into(),
            priority: 0,
            managed_rule_id: None,
            skip_rule_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let rules = vec![rule_to_proto(&base)];

        // A lone advanced-mode switch must still yield an enabled config so
        // the data plane spins up the strict managed engine.
        let advanced =
            waf_settings_row(Uuid::nil(), true, Vec::new(), Vec::new());
        let config = waf_config_to_proto(&rules, &[], &[], Some(&advanced));
        assert!(config.enabled);
        assert!(config.advanced_mode);

        // Monitor lists flow through verbatim; the data plane ignores
        // unknown names.
        let monitored = waf_settings_row(
            Uuid::nil(),
            false,
            vec!["sqli".into(), "ssti".into()],
            vec!["java".into()],
        );
        let config = waf_config_to_proto(&rules, &[], &[], Some(&monitored));
        assert!(config.enabled);
        assert!(!config.advanced_mode);
        assert_eq!(config.monitor_categories, vec!["sqli", "ssti"]);
        assert_eq!(config.monitor_stacks, vec!["java"]);

        // A per-rule managed downgrade alone also enables the config and
        // flows through verbatim.
        let per_rule = waf_settings_row_with_rules(
            Uuid::nil(),
            false,
            Vec::new(),
            Vec::new(),
            vec!["PINGWAF-1010".into()],
        );
        let config = waf_config_to_proto(&[], &[], &[], Some(&per_rule));
        assert!(config.enabled);
        assert_eq!(config.monitor_managed_rules, vec!["PINGWAF-1010"]);

        // No rules and no settings row: the engine defaults to on — the
        // managed ruleset ships enabled for every site until switched off —
        // and the mode floors at monitor, not off.
        let config = waf_config_to_proto(&[], &[], &[], None);
        assert!(config.enabled);
        assert_eq!(config.mode, WAF_MODE_MONITOR);
    }

    #[test]
    fn missing_settings_row_floors_at_monitor() {
        // D14: no posture row must never hand the data plane `off`. The engine
        // treats off as "return Pass immediately", so an unconfigured site
        // produced zero telemetry — weaker than monitor and impossible to
        // distinguish from a broken WAF.
        let disabled = rule::Model {
            id: Uuid::new_v4(),
            group_id: None,
            site_id: Uuid::nil(),
            name: "r".into(),
            description: None,
            expression: "true".into(),
            action: action::BLOCK.into(),
            severity: 3,
            tags: vec!["sqli".into()],
            enabled: false,
            mode: mode::BLOCK.into(),
            priority: 0,
            managed_rule_id: None,
            skip_rule_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        // Empty rule list and "all rules disabled" both fall back to monitor.
        let empty: Vec<WafRule> = Vec::new();
        let all_disabled = vec![rule_to_proto(&disabled)];
        for rules in [&empty, &all_disabled] {
            let config = waf_config_to_proto(rules, &[], &[], None);
            assert!(config.enabled, "engine must stay on");
            assert_eq!(config.mode, WAF_MODE_MONITOR, "rules: {rules:?}");
        }

        // An explicit row is still the only way to get `off`, and a row that
        // says block keeps winning over the fallback.
        let mut row =
            waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
        assert_eq!(
            waf_config_to_proto(&[], &[], &[], Some(&row)).mode,
            WAF_MODE_OFF
        );
        row.mode = mode::MONITOR.into();
        assert_eq!(
            waf_config_to_proto(&[], &[], &[], Some(&row)).mode,
            WAF_MODE_MONITOR
        );
        row.mode = mode::BLOCK.into();
        assert_eq!(
            waf_config_to_proto(&[], &[], &[], Some(&row)).mode,
            WAF_MODE_BLOCK
        );
    }

    #[test]
    fn site_mode_and_paranoia_come_from_the_settings_row() {
        let blocking = rule::Model {
            id: Uuid::new_v4(),
            group_id: None,
            site_id: Uuid::nil(),
            name: "r".into(),
            description: None,
            expression: "true".into(),
            action: action::BLOCK.into(),
            severity: 5,
            tags: vec!["sqli".into()],
            enabled: true,
            mode: mode::BLOCK.into(),
            priority: 0,
            managed_rule_id: None,
            skip_rule_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let rules = vec![rule_to_proto(&blocking)];

        // A settings row wins over the rule derivation: an explicit monitor
        // mode stays monitor even when every rule enforces block.
        let mut row =
            waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
        row.mode = mode::MONITOR.into();
        let config = waf_config_to_proto(&rules, &[], &[], Some(&row));
        assert_eq!(config.mode, WAF_MODE_MONITOR);

        // A site without custom rules but with an explicit block mode runs
        // the engine in block — the mode no longer silently rides on the
        // rules (the legacy "no rules means off" trap).
        let mut row =
            waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
        row.mode = mode::BLOCK.into();
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert!(config.enabled);
        assert_eq!(config.mode, WAF_MODE_BLOCK);

        // Paranoia level is site-configured, not severity-derived: a
        // severity-5 rule no longer raises the sensitivity.
        let mut row =
            waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
        row.mode = mode::BLOCK.into();
        row.paranoia_level = 1;
        let config = waf_config_to_proto(&rules, &[], &[], Some(&row));
        assert_eq!(config.paranoia_level, 1);

        // Out-of-range stored values are clamped to the protocol range.
        row.paranoia_level = 9;
        let config = waf_config_to_proto(&rules, &[], &[], Some(&row));
        assert_eq!(config.paranoia_level, 4);
    }

    #[test]
    fn body_stage_timeout_defaults_to_30_without_a_settings_row() {
        // No posture row: the data plane's own default is the only sane
        // answer, and it must travel explicitly rather than as the wire's
        // "unset" 0 — the agent reads 0 as "use my default", which would
        // hide a control-plane/agent default mismatch.
        let config = waf_config_to_proto(&[], &[], &[], None);
        assert_eq!(config.body_stage_timeout_secs, 30);

        // A row created by the API carries the same default.
        let row = waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert_eq!(config.body_stage_timeout_secs, 30);
    }

    #[test]
    fn body_stage_timeout_is_carried_and_clamped() {
        let mut row =
            waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());

        // A site-level value flows through unchanged inside 1..=30.
        row.body_stage_timeout_secs = 1;
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert_eq!(config.body_stage_timeout_secs, 1);

        row.body_stage_timeout_secs = 30;
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert_eq!(config.body_stage_timeout_secs, 30);

        // Out-of-band rows (a hand-edited database, a row written before the
        // column existed) can never widen or zero the window: 0 reads as
        // unset, anything above the ceiling is clamped.
        row.body_stage_timeout_secs = 0;
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert_eq!(config.body_stage_timeout_secs, 30);

        row.body_stage_timeout_secs = -5;
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert_eq!(config.body_stage_timeout_secs, 30);

        row.body_stage_timeout_secs = 31;
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert_eq!(config.body_stage_timeout_secs, 30);

        row.body_stage_timeout_secs = 3600;
        let config = waf_config_to_proto(&[], &[], &[], Some(&row));
        assert_eq!(config.body_stage_timeout_secs, 30);
    }

    fn pool_model(
        name: &str,
        lb_algorithm: &str,
        sni: Option<&str>,
        is_default: bool,
    ) -> site_upstream_pools::Model {
        site_upstream_pools::Model {
            tunnel_id: None,
            pq_mode: "inherit".into(),
            last_kx_group: None,
            last_pq: None,
            last_probed_at: None,
            id: Uuid::new_v4(),
            site_id: Uuid::nil(),
            name: name.into(),
            lb_algorithm: lb_algorithm.into(),
            sni: sni.map(Into::into),
            verify_cert: None,
            health_check_enabled: false,
            health_check_path: "/".into(),
            health_check_interval_seconds: 10,
            health_check_timeout_ms: 3000,
            health_check_unhealthy_threshold: 2,
            health_check_healthy_threshold: 1,
            address_family: "auto".into(),
            is_default,
            created_at: Utc::now(),
        }
    }

    fn node_model(
        pool_id: Uuid,
        address: &str,
        weight: i32,
    ) -> site_upstreams::Model {
        site_upstreams::Model {
            id: Uuid::new_v4(),
            site_id: Uuid::nil(),
            pool_id,
            name: "origin".into(),
            address: address.into(),
            weight,
            tls: false,
            health_status: "unknown".into(),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn pools_group_their_nodes_and_skip_empty_ones() {
        let default_pool = pool_model("default", "round_robin", None, true);
        let tls_pool =
            pool_model("static", "hash:path", Some("cdn.example.com"), false);
        let empty_pool = pool_model("empty", "round_robin", None, false);

        let nodes = vec![
            node_model(default_pool.id, "10.0.0.1:8080", 3),
            node_model(default_pool.id, "10.0.0.2:8080", 1),
            node_model(tls_pool.id, "10.0.0.3:9090", 2),
        ];

        let configs = pools_to_proto(
            &[default_pool.clone(), tls_pool, empty_pool],
            &nodes,
            None,
        );
        assert_eq!(configs.len(), 2);

        assert_eq!(configs[0].name, "default");
        assert_eq!(configs[0].pool_id, default_pool.id.to_string());
        assert!(configs[0].is_default);
        assert_eq!(configs[0].algo, "round_robin");
        assert_eq!(configs[0].algorithm, 0);
        assert_eq!(configs[0].peers.len(), 2);
        assert_eq!(configs[0].peers[0].weight, 3);
        assert_eq!(configs[0].sni, "");

        assert_eq!(configs[1].name, "static");
        assert_eq!(configs[1].algo, "hash:path");
        assert_eq!(configs[1].sni, "cdn.example.com");
        assert_eq!(configs[1].peers.len(), 1);
        assert!(!configs[1].is_default);

        assert!(pools_to_proto(&[], &nodes, None).is_empty());
    }

    #[test]
    fn pools_pass_verify_cert_through() {
        let mut pool = pool_model("default", "round_robin", None, true);
        pool.verify_cert = Some(false);
        let nodes = vec![node_model(pool.id, "10.0.0.1:8080", 1)];
        let configs = pools_to_proto(&[pool], &nodes, None);
        assert_eq!(configs[0].verify_cert, Some(false));
    }

    /// `$host` SNI plus a disabled certificate check (pool pin, site default
    /// or deployment-wide fallback) is the combination the config builder
    /// warns about; every other shape stays silent.
    #[test]
    fn host_sni_without_verification_is_detected() {
        let flagged =
            |sni: Option<&str>, pin: Option<bool>| site_upstream_pools::Model {
                verify_cert: pin,
                ..pool_model("p", "round_robin", sni, false)
            };
        let pools = vec![
            flagged(Some("$host"), None),
            flagged(Some("$host"), Some(false)),
            flagged(Some("$host"), Some(true)),
            flagged(Some("origin.example.com"), None),
            flagged(None, None),
        ];

        // Deployment-wide verify off: both unpinned and explicitly-off
        // `$host` pools are flagged.
        assert_eq!(
            host_sni_without_verification(&pools, Some(false)),
            vec!["p", "p"]
        );
        // Strict everywhere: only the pool's own `Some(false)` pin flags.
        assert_eq!(
            host_sni_without_verification(&pools, Some(true)),
            vec!["p"]
        );
        // No opinion at any level: only the explicit pin flags.
        assert_eq!(host_sni_without_verification(&pools, None), vec!["p"]);
    }

    /// The three-level certificate-verification cascade: a pool pin wins
    /// over the site default; a pool without one inherits the site value;
    /// when both are unset the wire value stays `NULL` (the agent fills in
    /// the deployment-wide default from `RuleBundle.origin_verify_cert`).
    #[test]
    fn site_origin_verify_cert_cascade() {
        let pinned_true = site_upstream_pools::Model {
            verify_cert: Some(true),
            ..pool_model(
                "pinned-true",
                "round_robin",
                Some("a.example.com"),
                false,
            )
        };
        let unpinned =
            pool_model("unpinned", "round_robin", Some("b.example.com"), false);
        let pinned_false = site_upstream_pools::Model {
            verify_cert: Some(false),
            ..pool_model(
                "pinned-false",
                "round_robin",
                Some("c.example.com"),
                false,
            )
        };
        let both_unset = pool_model(
            "both-unset",
            "round_robin",
            Some("d.example.com"),
            false,
        );
        // Pools without nodes are skipped, so each pool carries one node.
        let nodes = vec![
            node_model(pinned_true.id, "10.0.0.1:8080", 1),
            node_model(unpinned.id, "10.0.0.2:8080", 1),
            node_model(pinned_false.id, "10.0.0.3:8080", 1),
            node_model(both_unset.id, "10.0.0.4:8080", 1),
        ];

        // Strict site default: the explicit opt-out survives, everything
        // unpinned inherits the site's verify.
        let configs = pools_to_proto(
            &[
                pinned_true.clone(),
                unpinned.clone(),
                pinned_false.clone(),
                both_unset.clone(),
            ],
            &nodes,
            Some(true),
        );
        assert_eq!(configs[0].verify_cert, Some(true), "pool pin wins");
        assert_eq!(configs[1].verify_cert, Some(true), "site fills in");
        assert_eq!(
            configs[2].verify_cert,
            Some(false),
            "explicit opt-out survives a strict site"
        );
        assert_eq!(configs[3].verify_cert, Some(true), "site fills in");

        // Lenient site default: only the strict pin keeps verifying.
        let configs = pools_to_proto(
            &[pinned_true, unpinned, pinned_false, both_unset],
            &nodes,
            Some(false),
        );
        assert_eq!(configs[0].verify_cert, Some(true), "pool pin wins");
        assert_eq!(configs[1].verify_cert, Some(false), "site fills in");
        assert_eq!(
            configs[2].verify_cert,
            Some(false),
            "opt-out keeps skipping"
        );
        assert_eq!(configs[3].verify_cert, Some(false), "site fills in");

        // No site opinion: the wire value stays `NULL` and the agent falls
        // back to `RuleBundle.origin_verify_cert`.
        let unpinned =
            pool_model("unpinned", "round_robin", Some("e.example.com"), false);
        let nodes = vec![node_model(unpinned.id, "10.0.0.5:8080", 1)];
        let configs = pools_to_proto(&[unpinned], &nodes, None);
        assert_eq!(
            configs[0].verify_cert, None,
            "global fallback is the agent's job"
        );
    }

    #[test]
    fn pools_carry_health_check_only_when_enabled() {
        let nodes_of =
            |pool_id: Uuid| vec![node_model(pool_id, "10.0.0.1:8080", 1)];

        // Disabled: no health check message at all — the agent stays on its
        // default TCP probe.
        let pool = pool_model("plain", "round_robin", None, false);
        let nodes = nodes_of(pool.id);
        let configs = pools_to_proto(&[pool], &nodes, None);
        assert_eq!(configs[0].health_check, None);

        // Enabled: every knob rides through, normalized path included.
        let mut pool = pool_model("plain", "round_robin", None, false);
        let nodes = nodes_of(pool.id);
        pool.health_check_enabled = true;
        pool.health_check_path = "/healthz".into();
        pool.health_check_interval_seconds = 15;
        pool.health_check_timeout_ms = 2000;
        pool.health_check_unhealthy_threshold = 3;
        pool.health_check_healthy_threshold = 2;
        let configs = pools_to_proto(&[pool], &nodes, None);
        let hc = configs[0].health_check.as_ref().expect("health check");
        assert!(hc.enabled);
        assert_eq!(hc.path, "/healthz");
        assert_eq!(hc.interval_seconds, 15);
        assert_eq!(hc.timeout_ms, 2000);
        assert_eq!(hc.unhealthy_threshold, 3);
        assert_eq!(hc.healthy_threshold, 2);

        // A corrupt row (zeroes) is clamped instead of producing a
        // zero-timeout probe downstream.
        let mut pool = pool_model("corrupt", "round_robin", None, false);
        let nodes = nodes_of(pool.id);
        pool.health_check_enabled = true;
        pool.health_check_interval_seconds = 0;
        pool.health_check_timeout_ms = 0;
        pool.health_check_unhealthy_threshold = 0;
        pool.health_check_healthy_threshold = 0;
        let configs = pools_to_proto(&[pool], &nodes, None);
        let hc = configs[0].health_check.as_ref().expect("health check");
        assert_eq!(hc.interval_seconds, 1);
        assert_eq!(hc.timeout_ms, 1);
        assert_eq!(hc.unhealthy_threshold, 1);
        assert_eq!(hc.healthy_threshold, 1);
    }

    fn route_model(
        enabled: bool,
        priority: Option<i32>,
        pool_id: Uuid,
    ) -> site_routes::Model {
        site_routes::Model {
            id: Uuid::new_v4(),
            site_id: Uuid::nil(),
            name: "r".into(),
            match_type: route_match_type::EXACT.into(),
            path: "/api".into(),
            priority,
            enabled,
            pool_id,
            ip_group_id: None,
            strip_prefix: false,
            rewrite_path: None,
            upstream_host: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn routes_skip_disabled_and_nodeless_pools() {
        let pool = pool_model("default", "round_robin", None, true);
        let empty = pool_model("empty", "round_robin", None, false);
        let nodes = vec![node_model(pool.id, "10.0.0.1:8080", 1)];

        let routes = vec![
            route_model(true, Some(10), pool.id),
            route_model(false, None, pool.id),
            route_model(true, None, empty.id),
        ];
        let protos = routes_to_proto(
            &routes,
            &[pool.clone(), empty.clone()],
            &nodes,
            &HashMap::new(),
        );
        assert_eq!(protos.len(), 1);
        assert_eq!(protos[0].pool_id, routes[0].pool_id.to_string());
        assert_eq!(protos[0].match_type, route_match_type::EXACT);
        assert_eq!(protos[0].path, "/api");
        assert_eq!(protos[0].priority, Some(10));

        // Losing the last node drops the route along with the pool.
        let protos =
            routes_to_proto(&routes, &[pool, empty], &[], &HashMap::new());
        assert!(protos.is_empty());
    }

    #[test]
    fn route_gates_expand_from_their_ip_group() {
        let pool = pool_model("default", "round_robin", None, true);
        let nodes = vec![node_model(pool.id, "10.0.0.1:8080", 1)];
        let group_id = Uuid::new_v4();
        let group = ip_groups::Model {
            id: group_id,
            name: "internal".into(),
            group_key: "internal-test".into(),
            description: None,
            ip_ranges: vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
            action: "allow".into(),
            is_global: false,
            apply_access: true,
            subscription_kind: None,
            subscription_enabled: true,
            source_url: None,
            sync_interval_minutes: None,
            last_synced_at: None,
            last_sync_error: None,
            enabled: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let mut gated = route_model(true, None, pool.id);
        gated.ip_group_id = Some(group_id);
        let open = route_model(true, None, pool.id);

        let groups: HashMap<Uuid, ip_groups::Model> =
            [(group_id, group)].into_iter().collect();
        let protos = routes_to_proto(
            &[gated.clone(), open],
            std::slice::from_ref(&pool),
            &nodes,
            &groups,
        );
        assert_eq!(protos.len(), 2);
        assert_eq!(
            protos[0].ip_ranges,
            vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()]
        );
        // An ungated route keeps matching every client.
        assert!(protos[1].ip_ranges.is_empty());

        // A gate the control plane can no longer resolve drops the route
        // instead of publishing it as match-everything.
        let protos = routes_to_proto(
            &[gated],
            std::slice::from_ref(&pool),
            &nodes,
            &HashMap::new(),
        );
        assert!(protos.is_empty());
    }

    #[test]
    fn trusted_proxy_ranges_merge_site_and_group_entries() {
        let group_id = Uuid::nil();
        let groups = HashMap::from([(
            group_id,
            vec!["10.0.0.0/8".to_string(), "203.0.113.0/24".to_string()],
        )]);
        let site = vec!["10.0.0.0/8".to_string(), "192.0.2.1/32".to_string()];

        // Site entries and group ranges union; duplicates collapse.
        let merged = merge_trusted_proxy_ranges(&site, &[group_id], &groups);
        assert_eq!(
            merged,
            vec![
                "10.0.0.0/8".to_string(),
                "192.0.2.1/32".to_string(),
                "203.0.113.0/24".to_string(),
            ]
        );

        // A group the loader skipped (disabled or deleted) widens nothing.
        let missing =
            merge_trusted_proxy_ranges(&site, &[Uuid::max()], &groups);
        assert_eq!(missing, site);
    }

    fn ip_rule_model(
        group_id: Option<Uuid>,
        ip_ranges: Vec<String>,
    ) -> ip_access_rules::Model {
        ip_access_rules::Model {
            id: Uuid::new_v4(),
            site_id: Uuid::nil(),
            name: "rule".into(),
            ip_ranges,
            action: "block".into(),
            note: None,
            enabled: true,
            path: String::new(),
            match_type: "prefix".to_string(),
            priority: 0,
            group_id,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn ip_group_model(id: Uuid, ranges: &[&str]) -> ip_groups::Model {
        ip_groups::Model {
            id,
            name: "group".into(),
            group_key: "group-test".into(),
            description: None,
            ip_ranges: ranges.iter().map(|r| r.to_string()).collect(),
            action: "allow".into(),
            is_global: false,
            apply_access: true,
            subscription_kind: None,
            subscription_enabled: true,
            source_url: None,
            sync_interval_minutes: None,
            last_synced_at: None,
            last_sync_error: None,
            enabled: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn group_backed_rules_expand_to_live_group_ranges() {
        let group_id = Uuid::new_v4();
        let group =
            ip_group_model(group_id, &["203.0.113.0/24", "198.51.100.7"]);

        // The rule keeps its own action; the ranges come from the group.
        let grouped = ip_rule_model(Some(group_id), Vec::new());
        let mut groups = HashMap::new();
        groups.insert(group_id, group.clone());
        let proto =
            ip_access_rule_to_proto(&grouped, &groups, false).expect("expands");
        assert_eq!(proto.ip_ranges, group.ip_ranges);
        assert_eq!(proto.action, ip_action::to_proto("block"));
        assert_eq!(proto.name, "rule");

        // A group-backed rule whose group is missing or disabled is skipped
        // when it has no ranges of its own.
        assert!(
            ip_access_rule_to_proto(&grouped, &HashMap::new(), false).is_none()
        );

        // A manual rule keeps its own ranges and ignores groups entirely.
        let manual = ip_rule_model(None, vec!["10.0.0.0/8".to_string()]);
        let proto =
            ip_access_rule_to_proto(&manual, &groups, false).expect("manual");
        assert_eq!(proto.ip_ranges, vec!["10.0.0.0/8".to_string()]);

        // A rule with neither group nor ranges matches nothing and is skipped.
        let empty = ip_rule_model(None, Vec::new());
        assert!(ip_access_rule_to_proto(&empty, &groups, false).is_none());
    }

    /* ── Linked certificates reach the data plane ─────────────────── */

    /// A linked certificate row as `site_certificate_links` makes it visible:
    /// owned by another site, carrying a complete PEM pair unless `pem` is
    /// `None` (an ACME order that has not been issued yet).
    fn linked_cert(
        domain: &str,
        pem: Option<&str>,
    ) -> site_certificates::Model {
        site_certificates::Model {
            id: Uuid::new_v4(),
            site_id: Some(Uuid::new_v4()),
            domain: domain.to_string(),
            cert_pem: pem.map(|pem| format!("{pem}-CERT")),
            key_pem: pem.map(|pem| format!("{pem}-KEY")),
            issuer: None,
            not_before: None,
            expires_at: None,
            auto_renew: true,
            acme_email: None,
            acme_challenge_type: acme_challenge::HTTP_01.to_string(),
            acme_dns_provider: None,
            acme_dns_config: None,
            acme_issuer_agent_id: None,
            status: "active".to_string(),
            failure_reason: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// A posture row that selects nothing and asks for nothing: the shape of a
    /// site a certificate was just bound to.
    fn bare_ssl_row(site_id: Uuid) -> site_ssl::Model {
        site_ssl::Model {
            id: Uuid::new_v4(),
            site_id,
            cert_pem: None,
            key_pem: None,
            issuer: None,
            domain: "a.example.com".to_string(),
            expires_at: None,
            auto_renew: true,
            acme_email: None,
            acme_challenge_type: None,
            acme_dns_provider: None,
            acme_dns_config: None,
            https_enabled: true,
            min_tls_version: "1.2".to_string(),
            max_tls_version: None,
            pq_mode: "prefer".to_string(),
            last_tls_version: None,
            last_kx_group: None,
            last_pq: None,
            last_posture_at: None,
            last_tls_backend: None,
            last_pq_available: None,
            self_signed: false,
            certificate_id: None,
            mtls_enabled: false,
            mtls_client_ca: None,
            mtls_organization: None,
            mtls_require_client_cert: false,
            hsts_enabled: false,
            hsts_max_age: 0,
            always_use_https: false,
            http1_enabled: true,
            http2_enabled: true,
            created_at: Utc::now(),
        }
    }

    fn certs(
        own: Vec<site_certificates::Model>,
        linked: Vec<site_certificates::Model>,
    ) -> SiteCertificates {
        SiteCertificates { own, linked }
    }

    fn hosts<'a>(domain: &'a str, alternate: &'a [String]) -> SiteHosts<'a> {
        SiteHosts { domain, alternate }
    }

    /// The gap this closes: sharing a certificate only granted *selection*, so a
    /// site that never picked one out of its grants served no certificate at
    /// all. A site with no material of its own now serves the linked PEM.
    #[test]
    fn a_linked_certificate_is_injected_when_the_site_has_none_of_its_own() {
        let site_id = Uuid::new_v4();
        let row = bare_ssl_row(site_id);
        let linked = vec![linked_cert("a.example.com", Some("linked"))];

        let ssl = ssl_to_proto(
            &row,
            &certs(Vec::new(), linked),
            hosts("a.example.com", &[]),
            &MtlsPush::default(),
        );

        assert_eq!(ssl.cert_pem, "linked-CERT");
        assert_eq!(ssl.key_pem, "linked-KEY");
        // The edge attributes its certificate events through this id, and the
        // material really is that row's.
        assert!(!ssl.certificate_id.is_empty());
        // Sharing must never turn a certificate into an ACME order for the
        // site that borrowed it.
        assert!(!ssl.acme_enabled);
        // ... nor switch HTTPS on: that stays the site's own setting.
        assert!(ssl.enabled);
    }

    /// The priority rule: what the site chose itself always wins, so adding a
    /// link never silently replaces a certificate the operator selected.
    #[test]
    fn an_owned_selected_certificate_wins_over_a_linked_one() {
        let site_id = Uuid::new_v4();
        let mut row = bare_ssl_row(site_id);
        let mut own = linked_cert("a.example.com", Some("own"));
        own.site_id = Some(site_id);
        row.certificate_id = Some(own.id);
        let own_id = own.id.to_string();

        let ssl = ssl_to_proto(
            &row,
            &certs(
                vec![own],
                vec![linked_cert("a.example.com", Some("linked"))],
            ),
            hosts("a.example.com", &[]),
            &MtlsPush::default(),
        );

        assert_eq!(ssl.cert_pem, "own-CERT");
        assert_eq!(ssl.certificate_id, own_id);
    }

    /// ... and a site with no link keeps the historical behaviour: an HTTPS
    /// posture with no material, which the edge reports as a failed handshake
    /// rather than serving someone else's certificate.
    #[test]
    fn a_site_without_links_gets_no_certificate() {
        let row = bare_ssl_row(Uuid::new_v4());
        let ssl = ssl_to_proto(
            &row,
            &certs(Vec::new(), Vec::new()),
            hosts("a.example.com", &[]),
            &MtlsPush::default(),
        );

        assert!(ssl.cert_pem.is_empty());
        assert!(ssl.key_pem.is_empty());
        assert!(ssl.certificate_id.is_empty());
    }

    /// Several grants, one winner: the certificate that leaves the fewest site
    /// hostnames uncovered, i.e. the one whose handshake will actually work for
    /// most of the site.
    #[test]
    fn the_linked_certificate_covering_most_hostnames_wins() {
        let row = bare_ssl_row(Uuid::new_v4());
        let alternate = vec!["b.example.com".to_string()];
        let linked = vec![
            linked_cert("a.example.com", Some("narrow")),
            linked_cert("a.example.com,b.example.com", Some("wide")),
        ];

        let ssl = ssl_to_proto(
            &row,
            &certs(Vec::new(), linked),
            hosts("a.example.com", &alternate),
            &MtlsPush::default(),
        );

        assert_eq!(ssl.cert_pem, "wide-CERT");
    }

    /// A grant that covers nothing is worse than no certificate — the browser
    /// rejects the name instead of the handshake failing — so it is not served.
    #[test]
    fn a_linked_certificate_covering_nothing_is_not_injected() {
        let row = bare_ssl_row(Uuid::new_v4());
        let ssl = ssl_to_proto(
            &row,
            &certs(Vec::new(), vec![linked_cert("other.com", Some("wrong"))]),
            hosts("a.example.com", &[]),
            &MtlsPush::default(),
        );

        assert!(ssl.cert_pem.is_empty());
    }

    /// A linked row whose order has not been issued carries no PEM: it must not
    /// shadow a grant that can actually be served.
    #[test]
    fn an_unissued_linked_certificate_never_shadows_a_servable_one() {
        let row = bare_ssl_row(Uuid::new_v4());
        let linked = vec![
            linked_cert("a.example.com", None),
            linked_cert("a.example.com", Some("issued")),
        ];

        let ssl = ssl_to_proto(
            &row,
            &certs(Vec::new(), linked),
            hosts("a.example.com", &[]),
            &MtlsPush::default(),
        );

        assert_eq!(ssl.cert_pem, "issued-CERT");
    }

    /// The site's own ACME intent outranks a linked certificate: a site waiting
    /// for its own order must not start serving someone else's PEM, which would
    /// pre-empt the order it asked for.
    #[test]
    fn an_acme_site_is_not_preempted_by_a_linked_certificate() {
        let mut row = bare_ssl_row(Uuid::new_v4());
        row.acme_email = Some("admin@example.com".to_string());

        let ssl = ssl_to_proto(
            &row,
            &certs(Vec::new(), vec![linked_cert("a.example.com", Some("x"))]),
            hosts("a.example.com", &[]),
            &MtlsPush::default(),
        );

        assert!(ssl.cert_pem.is_empty());
        assert!(ssl.acme_enabled);
    }

    /// Same for a self-signed site: the posture asks the edge to generate a
    /// certificate, so it keeps doing that.
    #[test]
    fn a_self_signed_site_is_not_preempted_by_a_linked_certificate() {
        let mut row = bare_ssl_row(Uuid::new_v4());
        row.self_signed = true;

        let ssl = ssl_to_proto(
            &row,
            &certs(Vec::new(), vec![linked_cert("a.example.com", Some("x"))]),
            hosts("a.example.com", &[]),
            &MtlsPush::default(),
        );

        assert!(ssl.cert_pem.is_empty());
        assert!(ssl.self_signed);
    }
}

#[cfg(test)]
mod response_rate_proto_tests {
    use super::*;

    fn fixture() -> rate_limit_rules::Model {
        serde_json::from_value(serde_json::json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "site_id": "22222222-2222-4222-8222-222222222222",
            "name": "Response compatibility test",
            "expression": "",
            "exception_expression": "",
            "characteristics": ["ip"],
            "counting_mode": "response",
            "response_status_codes": [404, 403, 404],
            "period_seconds": 60,
            "threshold": 30,
            "action": "block",
            "mitigation_timeout_seconds": 300,
            "enabled": true,
            "priority": 100,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    #[test]
    fn response_rule_is_disabled_for_legacy_agents() {
        let row = fixture();
        let rule = rate_limit_to_proto(&row);

        assert_eq!(rule.counting_mode, 1);
        assert!(!rule.enabled);
        assert!(rule.response_enabled);

        assert_eq!(rule.response_status_codes, vec![403, 404]);
    }

    #[test]
    fn disabled_response_rule_stays_disabled() {
        let mut row = fixture();
        row.enabled = false;

        let rule = rate_limit_to_proto(&row);

        assert!(!rule.enabled);
        assert!(!rule.response_enabled);
    }

    #[test]
    fn request_rule_remains_legacy_compatible() {
        let mut row = fixture();
        row.counting_mode = "request".to_string();

        let rule = rate_limit_to_proto(&row);

        assert_eq!(rule.counting_mode, 0);
        assert!(rule.enabled);
        assert!(!rule.response_enabled);
        assert!(rule.response_status_codes.is_empty());
    }

    #[test]
    fn disabled_request_rule_stays_disabled() {
        let mut row = fixture();
        row.counting_mode = "request".to_string();
        row.enabled = false;

        let rule = rate_limit_to_proto(&row);

        assert!(!rule.enabled);
        assert!(!rule.response_enabled);
    }

    #[test]
    fn unknown_counting_mode_is_disabled() {
        let mut row = fixture();
        row.counting_mode = "unknown".to_string();

        let rule = rate_limit_to_proto(&row);

        assert!(!rule.enabled);
        assert!(!rule.response_enabled);
    }

    #[test]
    fn invalid_status_configuration_is_disabled() {
        for statuses in [
            serde_json::json!([]),
            serde_json::json!([199]),
            serde_json::json!([600]),
            serde_json::json!([404, 999]),
            serde_json::json!("404"),
            serde_json::json!(null),
        ] {
            let mut row = fixture();
            row.response_status_codes = statuses;

            let rule = rate_limit_to_proto(&row);

            assert!(!rule.enabled);
            assert!(!rule.response_enabled);
        }
    }

    #[test]
    fn unsupported_response_actions_are_disabled() {
        for action in ["allow", "basic_auth", "unknown", ""] {
            let mut row = fixture();
            row.action = action.to_string();

            let rule = rate_limit_to_proto(&row);

            assert!(!rule.enabled);
            assert!(!rule.response_enabled);
        }
    }

    #[test]
    fn valid_response_actions_are_enabled() {
        for action in ["log", "challenge", "js_challenge", "block"] {
            let mut row = fixture();
            row.action = action.to_string();

            let rule = rate_limit_to_proto(&row);

            assert!(!rule.enabled);
            assert!(rule.response_enabled);
        }
    }

    #[test]
    fn invalid_counter_parameters_are_disabled() {
        let mut row = fixture();
        row.period_seconds = 0;
        assert!(!rate_limit_to_proto(&row).response_enabled);

        let mut row = fixture();
        row.threshold = 0;
        assert!(!rate_limit_to_proto(&row).response_enabled);

        let mut row = fixture();
        row.mitigation_timeout_seconds = -1;
        assert!(!rate_limit_to_proto(&row).response_enabled);
    }
}
