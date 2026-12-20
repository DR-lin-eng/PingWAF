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

mod certificates;
mod content;
mod identity;
mod load;
mod origins;
mod protection;
#[cfg(test)]
mod tests;

pub use certificates::MtlsPush;
use certificates::*;
use content::*;
use identity::*;
use load::*;
use origins::*;
pub use protection::rule_to_proto;
use protection::*;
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
