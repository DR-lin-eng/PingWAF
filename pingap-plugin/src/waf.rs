// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! WAF plugin — inspects every request against the PingWAF detection engine.
//!
//! Runs at [`PluginStep::EarlyRequest`], ahead of most other plugins. Rules are
//! resolved per request:
//! * When a [`PingWafAgent`] control-plane instance is running, site rules for
//!   the request's domain are used (cached per-domain and rebuilt when the
//!   agent's config hash changes).
//! * Otherwise (standalone pingap) the locally configured engine is used.
//!
//! Verdicts map onto the proxy pipeline: `Pass`/`Monitor` continue, `Block`
//! returns 403, and `Challenge` delegates to the challenge subsystem.

mod traffic;
pub(crate) use traffic::SKIP_CC;

use super::{
    Error, get_bool_conf, get_hash_key, get_int_conf_or_default, get_str_conf,
    get_str_slice_conf,
};
use crate::bot_dns::{DnsVerdict, bot_dns_verifier, known_bot_family};
use crate::challenge::{
    ChallengeKind, ChallengeLimits, DEFAULT_ISSUE_LIMIT_PER_MIN,
    DEFAULT_VERIFY_LIMIT_PER_MIN, MintRequest, VERIFY_ENDPOINT,
    basic_auth_page, block_page, fail_closed_page, mint_challenge, paused_page,
    rate_limit_page, resolve_cookie_secret,
};
use crate::host_cache::{HostCacheSweep, touch};
use crate::path_filter::{MatchType, PathFilter};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use http::{HeaderName, HeaderValue};
use ipnet::IpNet;
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    Ctx, HTTP_HEADER_NAME_X_REQUEST_ID, HttpResponse, Plugin, PluginStep,
    ProxyTrust, RequestPluginResult, ResponseBodyPluginResult,
    ResponsePluginResult, constant_time_eq, ensure_client_ip, get_host,
    resolve_client_ip_with_trust,
};
use pingap_util::{IpRules, base64_decode};
use pingora::http::{ResponseHeader, Version};
use pingora::proxy::Session;
use pingwaf_agent::body_budget::{BodyBudget, LOG_BODY_BUDGET_BYTES};
use pingwaf_agent::cache::{
    AiCrawlConfig as CacheAiCrawlConfig,
    BasicAuthConfig as CacheBasicAuthConfig,
    BotProtectionConfig as CacheBotProtection, GeoConfig as CacheGeoConfig,
    IpAccessAction as CacheIpAccessAction,
    PathExceptionConfig as CachePathException,
    RateLimitRule as CacheRateLimitRule, SiteRules as CacheSiteRules,
    SslConfig as CacheSslConfig, WafAction as CacheWafAction,
    WafConfig as CacheWafConfig, WafMode as CacheWafMode,
    WafRule as CacheWafRule,
};
use pingwaf_agent::{AccessLogEntry, PingWafAgent, SecurityEvent};
use pingwaf_challenge::{
    CLEARANCE_COOKIE_NAME, CookieManager, generate_request_id,
};
use pingwaf_waf::rules::{
    EvalContext, Expression, evaluate as evaluate_expression, parse_expression,
};
use pingwaf_waf::{
    CategorySet, CompiledRule, RequestData, RuleAction, ScoreBreakdown,
    StackSet, WafAction, WafEngine, WafEngineConfig, WafLevel, WafMode,
    WafVerdict,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};
use tor_geoip::GeoipDb;
use tracing::{debug, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

/// Which engine handles the current request.
///
/// `Clone` so the request-body filter can snapshot the choice made in the
/// request phase and re-run the verdict on the completed body.
#[derive(Clone)]
enum EngineChoice {
    /// Locally configured engine (standalone mode).
    Base,
    /// Per-domain engine built from agent-supplied site rules.
    Site(Arc<WafEngine>),
    /// WAF explicitly disabled for this site by the control plane.
    Disabled,
    /// The edge is configured to fail closed (`fail_open = false`) and has
    /// lost its control plane: the host has no synced rules to protect it,
    /// so every request is refused before any rule runs.
    FailClosed,
}

/// Client certificate policy of a site, built from its SSL posture. The
/// listener verifies the chain against the union of every mTLS site's CA;
/// what is left per site is requiring a certificate at all, rejecting the
/// ones the dashboard revoked and pinning the organization.
struct MtlsPolicy {
    require_client_cert: bool,
    /// Organization every presented certificate must carry; empty skips the
    /// check.
    organization: String,
    /// Lowercase hex SHA-256 fingerprints of revoked certificates.
    revoked: HashSet<String>,
}

impl MtlsPolicy {
    /// `None` when the site does not use mTLS at all.
    fn build(ssl: Option<&CacheSslConfig>) -> Option<Self> {
        let ssl = ssl.filter(|ssl| ssl.mtls_enabled)?;
        Some(Self {
            require_client_cert: ssl.mtls_requires_cert(),
            organization: ssl.mtls_organization.trim().to_string(),
            revoked: ssl
                .mtls_revoked_fingerprints
                .iter()
                .map(|fingerprint| fingerprint.trim().to_lowercase())
                .filter(|fingerprint| !fingerprint.is_empty())
                .collect(),
        })
    }

    /// The reason this request is refused, `None` when the client
    /// certificate — or its absence — is acceptable.
    fn denial(&self, ctx: &Ctx) -> Option<&'static str> {
        let digest = ctx.conn.tls_peer_cert_digest.as_deref();
        let Some(digest) = digest else {
            return self
                .require_client_cert
                .then_some("client certificate required");
        };
        if self.revoked.contains(&digest.to_lowercase()) {
            return Some("client certificate revoked");
        }
        if !self.organization.is_empty()
            && ctx
                .conn
                .tls_peer_organization
                .as_deref()
                .is_none_or(|org| org != self.organization)
        {
            return Some("client certificate organization mismatch");
        }
        None
    }
}

/// The site's HTTP basic authentication credentials and gate.
///
/// The gate sits inside the WAF plugin, which runs ahead of the cache plugin
/// in the chain, so a stored response can never answer a request that has not
/// been authenticated. Credentials reach the data plane pre-encoded; the
/// request payload is decoded once and compared in constant time.
struct BasicAuthGate {
    /// The gate applies to every request, not only to the clients an access
    /// rule with the `basic_auth` action singles out.
    site_wide: bool,
    realm: String,
    /// Decoded `user:password` payloads.
    credentials: Vec<Vec<u8>>,
    delay: Option<std::time::Duration>,
    hide_credentials: bool,
    /// Empty scope = the gate applies to the whole site.
    path: Option<PathFilter>,
}

/// Realm advertised when the site did not name one.
const DEFAULT_BASIC_REALM: &str = "Restricted";

/// Keeps a configured realm from breaking out of the `WWW-Authenticate`
/// header.
fn sanitise_realm(value: &str) -> String {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
        .collect();
    if cleaned.is_empty() {
        DEFAULT_BASIC_REALM.to_string()
    } else {
        cleaned
    }
}

impl BasicAuthGate {
    /// `None` when the site has no usable credential: without one nothing
    /// can pass, so the gate is left out and the operator sees the warning
    /// logged instead. The credentials serve both the site-wide gate and the
    /// `basic_auth` rule action, so they are compiled even while the
    /// site-wide switch is off.
    fn build(cfg: &CacheBasicAuthConfig) -> Option<Self> {
        let credentials: Vec<Vec<u8>> = cfg
            .credentials
            .iter()
            .filter_map(|credential| {
                match base64_decode(&credential.authorization) {
                    Ok(decoded) => Some(decoded),
                    Err(error) => {
                        warn!(
                            username = %credential.username,
                            error = %error,
                            "basic auth credential is not valid base64; entry ignored"
                        );
                        None
                    },
                }
            })
            .collect();
        if credentials.is_empty() {
            if cfg.enabled {
                warn!(
                    "basic auth is enabled without a usable credential; gate disabled"
                );
            }
            return None;
        }
        Some(Self {
            site_wide: cfg.enabled,
            realm: sanitise_realm(&cfg.realm),
            credentials,
            delay: (cfg.delay_seconds > 0).then(|| {
                std::time::Duration::from_secs(u64::from(cfg.delay_seconds))
            }),
            hide_credentials: cfg.hide_credentials,
            path: match PathFilter::compile(&cfg.path, &cfg.match_type) {
                Ok(filter) => filter,
                Err(err) => {
                    // A broken scope keeps the gate site-wide (fail-closed).
                    warn!(
                        path = %cfg.path,
                        error = %err,
                        "basic auth path failed to compile; requiring auth site-wide"
                    );
                    None
                },
            },
        })
    }

    /// Whether the request carries a credential this gate accepts.
    fn verify(&self, headers: &[(String, String)]) -> bool {
        let Some(value) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.as_str())
        else {
            return false;
        };
        // The scheme is case-insensitive (RFC 7235).
        let Some((scheme, payload)) = value.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        let Ok(decoded) = base64_decode(payload.trim()) else {
            return false;
        };
        self.credentials
            .iter()
            .any(|expected| constant_time_eq(expected, &decoded))
    }
}

/// Whether this site's chain carries a plugin that serves `/_pingwaf/*`.
///
/// `visitor_auth` is registered only for `local` and `both` sites (the OIDC
/// plugin covers the rest), so on any other site those paths are not an
/// endpoint — they are just a path. Skipping rule evaluation for a path that
/// nothing serves would leave a way around the WAF, which is why the check is
/// here rather than in the path test alone.
fn site_serves_a_login_page(session: &Session) -> bool {
    let Some(agent) = PingWafAgent::instance() else {
        // Standalone mode has no rule cache to consult. The plugin is
        // configured by hand there, so a login page means the operator also
        // wired `visitor_auth`; skipping is the behaviour they expect.
        return true;
    };
    let Some(host) = get_host(session.req_header()) else {
        return false;
    };
    let Some(rules) = agent.get_rules_for_domain(&host) else {
        // Unknown domain: this agent does not serve it, and the request will
        // be refused downstream. Evaluating rules is the safe default.
        return false;
    };
    rules.oidc.as_ref().is_some_and(|oidc| {
        oidc.auth_mode == "local" || oidc.auth_mode == "both"
    })
}

/// Whether any enabled access rule asks for the basic auth gate.
fn access_rules_require_basic_auth(site_rules: &CacheSiteRules) -> bool {
    let ip_rule = site_rules.ip_access_rules.iter().any(|rule| {
        rule.enabled && matches!(rule.action, CacheIpAccessAction::BasicAuth)
    });
    let geo_rule = site_rules
        .geo_config
        .as_ref()
        .is_some_and(|geo| matches!(geo.action, CacheWafAction::BasicAuth));
    ip_rule || geo_rule
}

/// The protection layers an operator-curated path exception skips. `*`
/// expands to the detection/dispatch layers only; authentication layers
/// (`mtls`, `basic_auth`) must be named explicitly, so one click cannot
/// silently disable client certificates or the login gate.
#[derive(Debug, Clone, PartialEq)]
struct BypassLayers {
    all: bool,
    named: Vec<String>,
}

impl BypassLayers {
    /// Compiles the wire list. Unknown layer names are kept (the control
    /// plane defines the vocabulary) but can never match a check below.
    fn build(raw: &[String]) -> Self {
        // `*` is the explicit "skip every detection layer" spelling. An empty
        // list is a malformed rule (the control plane rejects it), and
        // compiling it to "skip everything" would turn a corrupt row into a
        // total bypass.
        if raw.iter().any(|layer| layer == "*") {
            return Self {
                all: true,
                named: Vec::new(),
            };
        }
        Self {
            all: false,
            named: raw.to_vec(),
        }
    }

    /// Whether the named protection layer is skipped for this request.
    ///
    /// `*` deliberately excludes `mtls` and `basic_auth`: an exception that
    /// bypasses detection must not also remove authentication unless the
    /// operator named that layer explicitly.
    fn skips(&self, layer: &str) -> bool {
        if self.all {
            return matches!(
                layer,
                "waf"
                    | "bot"
                    | "access"
                    | "ai_bot"
                    | "rate_limit"
                    | "challenge"
            );
        }
        self.named.iter().any(|name| name == layer)
    }

    /// Whether every challenge flavour is skipped, including the standalone
    /// challenge plugin's gate (which consults the pending-access registry).
    fn skips_challenge(&self) -> bool {
        self.skips("challenge")
    }

    fn describe(&self) -> String {
        if self.all {
            "*".to_string()
        } else {
            self.named.join(",")
        }
    }
}

/// One compiled path exception: which layers it bypasses and how the hit is
/// labelled in the event log.
#[derive(Debug, Clone)]
struct PathBypass {
    id: String,
    /// The operator's note, falling back to the path itself.
    name: String,
    layers: BypassLayers,
    log_hits: bool,
}

/// The site's enabled path exceptions, precompiled per config fingerprint
/// into the three match groups. Honoured in every WAF mode: an operator
/// exception is explicit configuration, not something block mode overrides.
#[derive(Debug, Default)]
struct PathExceptions {
    exact: Vec<(PathFilter, PathBypass)>,
    /// `path` itself or anything below it (`/api` matches `/api/x` but
    /// never `/apix`).
    prefix: Vec<(PathFilter, PathBypass)>,
    /// Single trailing `*`: a segment prefix of the pattern with the `*`
    /// removed (`/api/*` matches `/api/x`, not `/api`).
    wildcard: Vec<(PathFilter, PathBypass)>,
    /// Operator-written `regex`, unanchored and case-sensitive. Consulted
    /// last so the older match types keep their precedence.
    regex: Vec<(PathFilter, PathBypass)>,
}

/// Builds a Cloudflare-style `Server-Timing` value for a response the WAF
/// handled: `waf`, `upstream` (when the origin was contacted), `cache` (when
/// caching is enabled) and `total`.
fn server_timing_value(
    waf_ms: u64,
    upstream_ms: Option<u64>,
    cache_status: &str,
    total_ms: u64,
) -> String {
    let mut parts = vec![format!("waf;dur={waf_ms}")];
    if let Some(upstream_ms) = upstream_ms {
        parts.push(format!("upstream;dur={upstream_ms}"));
    }
    if !cache_status.is_empty() {
        parts.push(format!("cache;desc=\"{cache_status}\""));
    }
    parts.push(format!("total;dur={total_ms}"));
    parts.join(", ")
}

/// Appends our timings to an existing `Server-Timing` header instead of
/// overwriting one the origin set.
fn merge_server_timing(existing: Option<&str>, value: &str) -> String {
    match existing.filter(|existing| !existing.is_empty()) {
        Some(existing) => format!("{value}, {existing}"),
        None => value.to_string(),
    }
}

/// Cache phase worth exposing in `Server-Timing`.
///
/// Early request phases (`uninitialized`, `key`) are omitted: a block page
/// served before any cache decision must not claim a cache state, and the
/// documented value set stays limited to the four final phases.
fn cache_timing_desc(session: &Session) -> &'static str {
    if !session.cache.enabled() {
        return "";
    }
    match session.cache.phase().as_str() {
        "hit" => "hit",
        "miss" => "miss",
        "bypass" => "bypass",
        "expired" => "expired",
        _ => "",
    }
}

/// Request-phase time the WAF plugin spent on this request, as recorded by the
/// proxy's plugin runner (`pingwaf:waf`).
fn waf_processing_ms(ctx: &Ctx) -> u64 {
    ctx.features
        .as_ref()
        .and_then(|features| features.plugin_processing_times.as_ref())
        .map(|times| {
            times
                .iter()
                .filter(|(name, _)| {
                    name.as_ref() == "waf" || name.ends_with(":waf")
                })
                .map(|(_, time)| u64::from(*time))
                .sum()
        })
        .unwrap_or(0)
}

/// Stamps a WAF-generated response (block, challenge, rate limit, auth page)
/// with the same timing header a proxied response carries.
fn with_server_timing(
    mut response: HttpResponse,
    ctx: &Ctx,
    session: &Session,
    started: Instant,
) -> HttpResponse {
    // The body phase starts its clock late; fall back to the plugin time the
    // proxy recorded during the request phase.
    let waf_ms =
        (started.elapsed().as_millis() as u64).max(waf_processing_ms(ctx));
    let value = server_timing_value(
        waf_ms,
        None,
        cache_timing_desc(session),
        ctx.timing.created_at.elapsed().as_millis() as u64,
    );
    insert_server_timing(&mut response, &value);
    response
}

/// Merges a timing value into an `HttpResponse`, which keeps a header vector
/// rather than a `HeaderMap`.
fn insert_server_timing(response: &mut HttpResponse, value: &str) {
    let headers = response.headers.get_or_insert_with(Vec::new);
    match headers
        .iter_mut()
        .find(|(name, _)| name.as_str() == "server-timing")
    {
        Some((_, existing)) => {
            let merged = merge_server_timing(existing.to_str().ok(), value);
            if let Ok(parsed) = http::HeaderValue::from_str(&merged) {
                *existing = parsed;
            }
        },
        None => {
            if let Ok(parsed) = http::HeaderValue::from_str(value) {
                headers.push((
                    http::header::HeaderName::from_static("server-timing"),
                    parsed,
                ));
            }
        },
    }
}

impl PathExceptions {
    /// Compiles the site's exception list; `None` when nothing is enabled.
    fn build(rules: &[CachePathException]) -> Option<Self> {
        let mut compiled = Self::default();
        // Longest pattern first: `/api/admin` must beat `/api` for an
        // operator who wrote both. The control plane only de-duplicates
        // identical paths, so overlapping prefixes are a normal case.
        let mut ordered: Vec<&CachePathException> =
            rules.iter().filter(|rule| rule.enabled).collect();
        ordered.sort_by_key(|rule| std::cmp::Reverse(rule.path.len()));
        for rule in ordered {
            let filter = match PathFilter::compile(&rule.path, &rule.match_type)
            {
                Ok(Some(filter)) => filter,
                Ok(None) => continue,
                Err(err) => {
                    // The control plane refuses these on save; this is the
                    // defence for a bundle written by another version. The
                    // exception simply stops applying, never widens.
                    warn!(
                        path = %rule.path,
                        error = %err,
                        "path exception regex failed to compile; rule ignored"
                    );
                    continue;
                },
            };
            let bypass = PathBypass {
                id: rule.id.clone(),
                name: if rule.note.is_empty() {
                    rule.path.clone()
                } else {
                    rule.note.clone()
                },
                layers: BypassLayers::build(&rule.skip_layers),
                log_hits: rule.log_hits,
            };
            // Query strings are ignored by construction (only `path` is
            // matched); `PathFilter::matches` canonicalises the path before
            // comparing, so traversal forms cannot satisfy a broader scope.
            match filter.match_type() {
                MatchType::Exact => compiled.exact.push((filter, bypass)),
                MatchType::Wildcard => compiled.wildcard.push((filter, bypass)),
                MatchType::Regex => compiled.regex.push((filter, bypass)),
                MatchType::Prefix => compiled.prefix.push((filter, bypass)),
            }
        }
        if compiled.exact.is_empty()
            && compiled.prefix.is_empty()
            && compiled.wildcard.is_empty()
            && compiled.regex.is_empty()
        {
            None
        } else {
            Some(compiled)
        }
    }

    /// First exception matching the request path, exact before prefix
    /// before wildcard.
    fn match_path(&self, path: &str) -> Option<&PathBypass> {
        self.exact
            .iter()
            .find(|(filter, _)| filter.matches(path))
            .map(|(_, bypass)| bypass)
            .or_else(|| {
                self.prefix
                    .iter()
                    .find(|(filter, _)| filter.matches(path))
                    .map(|(_, bypass)| bypass)
            })
            .or_else(|| {
                self.wildcard
                    .iter()
                    .find(|(filter, _)| filter.matches(path))
                    .map(|(_, bypass)| bypass)
            })
            .or_else(|| {
                self.regex
                    .iter()
                    .find(|(filter, _)| filter.matches(path))
                    .map(|(_, bypass)| bypass)
            })
    }
}

/// Resolves the path exception in force for a request, if any. Exceptions are
/// honoured in every WAF mode; the access log still records the request, and
/// the hard gates (paused site, fail-closed, IP ban, mTLS) are evaluated before
/// this bypass is consulted.
fn resolve_path_bypass(site: &SiteContext, path: &str) -> Option<PathBypass> {
    site.path_exceptions.as_ref()?.match_path(path).cloned()
}

/// Compiled path exceptions per host, keyed by the exact `SiteRules` value
/// they were built from. The WAF keeps the same compilation in `SiteContext`;
/// the challenge plugin is a sibling plugin and cannot reach it, so it keeps
/// its own copy and rebuilds only when the agent swaps the rules Arc. Without
/// this cache a site with a `regex` exception paid up to 64 regex compilations
/// on every request (each with a 4 MiB automaton budget).
type PathExceptionCacheEntry =
    (Arc<CacheSiteRules>, Option<Arc<PathExceptions>>);

static PATH_EXCEPTION_CACHE: LazyLock<
    DashMap<String, PathExceptionCacheEntry>,
> = LazyLock::new(DashMap::new);

/// Whether the site's path exceptions skip the challenge layer for `path`.
///
/// The standalone challenge plugin has no site-rule context of its own and
/// must not rely on the WAF having registered a pending-access entry: that
/// handshake is absent when the WAF is not in the chain or the pending table
/// is full. It reads the same site rules the WAF uses; the compiled result is
/// cached by the rules Arc so a config change rebuilds it once.
///
/// `rate_limit` is part of the answer because the standalone challenge plugin
/// shares its rate window with CC: skipping that layer must also suppress the
/// plugin's own rate challenge, exactly like the WAF's pending flag does.
pub(crate) fn path_exception_skips_challenge(host: &str, path: &str) -> bool {
    let Some(agent) = PingWafAgent::instance() else {
        return false;
    };
    let Some(site_rules) = agent.get_rules_for_domain(host) else {
        return false;
    };
    if site_rules.path_exceptions.is_empty() {
        return false;
    }
    let cached = PATH_EXCEPTION_CACHE
        .get(host)
        .filter(|entry| Arc::ptr_eq(&entry.0, &site_rules))
        .map(|entry| entry.1.clone());
    let compiled = match cached {
        Some(compiled) => compiled,
        None => {
            let compiled = PathExceptions::build(&site_rules.path_exceptions)
                .map(Arc::new);
            if PATH_EXCEPTION_CACHE.len() > 256 {
                PATH_EXCEPTION_CACHE.clear();
            }
            PATH_EXCEPTION_CACHE.insert(
                host.to_string(),
                (Arc::clone(&site_rules), compiled.clone()),
            );
            compiled
        },
    };
    compiled.is_some_and(|compiled| {
        compiled.match_path(path).is_some_and(|bypass| {
            bypass.layers.skips_challenge() || bypass.layers.skips("rate_limit")
        })
    })
}

/// Compiled IP/CIDR ranges shared by content, keyed by the normalised range
/// strings. Many sites (or rules within one site) repeat the same
/// range list — e.g. the same allowlist uploaded per site — and without this
/// cache each copy parsed its ranges and kept a private `IpRules`. The cache
/// collapses those into one parse and one allocation per distinct set.
///
/// Mirrors `PATH_EXCEPTION_CACHE`: entries are never invalidated individually;
/// when the map exceeds the cap it is cleared wholesale, and a stale hit costs
/// nothing because identical content always re-derives an identical
/// `IpRules`.
static IP_RULES_CACHE: LazyLock<DashMap<String, Arc<IpRules>>> =
    LazyLock::new(DashMap::new);

/// Returns the `IpRules` compiled from `ranges`, shared process-wide with
/// every identical range set. The key is the whitespace-trimmed, `\0`-joined
/// range list, so equal content always maps to one entry and distinct
/// content never collides into a wrong share. Callers must treat the result
/// as immutable.
fn shared_ip_rules(ranges: &[String]) -> Arc<IpRules> {
    let key = ranges_cache_key(ranges);
    if let Some(cached) = IP_RULES_CACHE.get(&key) {
        return Arc::clone(&cached);
    }
    if IP_RULES_CACHE.len() > 1024 {
        IP_RULES_CACHE.clear();
    }
    Arc::clone(
        &IP_RULES_CACHE
            .entry(key)
            .or_insert_with(|| Arc::new(IpRules::new(ranges))),
    )
}

/// Cache key: whitespace-trimmed, sorted, `\0`-joined range list. Sorting makes
/// the key order-independent, so `["a","b"]` and `["b","a"]` share one entry.
fn ranges_cache_key(ranges: &[String]) -> String {
    let mut trimmed: Vec<&str> = ranges.iter().map(|r| r.trim()).collect();
    trimmed.sort_unstable();
    trimmed.join("\u{0}")
}

/// Like `shared_ip_rules`, but reuses an already-parsed `IpRules` so the caller
/// does not pay for a second parse (used after `IpRules::try_new` validated the
/// input).
fn shared_ip_rules_parsed(ranges: &[String], parsed: IpRules) -> Arc<IpRules> {
    let key = ranges_cache_key(ranges);
    if let Some(cached) = IP_RULES_CACHE.get(&key) {
        return Arc::clone(&cached);
    }
    if IP_RULES_CACHE.len() > 1024 {
        IP_RULES_CACHE.clear();
    }
    Arc::clone(
        &IP_RULES_CACHE
            .entry(key)
            .or_insert_with(|| Arc::new(parsed)),
    )
}

/// Site data resolved from the agent cache, compiled once per config
/// fingerprint: the WAF engine, the access restrictions and the custom rule
/// names used to label security events.
struct SiteContext {
    engine: Option<Arc<WafEngine>>,
    policy: AccessPolicy,
    /// Bot protection (UA classification); `None` when disabled.
    bot: Option<BotPolicy>,
    crs_enforce: Option<bool>,
    hello: Option<Arc<arc_swap::ArcSwapOption<[u8; 32]>>>,
    automation: Vec<traffic::Exception>,
    adaptive: Option<traffic::Adaptive>,
    /// AI crawler families with an explicit action; empty when the site has
    /// no AI crawler policy.
    ai_bots: Vec<AiBotRule>,
    /// Rate limit rules; `None` when the site has none that are enforceable.
    rate_limits: Option<RateLimitPolicy>,
    /// mTLS enforcement; `None` when the site does not use mTLS.
    mtls: Option<MtlsPolicy>,
    /// Site-wide basic auth gate; `None` when the site has none, it is
    /// disabled, or it stores no usable credential.
    basic_auth: Option<BasicAuthGate>,
    /// Site paused from the dashboard: every request gets the maintenance page.
    paused: bool,
    /// Observation mode: every protection keeps detecting but only records —
    /// WAF, IP/geo rules, bot protection and rate limiting stop enforcing.
    /// Access control (mTLS, basic auth, a paused site) is never downgraded.
    observation_mode: bool,
    /// The site's engine mode. WAF auto-blocks produced while the site was
    /// in block mode are skipped once the site leaves it (monitor/off) so a
    /// mode switch is never overridden by stale edge refusals.
    waf_auto_ban_enforcing: bool,
    /// Site-level deep body inspection (advanced mode): inspect request
    /// bodies even when the plugin-level `inspect_body` switch is off.
    inspect_body: bool,
    /// Raw site-level `body_stage_timeout_secs`, only clamped to
    /// 0..=30 — **not** resolved. `0` means the site did not set it; the
    /// plugin's global conf value must stay the fallback at
    /// withholding time (see [`effective_body_stage_timeout`]).
    body_stage_timeout_secs: u32,
    /// Sites behind a CDN/proxy: derive the client IP from a forwarded
    /// header instead of the TCP peer; IP rules, rate limits and logs all
    /// key on the resolved address.
    proxy_trust: ProxyTrust,
    /// Operator-curated path exceptions, compiled; `None` when the site has
    /// none enabled. Honoured in every WAF mode, including block mode.
    path_exceptions: Option<Arc<PathExceptions>>,
    /// True when any enabled custom `allow` rule reads `http.request.body`:
    /// such a rule can only flip to Pass once the body has arrived, so a
    /// header-phase Block verdict must not answer before the body phase has
    /// re-run the verdict with the complete body.
    allow_rules_need_body: bool,
}

impl SiteContext {
    fn build(site_rules: &CacheSiteRules) -> Self {
        let waf_cfg = site_rules.waf_config.as_ref();
        let ip_groups = site_ip_group_map(site_rules);
        let rate_limits = RateLimitPolicy::build(site_rules, &ip_groups);
        let basic_auth = site_rules
            .basic_auth
            .as_ref()
            .and_then(BasicAuthGate::build);
        if basic_auth.is_none() && access_rules_require_basic_auth(site_rules) {
            warn!(
                site_id = %site_rules.site_id,
                "access rule requires basic auth but the site has no usable credentials; matching requests are refused"
            );
        }
        Self {
            // A site with WAF enabled but mode=off is a passthrough site:
            // compiling the full signature automaton and managed-rule regex
            // set for it is pure startup/runtime waste. `choice()` below must
            // also return Disabled so it cannot fall back to the base engine.
            engine: waf_cfg
                .filter(|cfg| cfg.enabled && cfg.mode != CacheWafMode::Off)
                .map(|cfg| Arc::new(build_site_engine(cfg, &ip_groups))),
            policy: AccessPolicy::build(site_rules),
            hello: site_rules
                .bot_protection
                .as_ref()
                .filter(|b| {
                    b.enabled
                        && b.methods.tls_fingerprint
                        && !site_rules.proxy_trust.enabled
                })
                .and_then(|_| PingWafAgent::instance())
                .map(|a| a.rule_cache.hello_sample(&site_rules.site_id)),
            automation: traffic::Exception::compile(
                site_rules.bot_protection.as_ref(),
            ),
            adaptive: traffic::Adaptive::build(site_rules),
            bot: site_rules
                .bot_protection
                .as_ref()
                .filter(|cfg| cfg.enabled)
                .and_then(BotPolicy::build),
            ai_bots: ai_bot_rules(site_rules.ai_crawl.as_ref()),
            rate_limits: (!rate_limits.rules.is_empty()).then_some(rate_limits),
            mtls: MtlsPolicy::build(site_rules.ssl_config.as_ref()),
            basic_auth,
            paused: site_rules.is_paused(),
            observation_mode: site_rules.observation_mode,
            waf_auto_ban_enforcing: waf_cfg.is_some_and(|cfg| {
                cfg.enabled
                    && cfg.mode == CacheWafMode::Block
                    && cfg.auto_ban.is_none_or(|policy| {
                        policy.enabled && policy.is_valid()
                    })
            }),
            crs_enforce: waf_cfg.and_then(|c| match c.crs_mode.as_str() {
                "monitor" => Some(false),
                "block" => Some(true),
                _ => None,
            }),
            inspect_body: waf_cfg
                .filter(|cfg| cfg.enabled && cfg.mode != CacheWafMode::Off)
                .is_some_and(|cfg| {
                    cfg.advanced_mode
                        || cfg.custom_rules.iter().any(|r| {
                            r.enabled
                                && r.id.starts_with("sub-")
                                && r.mode != CacheWafMode::Off
                                && r.expression.contains("request.body")
                        })
                        || matches!(cfg.crs_mode.as_str(), "monitor" | "block")
                }),
            // Keep the raw wire value: a 0 here means "site unset", and
            // rewriting it to the default would silently override the
            // plugin's global conf at withholding time.
            body_stage_timeout_secs: waf_cfg
                .map(|cfg| cfg.body_stage_timeout_secs)
                .unwrap_or(0)
                .clamp(0, DEFERRED_BODY_MAX_STAGE_SECS as u32),
            proxy_trust: ProxyTrust::new(
                site_rules.proxy_trust.enabled,
                site_rules.proxy_trust.effective_header(),
                site_rules.proxy_trust.last_hop_only,
                &site_rules.proxy_trust.trusted_ranges,
            ),
            path_exceptions: PathExceptions::build(&site_rules.path_exceptions)
                .map(Arc::new),
            allow_rules_need_body: waf_cfg
                .filter(|cfg| cfg.enabled && cfg.mode != CacheWafMode::Off)
                .is_some_and(|cfg| {
                    cfg.rule_exceptions
                        .iter()
                        .any(|rule| rule.expression.contains("request.body"))
                        || cfg.custom_rules.iter().any(|rule| {
                            rule.enabled
                            && rule.action == CacheWafAction::Allow
                            // Also covers the canonical `http.request.body`.
                            && rule.expression.contains("request.body")
                        })
                }),
        }
    }

    /// Configured name of the rule with `id`, for the security event.
    ///
    /// Looks through the site engine's rule set instead of keeping a per-site
    /// `id -> name` map: the map duplicated every custom rule's id and name
    /// for every site, while the engine already holds the compiled rules.
    fn rule_name(&self, id: &str) -> Option<String> {
        self.engine
            .as_ref()
            .and_then(|engine| engine.rule_name(id))
            .map(str::to_string)
    }

    /// Resolves the engine choice for the rules this context was built from.
    fn choice(&self, site_rules: &CacheSiteRules) -> EngineChoice {
        match site_rules.waf_config.as_ref() {
            Some(cfg) if cfg.enabled && cfg.mode != CacheWafMode::Off => {
                self.engine.as_ref().map_or(EngineChoice::Base, |engine| {
                    EngineChoice::Site(Arc::clone(engine))
                })
            },
            Some(_) => EngineChoice::Disabled,
            None => EngineChoice::Base,
        }
    }
}

/// A cached per-domain context plus the fingerprint it was built from.
struct CachedSite {
    /// The exact immutable rules snapshot this context was built from. Arc
    /// pointer identity is the site-level version: a single-site bundle can
    /// change the global config hash without invalidating other sites, so the
    /// global hash is not a valid per-site cache key.
    rules: Arc<CacheSiteRules>,
    context: Arc<SiteContext>,
    /// Unix seconds of the last cache hit; feeds the host-cache TTL sweep
    /// (`host_cache`), because wildcard/alternate domain matching lets
    /// scanner-invented hosts cache a full compiled context.
    last_used: AtomicU64,
}

/// Everything resolved for one request target.
struct ResolvedSite {
    choice: EngineChoice,
    site_id: String,
    context: Option<Arc<SiteContext>>,
}

// ─────────────────────────────────────────────────────────────
// Access restrictions (IP rules and geo)
// ─────────────────────────────────────────────────────────────

/// Embedded GeoIP database backing country/ASN facts: it feeds geo
/// restrictions, the `ip.src.country` rule variable and the country reported
/// with access logs.
static GEO_DB: LazyLock<Arc<GeoipDb>> = LazyLock::new(GeoipDb::new_embedded);

/// Country code (ISO 3166-1 alpha-2) of `ip`, when the database knows it.
pub(crate) fn lookup_country(ip: &str) -> Option<String> {
    ip.parse().ok().and_then(lookup_country_addr)
}

/// Same as [`lookup_country`] for an already parsed address, so the request
/// hot path parses the client ip once for every consumer.
pub(crate) fn lookup_country_addr(addr: IpAddr) -> Option<String> {
    if let Some(country) =
        PingWafAgent::instance().and_then(|a| a.rule_cache.assets.country(addr))
    {
        return Some(country);
    }
    GEO_DB
        .lookup_country_code(addr)
        .map(|code| code.as_ref().to_string())
}

fn lookup_asn_addr(addr: IpAddr) -> Option<u32> {
    PingWafAgent::instance()
        .and_then(|a| a.rule_cache.assets.asn(addr))
        .or_else(|| GEO_DB.lookup_asn(addr))
}

/// Parses a configured ASN, which operators write either bare or with an `AS`
/// prefix (`13335`, `AS13335`).
fn parse_asn(value: &str) -> Option<u32> {
    let trimmed = value.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    digits.parse::<u32>().ok()
}

/// What an IP access rule does when the client IP matches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpRuleAction {
    Allow,
    Challenge,
    Block,
    /// The matching client must pass the site's basic auth gate.
    BasicAuth,
}

/// One IP access rule with its ranges parsed once.
struct IpRule {
    id: String,
    name: String,
    action: IpRuleAction,
    /// Shared with every identical range set in the process
    /// (see [`shared_ip_rules`]).
    ranges: Arc<IpRules>,
    /// Empty scope = the whole site.
    path: Option<PathFilter>,
}

/// Geo restrictions with the country and ASN lists normalised once.
struct GeoRule {
    enabled: bool,
    blocked_countries: HashSet<String>,
    allowed_countries: HashSet<String>,
    blocked_asns: HashSet<u32>,
    block_unknown: bool,
    challenge: bool,
    /// The policy answers with a basic auth prompt instead of a block page.
    basic_auth: bool,
    /// Empty scope = the whole site.
    path: Option<PathFilter>,
}

/// Why a request was denied, and by which rule.
struct Denial {
    rule_id: String,
    rule_name: String,
    detail: String,
    challenge: bool,
    /// The request must pass the site's basic auth gate to proceed.
    basic_auth: bool,
}

/// What the access restrictions decided for one request.
enum PolicyOutcome {
    /// No rule matched; the request continues.
    NoMatch,
    /// An explicit `allow` rule matched: the client is trusted, so the
    /// site-wide basic auth gate is skipped along with the rules below it.
    Allowed,
    /// A rule stopped the request.
    Denied(Denial),
}

impl PolicyOutcome {
    /// The denial, when the request was stopped.
    fn denial(&self) -> Option<&Denial> {
        match self {
            Self::Denied(denial) => Some(denial),
            _ => None,
        }
    }
}

/// Access restrictions of one site: IP rules plus the geo policy.
///
/// IP rules are evaluated first-match-wins in the order the control plane sent
/// them (priority ascending), so an `Allow` rule placed above a catch-all
/// `Block` yields a whitelist and sits below a blacklist. An explicit `Allow`
/// match short-circuits every rule below it — and the site-wide basic auth
/// gate with them; when nothing matches, the request continues.
#[derive(Default)]
struct AccessPolicy {
    ip_rules: Vec<IpRule>,
    geo: Option<GeoRule>,
}

impl AccessPolicy {
    fn build(site_rules: &CacheSiteRules) -> Self {
        let ip_rules = site_rules
            .ip_access_rules
            .iter()
            .filter(|rule| rule.enabled && !rule.ip_ranges.is_empty())
            .filter_map(|rule| {
                let action = match rule.action {
                    CacheIpAccessAction::Allow => IpRuleAction::Allow,
                    CacheIpAccessAction::Challenge
                    | CacheIpAccessAction::JsChallenge => {
                        IpRuleAction::Challenge
                    },
                    CacheIpAccessAction::Block => IpRuleAction::Block,
                    CacheIpAccessAction::BasicAuth => IpRuleAction::BasicAuth,
                };
                let path = match PathFilter::compile(&rule.path, &rule.match_type)
                {
                    Ok(filter) => filter,
                    Err(err) => {
                        // A broken scope must not widen an allow rule; a denial
                        // keeps enforcing site-wide (fail-closed).
                        warn!(
                            rule = %rule.name,
                            path = %rule.path,
                            error = %err,
                            "ip access rule path failed to compile; using a safe default"
                        );
                        if action == IpRuleAction::Allow {
                            return None;
                        }
                        None
                    },
                };
                // Malformed entries (`10.0.0.0/33`, `/abc`, …) are dropped
                // silently by `IpRules::new`, which made a block rule
                // degrade without a trace; the control plane now rejects
                // them at write time, so landing here means legacy or
                // out-of-band data — warn with the offending values and
                // keep enforcing the valid remainder.
                let ranges = match IpRules::try_new(&rule.ip_ranges) {
                    Ok(parsed) => shared_ip_rules_parsed(&rule.ip_ranges, parsed),
                    Err(err) => {
                        warn!(
                            site_id = %site_rules.site_id,
                            rule_id = %rule.id,
                            rule_name = %rule.name,
                            error = %err,
                            "ip access rule contains invalid IP ranges; \
                             they are ignored"
                        );
                        let valid: Vec<String> = rule
                            .ip_ranges
                            .iter()
                            .filter(|r| {
                                let r = r.trim();
                                r.parse::<IpNet>().is_ok()
                                    || r.parse::<IpAddr>().is_ok()
                            })
                            .cloned()
                            .collect();
                        shared_ip_rules(&valid)
                    },
                };
                Some(IpRule {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                    action,
                    ranges,
                    path,
                })
            })
            .collect();
        Self {
            ip_rules,
            geo: site_rules.geo_config.as_ref().map(GeoRule::build),
        }
    }

    /// Decides whether `ip` — and the country it resolves to — may proceed.
    /// `addr` is the same address already parsed by the caller; IP rules are
    /// skipped when it could not be parsed.
    fn evaluate(
        &self,
        ip: &str,
        addr: Option<IpAddr>,
        country: Option<&str>,
        path: &str,
    ) -> PolicyOutcome {
        if let Some(addr) = addr {
            for rule in &self.ip_rules {
                if !rule.path.as_ref().is_none_or(|scope| scope.matches(path)) {
                    continue;
                }
                if !rule.ranges.is_match_addr(&addr) {
                    continue;
                }
                return match rule.action {
                    IpRuleAction::Allow => PolicyOutcome::Allowed,
                    IpRuleAction::Block => PolicyOutcome::Denied(Denial {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        // The reason reaches the visitor's block page, so it
                        // names the rule (what the site operator recognises);
                        // the opaque id stays in the event/log record only.
                        detail: format!(
                            "client ip {ip} matched block rule '{}'",
                            rule.name
                        ),
                        challenge: false,
                        basic_auth: false,
                    }),
                    IpRuleAction::Challenge => PolicyOutcome::Denied(Denial {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        detail: format!(
                            "client ip {ip} matched challenge rule '{}'",
                            rule.name
                        ),
                        challenge: true,
                        basic_auth: false,
                    }),
                    IpRuleAction::BasicAuth => PolicyOutcome::Denied(Denial {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        detail: format!(
                            "client ip {ip} matched basic auth rule '{}'",
                            rule.name
                        ),
                        challenge: false,
                        basic_auth: true,
                    }),
                };
            }
        }

        let Some(geo) = self.geo.as_ref().filter(|geo| geo.enabled) else {
            return PolicyOutcome::NoMatch;
        };
        // A path scope limits the whole geo policy, not individual countries.
        if !geo.path.as_ref().is_none_or(|scope| scope.matches(path)) {
            return PolicyOutcome::NoMatch;
        }
        let asn_denied = !geo.blocked_asns.is_empty()
            && addr.is_some_and(|addr| {
                lookup_asn_addr(addr)
                    .is_some_and(|asn| geo.blocked_asns.contains(&asn))
            });
        let country_denied = match country {
            Some(code) => {
                geo.blocked_countries.contains(code)
                    || (!geo.allowed_countries.is_empty()
                        && !geo.allowed_countries.contains(code))
            },
            None => geo.block_unknown,
        };
        if !asn_denied && !country_denied {
            return PolicyOutcome::NoMatch;
        }
        PolicyOutcome::Denied(Denial {
            rule_id: "geo_restriction".to_string(),
            rule_name: "Geo restriction".to_string(),
            detail: match (country, asn_denied) {
                (Some(code), true) => {
                    format!("country {code} and its network are restricted")
                },
                (Some(code), false) => {
                    format!("country {code} is restricted for this site")
                },
                (None, true) => "the client network is restricted".to_string(),
                (None, false) => {
                    "the country of the client could not be determined"
                        .to_string()
                },
            },
            challenge: geo.challenge,
            basic_auth: geo.basic_auth,
        })
    }
}

impl GeoRule {
    fn build(cfg: &CacheGeoConfig) -> Self {
        let country_set = |list: &[String]| -> HashSet<String> {
            list.iter()
                .map(|code| code.trim().to_uppercase())
                .filter(|code| !code.is_empty())
                .collect()
        };
        Self {
            enabled: cfg.enabled,
            blocked_countries: country_set(&cfg.blocked_countries),
            allowed_countries: country_set(&cfg.allowed_countries),
            blocked_asns: cfg
                .blocked_asns
                .iter()
                .filter_map(|asn| parse_asn(asn))
                .collect(),
            block_unknown: cfg.block_unknown,
            challenge: matches!(
                cfg.action,
                CacheWafAction::Challenge | CacheWafAction::JsChallenge
            ),
            basic_auth: matches!(cfg.action, CacheWafAction::BasicAuth),
            path: match PathFilter::compile(&cfg.path, &cfg.match_type) {
                Ok(filter) => filter,
                Err(err) => {
                    // Geo denials stay site-wide on a broken scope.
                    warn!(
                        path = %cfg.path,
                        error = %err,
                        "geo restriction path failed to compile; enforcing site-wide"
                    );
                    None
                },
            },
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Bot protection (user-agent classification)
// ─────────────────────────────────────────────────────────────

/// An IPv4-mapped prefix is the IPv4 network it stands for.
///
/// `::ffff:192.168.1.0/120` is `192.168.1.0/24`. The client address is
/// canonicalised before it is compared (a dual-stack listener reports an IPv4
/// client as `::ffff:a.b.c.d`), and an [`IpNet`] never contains an address of
/// the other family, so a configured range written in the mapped form has to
/// be stored as the IPv4 network or it matches nothing. A prefix shorter than
/// 96 also holds addresses that are not mapped, and stays IPv6. An IPv4
/// network is returned as it was written.
///
/// Keep this in sync with the other copies of `canonical_net` in the tree;
/// the `< 96` guard is load-bearing (a shorter prefix also covers non-mapped
/// addresses).
fn canonical_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else {
        return net;
    };
    if v6.prefix_len() < 96 {
        return net;
    }
    let Some(addr) = v6.network().to_ipv4_mapped() else {
        return net;
    };
    // 96..=128 minus 96 is 0..=32, which an IPv4 prefix accepts.
    IpNet::V4(
        ipnet::Ipv4Net::new(addr, v6.prefix_len() - 96)
            .expect("mapped prefix is 0..=32"),
    )
}

/// What bot protection does with a non-browser user agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BotAction {
    Log,
    Challenge,
    Block,
}

/// Bot protection compiled from the site bundle: verified-bot user agent
/// substrings normalised for case-insensitive matching, trusted crawler IP
/// ranges, and the action for everything that does not look like a browser.
struct BotPolicy {
    whitelist: Vec<String>,
    methods: pingwaf_agent::cache::BotMethods,
    blocked_tls: HashSet<[u8; 32]>,
    action: BotAction,
    /// Client IPs inside any of these ranges count as verified bots without
    /// further inspection. The control plane expands the configured IP group
    /// and only fills this when IP verification is enabled.
    verified_ranges: Vec<IpNet>,
    /// When set, user agents claiming a well-known crawler family are only
    /// trusted after a DNS reverse + forward confirmation of the client IP.
    dns_verification: bool,
}

/// Outcome of classifying one request's user agent.
enum BotDecision {
    /// Verified bot or real browser: continue.
    Pass,
    /// Stop the request with the challenge or block page.
    Deny(Denial),
    /// Record a security event but let the request through.
    LogOnly(Denial),
}

impl BotPolicy {
    /// `None` for the `allow` action: nothing is enforced or recorded, so
    /// there is no policy to run.
    fn build(cfg: &CacheBotProtection) -> Option<Self> {
        let action = match cfg.action {
            CacheWafAction::Allow => return None,
            CacheWafAction::Log => BotAction::Log,
            CacheWafAction::Challenge | CacheWafAction::JsChallenge => {
                BotAction::Challenge
            },
            _ => BotAction::Block,
        };
        Some(Self {
            methods: cfg.methods.clone(),
            blocked_tls: cfg
                .blocked_tls_fingerprints
                .iter()
                .filter_map(|hex| {
                    let mut bytes = [0; 32];
                    hex::decode_to_slice(hex, &mut bytes).ok().map(|_| bytes)
                })
                .collect(),
            whitelist: cfg
                .known_bots_whitelist
                .iter()
                .map(|ua| ua.trim().to_lowercase())
                .filter(|ua| !ua.is_empty())
                .collect(),
            action,
            verified_ranges: cfg
                .verified_bot_ranges
                .iter()
                .filter_map(|range| {
                    let raw = range.trim();
                    // A range written in the IPv4-mapped form is the IPv4
                    // network it stands for; the peer is compared in
                    // canonical form below.
                    raw.parse::<IpNet>()
                        .map(canonical_net)
                        .or_else(|_| {
                            raw.parse::<IpAddr>()
                                .map(|ip| IpNet::from(ip.to_canonical()))
                        })
                        .ok()
                })
                .collect(),
            dns_verification: cfg.dns_verification_enabled,
        })
    }

    fn denial(&self, detail: String) -> Denial {
        Denial {
            rule_id: "bot_protection".to_string(),
            rule_name: "Bot protection".to_string(),
            detail,
            challenge: self.action == BotAction::Challenge,
            basic_auth: false,
        }
    }

    fn decide(&self, denial: Denial) -> BotDecision {
        match self.action {
            BotAction::Log => BotDecision::LogOnly(denial),
            _ => BotDecision::Deny(denial),
        }
    }

    /// Classifies one request. Verified bots pass first — by trusted IP
    /// range, then by DNS-confirmed crawler family — followed by
    /// user-agent whitelisted bots and real browsers; everything else
    /// receives the configured action. User-agent matching is ASCII
    /// case-insensitive without lowercasing, so the common pass-through
    /// path allocates nothing.
    #[cfg(test)]
    async fn evaluate(
        &self,
        client_ip: Option<IpAddr>,
        user_agent: &str,
    ) -> BotDecision {
        self.classify(client_ip, user_agent, &traffic::Signals::default())
            .await
    }

    async fn classify(
        &self,
        client_ip: Option<IpAddr>,
        user_agent: &str,
        signals: &traffic::Signals,
    ) -> BotDecision {
        if let Some(ip) = client_ip
            // The ranges are stored canonical (`canonical_net`), so a mapped
            // peer has to be collapsed to its IPv4 form before the check.
            && self
                .verified_ranges
                .iter()
                .any(|range| range.contains(&ip.to_canonical()))
        {
            return BotDecision::Pass;
        }
        // A claim of a well-known crawler family is only trusted when the
        // client IP proves it; a resolver outage degrades to the
        // user-agent-only verdict instead of blocking on it.
        if self.dns_verification
            && let Some(ip) = client_ip
            && let Some((token, _)) = known_bot_family(user_agent)
        {
            match bot_dns_verifier().verify(ip, token).await {
                DnsVerdict::Confirmed => return BotDecision::Pass,
                DnsVerdict::Refuted => {
                    return self.decide(self.denial(format!(
                        "user agent claims to be a '{token}' crawler but {ip} does not resolve to its network"
                    )));
                },
                DnsVerdict::Unknown => {},
            }
        }
        if self
            .whitelist
            .iter()
            .any(|bot| contains_ignore_case(user_agent, bot))
        {
            return BotDecision::Pass;
        }
        let browser = is_browser_ua(user_agent);
        if self.methods.tls_fingerprint
            && let Some(digest) = signals.tls
        {
            // Generic OpenSSL DEFAULT offered by a client claiming to be a
            // modern browser is inconsistent. A generic library fingerprint
            // alone is not evidence against a machine-to-machine client.
            const OPENSSL_DEFAULT: [u8; 32] = [
                0x97, 0x7b, 0x16, 0x1d, 0xa4, 0x6b, 0xf8, 0x5d, 0x0c, 0xa4,
                0xd8, 0x9d, 0x7a, 0x0c, 0x3f, 0xb9, 0x05, 0x88, 0x9b, 0x33,
                0xa0, 0x5e, 0x30, 0x1e, 0xcd, 0x1a, 0x04, 0x4f, 0x25, 0x5a,
                0x59, 0x9c,
            ];
            if self.blocked_tls.contains(&digest)
                || (browser && digest == OPENSSL_DEFAULT)
            {
                let mut denial = self.denial(format!(
                    "TLS ClientHello cipher fingerprint {}",
                    hex::encode(digest)
                ));
                denial.rule_id = "bot_tls".into();
                return self.decide(denial);
            }
        }
        if self.methods.behavioral_analysis && signals.automated() {
            let mut denial = self.denial(format!(
                "{} requests, {} consecutive hits to one route in 10s",
                signals.hits, signals.repeats
            ));
            denial.rule_id = "bot_behavior".into();
            return self.decide(denial);
        }
        if !self.methods.ua_analysis.unwrap_or(true) || browser {
            // Missing JS proof is a reason to ask for proof, never a
            // positive bot verdict. Do not turn API requests into HTML.
            if self.methods.js_detection && signals.html && !signals.cleared {
                let mut denial = self.denial(
                    "HTML navigation needs browser verification".into(),
                );
                denial.challenge = true;
                denial.rule_id = "bot_js".into();
                return self.decide(denial);
            }
            return BotDecision::Pass;
        }
        let detail = if user_agent.is_empty() {
            "the request carries no user agent".to_string()
        } else {
            format!(
                "user agent '{user_agent}' is neither a verified bot nor a browser"
            )
        };
        self.decide(self.denial(detail))
    }
}

/// What the site does with one AI crawler family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AiAction {
    Allow,
    Monitor,
    Block,
}

/// One AI crawler family the site distinguishes: the user-agent patterns the
/// control plane sent with the bundle, and the action to apply.
struct AiBotRule {
    id: String,
    category: String,
    patterns: Vec<String>,
    action: AiAction,
}

impl AiBotRule {
    fn matches(&self, user_agent: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| contains_ignore_case(user_agent, pattern))
    }

    fn denial(&self) -> Denial {
        Denial {
            rule_id: "ai_bot".to_string(),
            rule_name: format!("AI crawler: {}", self.id),
            detail: format!(
                "AI crawler '{}' ({}) matched the site policy",
                self.id, self.category
            ),
            challenge: false,
            basic_auth: false,
        }
    }
}

/// Compiles the site's AI crawler policy. `enabled = false` (or no policy)
/// yields no rules, so the feature costs nothing when it is off.
fn ai_bot_rules(ai: Option<&CacheAiCrawlConfig>) -> Vec<AiBotRule> {
    let Some(ai) = ai.filter(|cfg| cfg.enabled) else {
        return Vec::new();
    };
    ai.policies
        .iter()
        .filter_map(|policy| {
            let action = match policy.action.as_str() {
                "allow" => AiAction::Allow,
                "monitor" => AiAction::Monitor,
                "block" => AiAction::Block,
                _ => return None,
            };
            let patterns: Vec<String> = policy
                .ua_substrings
                .iter()
                .map(|pattern| pattern.trim().to_lowercase())
                .filter(|pattern| !pattern.is_empty())
                .collect();
            if patterns.is_empty() {
                return None;
            }
            Some(AiBotRule {
                id: policy.id.clone(),
                category: policy.category.clone(),
                patterns,
                action,
            })
        })
        .collect()
}

/// Loose fingerprint of a real browser user agent: browsers declare
/// `Mozilla/5.0` plus a concrete engine token, while scripting clients,
/// scanners and empty agents do not.
fn is_browser_ua(ua: &str) -> bool {
    contains_ignore_case(ua, "mozilla/5.0")
        && (contains_ignore_case(ua, "chrome/")
            || contains_ignore_case(ua, "safari/")
            || contains_ignore_case(ua, "firefox/")
            || contains_ignore_case(ua, "trident/")
            || contains_ignore_case(ua, "edg/")
            || contains_ignore_case(ua, "opr/")
            || contains_ignore_case(ua, "samsungbrowser/"))
}

/// ASCII case-insensitive `contains`: user agents are ASCII in practice, and
/// this spares the classification path a `to_lowercase` allocation per
/// request.
pub(crate) fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|window| {
            window
                .iter()
                .zip(needle)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
}

// ─────────────────────────────────────────────────────────────
// Rate limiting (per-site rules over fixed-window counters)
// ─────────────────────────────────────────────────────────────

/// Counter key dimension of a rate limit rule. Rules that reference a
/// characteristic that cannot be keyed at the edge (e.g. ja3), or a
/// parameterized one without a name, are ignored at build time rather than
/// enforced with a degraded key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RateChar {
    Ip,
    Host,
    Path,
    Asn,
    Country,
    /// Named request header, matched case-insensitively.
    Header(String),
    /// Named cookie from the `Cookie` header(s), matched case-sensitively.
    Cookie(String),
    /// Named query-string parameter, matched case-sensitively against the raw
    /// (undecoded) query.
    Query(String),
}

/// What an exhausted rate limit rule does to matching requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateAction {
    /// Record a security event only.
    Log,
    /// Stop rate-limit evaluation for this request (explicit exception).
    Allow,
    /// Serve the browser challenge; clients holding a valid clearance are
    /// exempt (they already proved a human is behind the traffic).
    Challenge,
    /// Reject with 429 for the mitigation window.
    Block,
}

/// One enabled rate limit rule compiled for evaluation. Rules keep the order
/// the control plane sent them in (priority ascending) and the first
/// enforcing rule to trip stops the request.
struct CompiledRateRule {
    /// None counts requests; Some counts matching upstream statuses.
    response_status_codes: Option<Vec<u16>>,
    /// Precomputed identity of the response counting configuration.
    response_config_fingerprint: Option<String>,
    id: String,
    name: String,
    /// Optional inclusion filter; `None` applies to every request.
    expression: Option<Expression>,
    /// Optional exception filter; when it matches the rule is skipped.
    exception: Option<Expression>,
    chars: Vec<RateChar>,
    period_secs: u64,
    threshold: u32,
    mitigation_secs: u64,
    action: RateAction,
}

impl CompiledRateRule {
    /// Compiles one control-plane rule; `None` when disabled, unenforceable
    /// (zero threshold or period, unsupported characteristic, allow action)
    /// or carrying an expression that fails to parse.
    fn build(
        rule: &CacheRateLimitRule,
        ip_groups: &HashMap<String, Vec<String>>,
    ) -> Option<Self> {
        if !rule.is_enabled() || rule.threshold == 0 || rule.period_seconds == 0
        {
            return None;
        }
        let mut chars = Vec::with_capacity(rule.characteristics.len());
        for (idx, raw) in rule.characteristics.iter().enumerate() {
            let lower = raw.trim().to_lowercase();
            let param = || {
                rule.characteristic_params
                    .get(idx)
                    .map(|p| p.trim())
                    .unwrap_or("")
            };
            let kind = match lower
                .strip_prefix("ratelimitchar")
                .unwrap_or(&lower)
            {
                "ip" | "ipnat" | "ip_nat" => RateChar::Ip,
                "host" => RateChar::Host,
                "path" => RateChar::Path,
                "asn" => RateChar::Asn,
                "country" => RateChar::Country,
                "header" => {
                    let name = param().to_lowercase();
                    if name.is_empty() {
                        debug!(
                            rule = %rule.id,
                            characteristic = %raw,
                            "header characteristic without a parameter name; rule ignored"
                        );
                        return None;
                    }
                    RateChar::Header(name)
                },
                "cookie" => {
                    let name = param().to_string();
                    if name.is_empty() {
                        debug!(
                            rule = %rule.id,
                            characteristic = %raw,
                            "cookie characteristic without a parameter name; rule ignored"
                        );
                        return None;
                    }
                    RateChar::Cookie(name)
                },
                "query" => {
                    let name = param().to_string();
                    if name.is_empty() {
                        debug!(
                            rule = %rule.id,
                            characteristic = %raw,
                            "query characteristic without a parameter name; rule ignored"
                        );
                        return None;
                    }
                    RateChar::Query(name)
                },
                _ => {
                    debug!(
                        rule = %rule.id,
                        characteristic = %raw,
                        "rate limit characteristic unsupported at the edge; rule ignored"
                    );
                    return None;
                },
            };
            chars.push(kind);
        }
        let expression = if rule.expression.trim().is_empty() {
            None
        } else {
            match parse_expression(&rule.expression).and_then(|mut expr| {
                expr.resolve_ip_groups(ip_groups)?;
                Ok(expr)
            }) {
                Ok(expr) => Some(expr),
                Err(e) => {
                    debug!(
                        rule = %rule.id,
                        error = %e,
                        "rate limit expression failed to parse; rule ignored"
                    );
                    return None;
                },
            }
        };
        let exception = if rule.exception_expression.trim().is_empty() {
            None
        } else {
            match parse_expression(&rule.exception_expression).and_then(
                |mut expr| {
                    expr.resolve_ip_groups(ip_groups)?;
                    Ok(expr)
                },
            ) {
                Ok(expr) => Some(expr),
                Err(e) => {
                    debug!(
                        rule = %rule.id,
                        error = %e,
                        "rate limit exception expression failed to parse; rule ignored"
                    );
                    return None;
                },
            }
        };
        let action = match rule.action {
            CacheWafAction::Log => RateAction::Log,
            CacheWafAction::Challenge | CacheWafAction::JsChallenge => {
                RateAction::Challenge
            },
            CacheWafAction::Block => RateAction::Block,
            // An allow rule is an explicit exception: matching requests stop
            // rate-limit evaluation. It must be compiled, not silently dropped.
            CacheWafAction::Allow => RateAction::Allow,
            // Basic auth is not a rate limit outcome.
            CacheWafAction::BasicAuth => return None,
        };
        let response_status_codes = match rule.counting_mode {
            0 => None,
            1 => {
                if rule.response_status_codes.is_empty()
                    || rule
                        .response_status_codes
                        .iter()
                        .any(|code| !(200..=599).contains(code))
                    || action == RateAction::Allow
                {
                    warn!(
                        rule = %rule.id,
                        "invalid response rate limit configuration; rule ignored"
                    );
                    return None;
                }

                let mut codes: Vec<u16> = rule
                    .response_status_codes
                    .iter()
                    .map(|code| *code as u16)
                    .collect();

                codes.sort_unstable();
                codes.dedup();
                Some(codes)
            },
            unknown => {
                warn!(
                    rule = %rule.id,
                    counting_mode = unknown,
                    "unknown rate limit counting mode; rule ignored"
                );
                return None;
            },
        };

        let response_config_fingerprint =
            response_status_codes.as_ref().map(|codes| {
                let mut digest = RateKeyDigest::new();

                digest.push("response");
                digest.push(&format!("{codes:?}"));
                digest.push(&rule.period_seconds.to_string());
                digest.push(&rule.threshold.to_string());
                digest.push(&rule.mitigation_timeout_seconds.to_string());
                digest.push(&format!("{action:?}"));
                digest.push(&rule.expression);
                digest.push(&rule.exception_expression);
                digest.push(&format!("{:?}", rule.characteristics));
                digest.push(&format!("{:?}", rule.characteristic_params));

                format!("{:032x}", digest.finish().0)
            });

        Some(Self {
            response_status_codes,
            response_config_fingerprint,
            id: rule.id.clone(),
            name: rule.name.clone(),
            expression,
            exception,
            chars,
            period_secs: u64::from(rule.period_seconds),
            threshold: rule.threshold,
            mitigation_secs: u64::from(rule.mitigation_timeout_seconds),
            action,
        })
    }

    /// Counter key for this rule and request: a digest of the rule id (a
    /// UUID, unique across sites) and the value of every tracked
    /// characteristic.
    ///
    /// The values are attacker-chosen and unbounded (a path, a header, a
    /// query value), so they are not stored: the table keeps 16 bytes per
    /// counter whatever the request looked like.
    fn counter_key(
        &self,
        request_data: &RequestData,
        host: &str,
        asn: Option<u32>,
    ) -> RateKey {
        let mut digest = RateKeyDigest::new();
        digest.push(&self.id);

        // Request and response counters must not share the same key.
        // Changing response counting parameters also starts a fresh counter.
        if let Some(fingerprint) = &self.response_config_fingerprint {
            digest.push("response");
            digest.push(fingerprint);
        }

        self.key_parts(request_data, host, asn, |part| digest.push(part));
        digest.finish()
    }

    /// Feeds `sink` the value of every tracked characteristic, in rule
    /// order. Requests missing a parameterized value (absent
    /// header/cookie/query) share the `-` bucket instead of bypassing the
    /// counter.
    fn key_parts(
        &self,
        request_data: &RequestData,
        host: &str,
        asn: Option<u32>,
        mut sink: impl FnMut(&str),
    ) {
        for c in &self.chars {
            match c {
                RateChar::Ip => sink(&request_data.client_ip),
                RateChar::Host => sink(host),
                RateChar::Path => sink(&request_data.path),
                RateChar::Country => {
                    sink(request_data.country_code.as_deref().unwrap_or("-"))
                },
                RateChar::Asn => match asn {
                    Some(n) => sink(&n.to_string()),
                    None => sink("-"),
                },
                RateChar::Header(name) => sink(
                    request_data
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim())
                        .unwrap_or("-"),
                ),
                RateChar::Cookie(name) => sink(
                    request_data
                        .headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                        .flat_map(|(_, v)| v.split(';'))
                        .find_map(|pair| {
                            let (n, v) = pair.trim().split_once('=')?;
                            (n == name.as_str()).then(|| v.trim())
                        })
                        .unwrap_or("-"),
                ),
                RateChar::Query(name) => sink(
                    request_data
                        .query
                        .split('&')
                        .find_map(|pair| {
                            let (n, v) = pair.split_once('=')?;
                            (n == name.as_str()).then_some(v)
                        })
                        .unwrap_or("-"),
                ),
            }
        }
    }
}

/// Fixed-size key of one rate limit counter (see
/// [`CompiledRateRule::counter_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RateKey(u128);

/// Two independently keyed 64-bit hashes make up a [`RateKey`]. The keys are
/// drawn once per process, so a client cannot compute two requests that land
/// on the same counter, and 128 bits put an accidental collision (one client
/// inheriting another's count or ban) out of reach at any table size.
static RATE_KEY_HASHERS: LazyLock<
    [std::collections::hash_map::RandomState; 2],
> = LazyLock::new(Default::default);

struct RateKeyDigest {
    high: std::collections::hash_map::DefaultHasher,
    low: std::collections::hash_map::DefaultHasher,
}

impl RateKeyDigest {
    fn new() -> Self {
        use std::hash::BuildHasher;
        let [high, low] = &*RATE_KEY_HASHERS;
        Self {
            high: high.build_hasher(),
            low: low.build_hasher(),
        }
    }

    /// `str` hashes as its bytes plus a terminator, so the parts stay
    /// delimited: ("ab", "c") and ("a", "bc") give different keys.
    fn push(&mut self, part: &str) {
        use std::hash::Hash;
        part.hash(&mut self.high);
        part.hash(&mut self.low);
    }

    fn finish(self) -> RateKey {
        use std::hash::Hasher;
        RateKey(
            (u128::from(self.high.finish()) << 64)
                | u128::from(self.low.finish()),
        )
    }
}

fn rate_tripped(rule: &CompiledRateRule, retry_after: u64) -> RateTripped {
    RateTripped {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        detail: match &rule.response_status_codes {
            Some(codes) => format!(
                "rate limit rule '{}' exceeded {} responses with HTTP statuses {:?} per {}s",
                rule.name, rule.threshold, codes, rule.period_secs
            ),
            None => format!(
                "rate limit rule '{}' exceeded {} requests per {}s",
                rule.name, rule.threshold, rule.period_secs
            ),
        },
        challenge: rule.action == RateAction::Challenge,
        retry_after,
    }
}

/// A tripped rate limit rule.
struct RateTripped {
    rule_id: String,
    rule_name: String,
    detail: String,
    challenge: bool,
    /// Suggested Retry-After in seconds: the mitigation timeout, or the rest
    /// of the current window when no mitigation is configured.
    retry_after: u64,
}

/// What rate limiting decided for one request.
struct RateOutcome {
    /// Rules whose counters depend on the upstream response.
    pending_response: Vec<PendingResponseRate>,
    /// First enforcing rule that tripped: the request must be stopped.
    deny: Option<RateTripped>,
    /// Log-only rules that tripped: recorded as events only.
    logged: Vec<RateTripped>,
}

/// Fixed-window counter state for one rate limit key.
#[derive(Debug)]
struct RateCounter {
    /// Current window index (`unix seconds / period`).
    window: u64,
    count: u32,
    /// Unix seconds until which the key stays blocked (0 = clear); only set
    /// while a mitigation timeout is running.
    blocked_until: u64,
    /// Unix seconds after which the entry becomes collectable.
    expires_at: u64,
}

/// Only pay for garbage collection above this many live counters.
const RATE_COUNTERS_GC_THRESHOLD: usize = 65_536;

/// Once the map passes `RATE_COUNTERS_GC_THRESHOLD`, a full `retain` sweep
/// runs at most this often (unix seconds between sweeps). An attacker pushing
/// unique counter keys past the threshold must not turn every request into an
/// O(N) walk; between sweeps the map may grow, but the sweep cadence bounds
/// the CPU cost on the hot path.
const RATE_COUNTERS_GC_INTERVAL_SECS: u64 = 30;

/// Hard cap on live counters, all sites together. Sweeping only removes
/// *expired* entries, so a flood of unique keys inside one window (a rule
/// keyed on the path or a query value needs no botnet for that) used to grow
/// the table for as long as the window lasted. At the cap a new key is only
/// admitted after [`RateCounters::shed`] made room for it; with 16-byte keys
/// the whole table then stays within a few tens of MiB.
const RATE_COUNTERS_MAX_ENTRIES: usize = 262_144;

/// Room one shed pass tries to free, so a table hovering at the cap is not
/// walked again a second later.
const RATE_COUNTERS_SHED_ROOM: usize = RATE_COUNTERS_MAX_ENTRIES / 8;

/// Below `RATE_COUNTERS_GC_THRESHOLD` the map still needs occasional pruning:
/// keys that stop receiving traffic (one-off scanner IP/path combinations)
/// would otherwise never expire and the map would only ever grow. The idle
/// interval is deliberately much longer than the above-threshold cadence —
/// at this size the map is cheap to keep, and the goal is bounded staleness,
/// not per-request freshness.
const RATE_COUNTERS_IDLE_GC_INTERVAL_SECS: u64 = 600;

/// Rate limit counters of every site, capped at
/// [`RATE_COUNTERS_MAX_ENTRIES`].
#[derive(Default)]
struct RateCounters {
    map: DashMap<RateKey, RateCounter>,
    /// Unix second of the last shed pass: at the cap the table is walked at
    /// most once a second, whatever the request rate.
    last_shed: AtomicU64,
    /// Requests a rule did not count because the table was full.
    uncounted: AtomicU64,
}

/// Per-request plugin-state key for response rate limiting.
const RESPONSE_RATE_STATE_KEY: &str = "pingwaf.response_rate";

/// Request metadata retained only for response rate accounting.
/// Do not retain request bodies or unrelated headers.
struct PendingResponseRates {
    site_id: String,
    request_id: String,
    host: String,
    client_ip: String,
    method: String,
    scheme: String,
    protocol: String,
    path: String,
    query: String,
    user_agent: String,
    country_code: String,
    rules: Vec<PendingResponseRate>,
}

/// Response accounting prepared during request evaluation.
struct PendingResponseRate {
    key: RateKey,
    rule_id: String,
    rule_name: String,
    action: RateAction,
    status_codes: Vec<u16>,
    period_secs: u64,
    threshold: u32,
    mitigation_secs: u64,
}

impl RateCounters {
    /// Check response-based mitigation without counting the request.
    fn response_mitigation(
        &self,
        key: RateKey,
        rule: &CompiledRateRule,
        now: u64,
    ) -> Option<u64> {
        let entry = self.map.get(&key)?;

        if now < entry.blocked_until {
            return Some(entry.blocked_until - now);
        }

        // With no explicit mitigation timeout, enforce until the
        // counting window expires.
        if rule.mitigation_secs == 0
            && entry.window == now / rule.period_secs
            && entry.count > rule.threshold
        {
            return Some((entry.window + 1) * rule.period_secs - now);
        }

        None
    }

    /// Count one eligible upstream response.
    /// Returns true when this response activates mitigation.
    fn count_response(
        &self,
        pending: &PendingResponseRate,
        status: u16,
        now: u64,
    ) -> bool {
        if !pending.status_codes.contains(&status) {
            return false;
        }

        let window = now / pending.period_secs;

        let mut entry = match self.map.get_mut(&pending.key) {
            Some(entry) => entry,
            None => {
                if !self.admit(now) {
                    return false;
                }

                self.map.entry(pending.key).or_insert(RateCounter {
                    window,
                    count: 0,
                    blocked_until: 0,
                    expires_at: 0,
                })
            },
        };

        // In-flight responses arriving during mitigation must not
        // continually extend the mitigation timeout.
        if now < entry.blocked_until {
            return false;
        }

        if entry.window != window {
            entry.window = window;
            entry.count = 0;
            entry.blocked_until = 0;
        } else if entry.blocked_until != 0 {
            // A timed mitigation has expired within the same window.
            // Start a fresh counting cycle.
            entry.count = 0;
            entry.blocked_until = 0;
        }

        let previous = entry.count;

        entry.count = entry.count.saturating_add(1);
        entry.expires_at = (window + 1) * pending.period_secs;

        if entry.count <= pending.threshold {
            return false;
        }

        if pending.mitigation_secs > 0 {
            entry.blocked_until = now + pending.mitigation_secs;
            entry.expires_at = entry.expires_at.max(entry.blocked_until);
        }

        if pending.mitigation_secs == 0 {
            entry.blocked_until = (window + 1) * pending.period_secs;
        }

        previous <= pending.threshold
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn sweep_expired(&self, now: u64) {
        self.map.retain(|_, counter| now < counter.expires_at);
    }

    /// Whether a counter for a key not yet in the table may be created.
    ///
    /// `false` means the request goes uncounted for this rule: the table is
    /// full of counters that carry more state than a first hit would, and
    /// keeping those (the running bans above all) is worth more than
    /// starting one more.
    fn admit(&self, now: u64) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if self.map.len() < RATE_COUNTERS_MAX_ENTRIES {
            return true;
        }
        let last = self.last_shed.load(Relaxed);
        if now != last
            && self
                .last_shed
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_ok()
        {
            self.shed(now);
            if self.map.len() < RATE_COUNTERS_MAX_ENTRIES {
                return true;
            }
        }
        let uncounted = self.uncounted.fetch_add(1, Relaxed) + 1;
        // 1, 2, 4, 8, ... : enough to notice, never one line per request.
        if uncounted.is_power_of_two() {
            warn!(
                counters = self.map.len(),
                uncounted,
                "rate limit counter table is full; requests with new keys are not counted"
            );
        }
        false
    }

    /// Frees [`RATE_COUNTERS_SHED_ROOM`] entries: expired counters first,
    /// then the lowest counts. Keys under a running ban are never dropped —
    /// a flood of fresh keys must not be a way to lift one — and a counter
    /// that is close to its threshold outlives the single hits a unique-key
    /// flood consists of.
    fn shed(&self, now: u64) {
        // Live, unbanned counters by magnitude of their count.
        let mut magnitudes = [0usize; 33];
        self.map.retain(|_, counter| {
            if now >= counter.expires_at {
                return false;
            }
            if now >= counter.blocked_until {
                magnitudes[count_magnitude(counter.count)] += 1;
            }
            true
        });
        let keep = RATE_COUNTERS_MAX_ENTRIES - RATE_COUNTERS_SHED_ROOM;
        let excess = self.map.len().saturating_sub(keep);
        if excess == 0 {
            return;
        }
        let mut freed = 0;
        let mut cutoff = 0;
        for (magnitude, counters) in magnitudes.iter().enumerate() {
            if freed >= excess {
                break;
            }
            freed += counters;
            cutoff = magnitude + 1;
        }
        self.map.retain(|_, counter| {
            now < counter.blocked_until
                || count_magnitude(counter.count) >= cutoff
        });
    }
}

/// 0 for a count of 0, then one step per doubling: 1, 2-3, 4-7, ...
fn count_magnitude(count: u32) -> usize {
    (u32::BITS - count.leading_zeros()) as usize
}

fn unix_now() -> u64 {
    crate::host_cache::unix_now()
}

/// All rate limit rules of one site in evaluation order.
#[derive(Default)]
struct RateLimitPolicy {
    rules: Vec<CompiledRateRule>,
    /// Unix second of the last expired-counter sweep (`counters` is shared per
    /// site, this is the per-policy gate that throttles the O(N) retain).
    last_gc_sweep: AtomicU64,
}

impl RateLimitPolicy {
    fn build(
        site_rules: &CacheSiteRules,
        ip_groups: &HashMap<String, Vec<String>>,
    ) -> Self {
        Self {
            rules: site_rules
                .rate_limit_rules
                .iter()
                .filter_map(|rule| CompiledRateRule::build(rule, ip_groups))
                .collect(),
            last_gc_sweep: AtomicU64::new(0),
        }
    }

    /// Counts the request against every matching rule. Enforcement rules stop
    /// at the first one that trips; log-only rules accumulate events and let
    /// the request continue.
    fn evaluate(
        &self,
        counters: &RateCounters,
        request_data: &RequestData,
        host: &str,
        cleared: bool,
        client_addr: Option<IpAddr>,
    ) -> RateOutcome {
        let mut logged = Vec::new();
        let mut pending_response = Vec::new();
        if self.rules.is_empty() {
            // A site whose rate-limit rules were removed (or that was
            // deleted) leaves its counters behind, and this early return is
            // the only path that would ever visit the table again
            // (2026-10-18 audit). Sweep expired entries here, throttled by
            // size so a policy-less site does not pay an O(N) scan per
            // request.
            if counters.len() > 1024 {
                counters.sweep_expired(unix_now());
            }
            return RateOutcome {
                pending_response,
                deny: None,
                logged,
            };
        }
        let now = unix_now();
        let asn = if self.rules.iter().any(|r| r.chars.contains(&RateChar::Asn))
        {
            client_addr.and_then(lookup_asn_addr)
        } else {
            None
        };
        let expression_state = self
            .rules
            .iter()
            .any(|r| r.expression.is_some() || r.exception.is_some())
            .then(ExpressionState::new);
        for rule in &self.rules {
            if let (Some(state), Some(expr)) =
                (expression_state.as_ref(), rule.exception.as_ref())
                && evaluate_expression(
                    expr,
                    &state.eval(request_data, host, client_addr),
                )
            {
                // The operator explicitly excluded this request.
                continue;
            }
            if let (Some(state), Some(expr)) =
                (expression_state.as_ref(), rule.expression.as_ref())
                && !evaluate_expression(
                    expr,
                    &state.eval(request_data, host, client_addr),
                )
            {
                continue;
            }
            if rule.action == RateAction::Allow {
                // This rule is an explicit exception; stop evaluating the
                // remaining rate-limit rules and do not create a counter.
                return RateOutcome {
                    pending_response,
                    deny: None,
                    logged,
                };
            }
            // A client holding a valid clearance already solved a challenge;
            // challenge rules neither count nor stop it.
            if rule.action == RateAction::Challenge && cleared {
                continue;
            }
            let key = rule.counter_key(request_data, host, asn);
            // Throttled sweep of expired counters at every water level: at
            // most one retain per interval instead of a full O(N) walk on
            // every request once an attacker has pushed the map past the
            // threshold; below it, a slow idle interval still purges expired
            // entries. The compare-exchange picks a single racer to run it;
            // the others proceed without the walk.
            let interval = if counters.len() > RATE_COUNTERS_GC_THRESHOLD {
                RATE_COUNTERS_GC_INTERVAL_SECS
            } else {
                RATE_COUNTERS_IDLE_GC_INTERVAL_SECS
            };
            let last = self
                .last_gc_sweep
                .load(std::sync::atomic::Ordering::Relaxed);
            if now.saturating_sub(last) >= interval
                && self
                    .last_gc_sweep
                    .compare_exchange(
                        last,
                        now,
                        std::sync::atomic::Ordering::Relaxed,
                        std::sync::atomic::Ordering::Relaxed,
                    )
                    .is_ok()
            {
                counters.sweep_expired(now);
            }
            // Response-based rules check existing mitigation now,
            // but defer counting until an upstream status is received.
            if let Some(codes) = &rule.response_status_codes {
                if let Some(retry_after) =
                    counters.response_mitigation(key, rule, now)
                {
                    let tripped = rate_tripped(rule, retry_after);

                    match rule.action {
                        RateAction::Log => logged.push(tripped),
                        RateAction::Allow => {},
                        _ => {
                            return RateOutcome {
                                pending_response,
                                deny: Some(tripped),
                                logged,
                            };
                        },
                    }

                    continue;
                }

                pending_response.push(PendingResponseRate {
                    key,
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    action: rule.action,
                    status_codes: codes.clone(),
                    period_secs: rule.period_secs,
                    threshold: rule.threshold,
                    mitigation_secs: rule.mitigation_secs,
                });

                continue;
            }

            let window = now / rule.period_secs;
            // A key already in the table is always counted; only a new one
            // has to be admitted, and that happens with no shard lock held
            // (shedding walks the whole map).
            let mut entry = match counters.map.get_mut(&key) {
                Some(entry) => entry,
                None => {
                    if !counters.admit(now) {
                        continue;
                    }
                    counters.map.entry(key).or_insert(RateCounter {
                        window,
                        count: 0,
                        blocked_until: 0,
                        expires_at: 0,
                    })
                },
            };
            if entry.window != window {
                entry.window = window;
                entry.count = 0;
                // A mitigation ban outlives the window it was triggered in
                // (mitigation_secs may be much larger than period_secs);
                // resetting it here would let attackers ride out the ban by
                // waiting for the next window. Only expired bans are cleared.
                if now >= entry.blocked_until {
                    entry.blocked_until = 0;
                }
            }
            let retry_after = if rule.mitigation_secs > 0 {
                rule.mitigation_secs
            } else {
                (window + 1) * rule.period_secs - now
            };
            if now < entry.blocked_until {
                drop(entry);
                let tripped = rate_tripped(rule, retry_after);
                match rule.action {
                    RateAction::Log => logged.push(tripped),
                    RateAction::Allow => {},
                    _ => {
                        return RateOutcome {
                            pending_response,
                            deny: Some(tripped),
                            logged,
                        };
                    },
                }
                continue;
            }
            entry.count = entry.count.saturating_add(1);
            entry.expires_at =
                (window + 1) * rule.period_secs + rule.mitigation_secs;
            if entry.count > rule.threshold {
                if rule.mitigation_secs > 0 {
                    entry.blocked_until = now + rule.mitigation_secs;
                }
                drop(entry);
                let tripped = rate_tripped(rule, retry_after);
                match rule.action {
                    RateAction::Log => logged.push(tripped),
                    RateAction::Allow => {},
                    _ => {
                        return RateOutcome {
                            pending_response,
                            deny: Some(tripped),
                            logged,
                        };
                    },
                }
            }
        }
        RateOutcome {
            pending_response,
            deny: None,
            logged,
        }
    }
}

/// Owned per-request data rule expressions evaluate against: the
/// [`EvalContext`] borrows from this state plus the request data.
struct ExpressionState {
    full_uri: std::cell::OnceCell<String>,
    cookies: std::cell::OnceCell<Vec<(Cow<'static, str>, Cow<'static, str>)>>,
}

impl ExpressionState {
    fn new() -> Self {
        Self {
            full_uri: std::cell::OnceCell::new(),
            cookies: std::cell::OnceCell::new(),
        }
    }

    fn eval<'a>(
        &'a self,
        request_data: &'a RequestData,
        host: &'a str,
        parsed_ip: Option<IpAddr>,
    ) -> EvalContext<'a> {
        let full_uri = self.full_uri.get_or_init(|| {
            if request_data.query.is_empty() {
                request_data.path.clone()
            } else {
                format!("{}?{}", request_data.path, request_data.query)
            }
        });
        let cookies = self
            .cookies
            .get_or_init(|| parse_cookies(&request_data.headers));
        let user_agent = request_data
            .headers
            .iter()
            .find(|(k, _)| k == "user-agent")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        EvalContext {
            method: &request_data.method,
            path: &request_data.path,
            full_uri,
            host,
            user_agent,
            body: None,
            headers: &request_data.headers,
            cookies,
            client_ip: &request_data.client_ip,
            parsed_ip,
            country_code: request_data.country_code.as_deref(),
            ssl: request_data.scheme.eq_ignore_ascii_case("https"),
            waf_score: 0,
            waf_score_sqli: 0,
            waf_score_xss: 0,
            waf_score_rce: 0,
        }
    }
}

/// Parses the `Cookie` header(s) into name/value pairs.
///
/// HTTP/2 clients may split the cookie jar across several `Cookie` fields
/// (RFC 9113 §8.2.3) and Chromium does so once the jar grows. Reading only the
/// first field hid every cookie after the split — including the clearance
/// cookie, which made the challenge re-issue forever (2026-11-24, issue #108).
fn parse_cookies(
    headers: &[(String, String)],
) -> Vec<(Cow<'static, str>, Cow<'static, str>)> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            Some((
                Cow::Owned(name.trim().to_string()),
                Cow::Owned(value.trim().to_string()),
            ))
        })
        .collect()
}

/// The request's User-Agent, used to bind a challenge to the client that
/// requested it.
fn request_user_agent(headers: &[(String, String)]) -> &str {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default()
}

/// Extracts the clearance cookie value, if the client carries one.
///
/// Every `Cookie` field is searched, in wire order: an HTTP/2 client may split
/// the jar over several fields, and the clearance one can land in any of them.
fn clearance_cookie(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case(CLEARANCE_COOKIE_NAME)
                .then(|| value.trim().to_string())
        })
}

/// Clearance cookie manager of the challenge system, cached against the agent
/// cache dir it was resolved from so a rebuilt or replaced agent re-resolves
/// its secret instead of reusing a stale one. Holding the constructed manager
/// spares the hot path an HMAC key setup per validated request.
static CLEARANCE_MANAGER: RwLock<Option<(PathBuf, CookieManager)>> =
    RwLock::new(None);

/// Whether `value` (when present) is a valid clearance cookie issued for
/// `site_id`. A client that solved a site's challenge once is exempt from
/// that site's challenge-type actions; the cookie's embedded site id must
/// match so a clearance earned on one site cannot be replayed against
/// another. Standalone (no agent) has no shared secret to verify against
/// and stays exempt-free.
fn clearance_valid(value: Option<String>, site_key: &str) -> bool {
    let Some(value) = value else {
        return false;
    };
    // The cache-dir secret is shared with the challenge plugin; standalone
    // deployments have no agent but still sign with the process-wide fallback,
    // so they can validate too. Returning false here used to make every
    // challenge on a standalone deployment loop forever.
    let secret_path = PingWafAgent::instance().map(|agent| {
        Path::new(&agent.config.cache_dir).join("challenge_cookie_secret")
    });
    if let Some(path) = secret_path.as_ref() {
        let cached =
            CLEARANCE_MANAGER.read().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_path, manager)) = cached.as_ref()
            && cached_path == path
        {
            return manager
                .validate_clearance(&value)
                .is_ok_and(|payload| payload.site_id == site_key);
        }
    }
    let secret = resolve_cookie_secret("");
    let manager = CookieManager::new(secret.as_bytes(), 3600);
    let valid = manager
        .validate_clearance(&value)
        .is_ok_and(|payload| payload.site_id == site_key);
    if let Some(path) = secret_path {
        *CLEARANCE_MANAGER.write().unwrap_or_else(|e| e.into_inner()) =
            Some((path, manager));
    }
    valid
}

// ─────────────────────────────────────────────────────────────
// Pending access log store
// ─────────────────────────────────────────────────────────────

/// Request facts captured before inspection and held until the response
/// (and, when captured, its body) allows the access log to be emitted.
struct PendingAccess {
    site_id: String,
    client_ip: String,
    method: String,
    scheme: String,
    protocol: String,
    host: String,
    path: String,
    query: String,
    user_agent: String,
    referer: String,
    tls_version: String,
    country_code: String,
    /// Autonomous system number of `client_ip`, resolved once in the request
    /// phase. 0 when the address is private/reserved, the embedded GeoIP
    /// database has no answer, or no agent is attached (the field is only
    /// collected for the log pipeline).
    asn: u32,
    /// Who the request was made by, backfilled by the OIDC plugin once it has
    /// validated a session. Empty while the request is anonymous, and also
    /// when the site has no gate at all.
    ///
    /// The entry is created during the request phase, which runs *before* the
    /// OIDC plugin (an unauthenticated attacker is stopped without being sent
    /// to a provider), so this cannot be filled in at creation time.
    user_identity: String,
    request_headers: Vec<(String, String)>,
    request_body: Option<Vec<u8>>,
    request_body_size: u64,
    request_body_truncated: bool,
    /// Body bytes the log keeps per direction, resolved from the agent
    /// config when the request arrived. 0 disables body capture.
    body_limit: usize,
    /// What the body prefixes held here are charged against while the entry
    /// sits in the pool.
    body_charge: BodyCharge,
    /// Response facts, present once `handle_response` held the entry back
    /// for body capture.
    response: Option<ResponseFacts>,
    /// The request produced at least one security event (WAF verdict,
    /// body-inspection event, …). Such requests are always access-logged,
    /// even when the static-asset filter would skip the path.
    waf_triggered: bool,
    /// A path exception skipped the challenge layer for this request.
    path_bypasses_challenge: bool,
    /// A path exception skipped the rate-limit layer. The standalone challenge
    /// plugin shares its rate window with CC, so it must honour this too.
    path_bypasses_rate_limit: bool,
    start: Instant,
}

/// Response facts gathered before the access entry is emitted.
struct ResponseFacts {
    status_code: u32,
    /// Status the origin returned, or zero if the edge generated the response.
    upstream_status: u32,
    upstream_addr: String,
    upstream_latency_ms: u64,
    headers: Vec<(String, String)>,
    /// Prefix kept for the log; `None` when body capture was skipped.
    body: Option<Vec<u8>>,
    /// Body bytes seen while streaming, or the announced content length when
    /// capture was skipped.
    body_size: u64,
    /// Content length announced by the response headers. Fallback for
    /// `body_size` when the body streamed no bytes (HEAD, 204/304, entries
    /// swept before the body filter ran).
    announced: u64,
    /// Whether the body prefix is worth keeping for the log, resolved once
    /// at the header phase. Byte counting is unconditional; this only gates
    /// storing body content.
    capture_body: bool,
    /// The stream never finished; whatever arrived is all there was to log.
    abandoned: bool,
    /// pingora cache phase for this response (`hit`/`miss`/…); empty when
    /// caching was not in play (plugin-generated answers, cache disabled).
    cache_status: String,
}

impl ResponseFacts {
    /// Facts for a response the plugin generated itself (block page,
    /// challenge, rate limit); no upstream and no captured body.
    fn generated(status_code: u32) -> Self {
        Self {
            status_code,
            upstream_status: 0,
            upstream_addr: String::new(),
            upstream_latency_ms: 0,
            headers: Vec::new(),
            body: None,
            body_size: 0,
            announced: 0,
            capture_body: false,
            abandoned: false,
            // A plugin-generated answer never consulted the cache.
            cache_status: String::new(),
        }
    }

    /// Facts for a response the plugin answers with, taken from the response
    /// itself: a blocked request is then as replayable in the log as a
    /// proxied one. The body is kept up to `limit` bytes.
    fn from_generated(response: &HttpResponse, limit: usize) -> Self {
        let mut facts = Self::generated(response.status.as_u16() as u32);
        facts.headers =
            cap_headers(response.headers.iter().flatten().filter_map(
                |(name, value)| {
                    value
                        .to_str()
                        .ok()
                        .map(|value| (name.as_str().to_string(), value))
                },
            ));
        facts.absorb(&response.body, limit);
        facts
    }

    /// Absorbs one streamed chunk, keeping at most `limit` bytes.
    fn absorb(&mut self, chunk: &[u8], limit: usize) {
        self.body_size += chunk.len() as u64;
        if limit == 0 {
            return;
        }
        let buf = self
            .body
            .get_or_insert_with(|| Vec::with_capacity(chunk.len().min(limit)));
        if buf.len() < limit {
            let room = limit - buf.len();
            buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        }
    }

    /// Absorbs one streamed chunk for an entry still held in the pending
    /// pool, charging the bytes it keeps against the pool's body budget.
    ///
    /// When the budget cannot take them, capture stops for the rest of the
    /// response: what was kept so far stays, and the log marks the body as
    /// truncated. Byte counting carries on regardless.
    fn absorb_held(
        &mut self,
        chunk: &[u8],
        limit: usize,
        charge: &mut BodyCharge,
    ) {
        let limit = if self.capture_body { limit } else { 0 };
        let kept = self.body.as_ref().map_or(0, Vec::len);
        let wanted = chunk.len().min(limit.saturating_sub(kept));
        if wanted > 0 && !charge.try_add(wanted) {
            self.capture_body = false;
            // An empty prefix (rather than none) is what makes `truncated`
            // report a body that was there but not kept.
            self.body.get_or_insert_with(Vec::new);
            self.body_size += chunk.len() as u64;
            return;
        }
        self.absorb(chunk, limit);
    }

    /// Whether the kept prefix is shorter than the body it came from.
    fn truncated(&self) -> bool {
        self.abandoned
            || self
                .body
                .as_ref()
                .is_some_and(|body| (body.len() as u64) < self.body_size)
    }
}

/// Hard ceiling for the configured per-entry body capture, so a bad value
/// cannot turn the log store into a bandwidth sink.
const MAX_LOG_BODY_LIMIT: usize = 64 * 1024;

/// Upper bounds for the header snapshot kept per access log entry.
const MAX_LOG_HEADERS: usize = 64;
const MAX_LOG_HEADERS_BYTES: usize = 8 * 1024;

/// Caps the header snapshot kept for logging so a pathological exchange
/// cannot bloat the log store: at most [`MAX_LOG_HEADERS`] entries totalling
/// at most [`MAX_LOG_HEADERS_BYTES`] bytes. Values are stored verbatim —
/// including cookies and credentials — because incident response needs to
/// replay traffic (see the security note in `docs/api.md`).
fn cap_headers<'a>(
    headers: impl Iterator<Item = (String, &'a str)>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for (name, value) in headers.take(MAX_LOG_HEADERS) {
        total += name.len() + value.len();
        if total > MAX_LOG_HEADERS_BYTES {
            break;
        }
        out.push((name, value.to_string()));
    }
    out
}

/// Cap a header vector in place to the access-log limits.
///
/// Same selection as [`cap_headers`] (first `MAX_LOG_HEADERS` entries while
/// the running size stays within `MAX_LOG_HEADERS_BYTES`) but without
/// allocating a second vector: the request's header vector is moved into the
/// pending entry, so the cap is applied to that buffer directly.
fn cap_headers_in_place(
    mut headers: Vec<(String, String)>,
) -> Vec<(String, String)> {
    headers.truncate(MAX_LOG_HEADERS);
    let mut total = 0usize;
    let mut keep = 0usize;
    for (name, value) in &headers {
        total += name.len() + value.len();
        if total > MAX_LOG_HEADERS_BYTES {
            break;
        }
        keep += 1;
    }
    headers.truncate(keep);
    headers
}

/// Copy the request facts into the pending entry.
///
/// Used by the cold paths that answer before the body stage: they still hold
/// the `RequestData` (and return right after), so the facts are copied rather
/// than moved. The hot path uses [`backfill_pending_facts_owned`] instead.
fn backfill_pending_facts(request_id: &str, request: &RequestData) {
    let Some(mut pending) = PENDING_ACCESS.get_mut(request_id) else {
        return;
    };
    pending.client_ip = request.client_ip.clone();
    pending.method = request.method.clone();
    pending.scheme = request.scheme.clone();
    pending.protocol = request.protocol.clone();
    pending.path = request.path.clone();
    pending.query = request.query.clone();
    pending.country_code = request.country_code.clone().unwrap_or_default();
    pending.request_headers = cap_headers(
        request
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str())),
    );
}

/// Move the request facts into the pending entry.
///
/// The request is not handed to the body stage, so the access log can own the
/// strings: the copy made at registration (needed only when the body stage
/// keeps a second `RequestData`) is skipped entirely, and the header vector is
/// capped in place instead of cloned.
fn backfill_pending_facts_owned(request_id: &str, request: RequestData) {
    let Some(mut pending) = PENDING_ACCESS.get_mut(request_id) else {
        return;
    };
    pending.client_ip = request.client_ip;
    pending.method = request.method;
    pending.scheme = request.scheme;
    pending.protocol = request.protocol;
    pending.path = request.path;
    pending.query = request.query;
    pending.country_code = request.country_code.unwrap_or_default();
    pending.request_headers = cap_headers_in_place(request.headers);
}

/// Accumulates the request-body prefix kept for logging: at most `limit`
/// bytes plus a flag telling whether the kept prefix is shorter than the
/// body the data plane read. The full byte count is tracked regardless of
/// the limit, so the log can report the real size even when truncated.
struct LogBodyPrefix {
    limit: usize,
    body: Option<Vec<u8>>,
    size: u64,
    truncated: bool,
}

impl LogBodyPrefix {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            body: None,
            size: 0,
            truncated: false,
        }
    }

    fn absorb(&mut self, chunk: &[u8]) {
        self.size += chunk.len() as u64;
        if self.limit == 0 {
            return;
        }
        let before = self.body.as_ref().map_or(0, Vec::len);
        let buf = self.body.get_or_insert_with(|| {
            Vec::with_capacity(chunk.len().min(self.limit))
        });
        // Overshoot is allowed here so a body of exactly `limit` bytes stays
        // untruncated; `finish` trims and flags afterwards.
        if buf.len() <= self.limit {
            buf.extend_from_slice(chunk);
        }
        let after = self.body.as_ref().map_or(0, Vec::len);
        if after > before {
            pingwaf_profiler::add_memory(
                pingwaf_profiler::Module::Log,
                (after - before) as i64,
            );
        }
    }

    fn finish(mut self) -> (Option<Vec<u8>>, u64, bool) {
        if let Some(buf) = self.body.as_mut()
            && buf.len() > self.limit
        {
            let removed = buf.len() - self.limit;
            buf.truncate(self.limit);
            self.truncated = true;
            if removed > 0 {
                pingwaf_profiler::add_memory(
                    pingwaf_profiler::Module::Log,
                    -(removed as i64),
                );
            }
        }
        // The prefix leaves this struct for the log entry; release the
        // module gauge before handing it over (`take` keeps the field so
        // `Drop` still runs on the remaining value).
        let held = self.body.as_ref().map_or(0, Vec::len);
        if held > 0 {
            pingwaf_profiler::add_memory(
                pingwaf_profiler::Module::Log,
                -(held as i64),
            );
        }
        (self.body.take(), self.size, self.truncated)
    }
}

impl Drop for LogBodyPrefix {
    fn drop(&mut self) {
        // A body abandoned mid-stream (client gone, upstream failed) still
        // has to give its bytes back to the module gauge.
        let held = self.body.as_ref().map_or(0, Vec::len);
        if held > 0 {
            pingwaf_profiler::add_memory(
                pingwaf_profiler::Module::Log,
                -(held as i64),
            );
        }
    }
}

/// How long a request may sit between `handle_request` and the end of its
/// response body before the pending entry counts as abandoned.
pub const PENDING_ACCESS_SWEEP_TTL: Duration = Duration::from_secs(45);
/// Orphaned entries (e.g. upstream connect failures that bypass
/// `handle_response`) are evicted once they outlive this window.
const PENDING_ACCESS_TTL: Duration = Duration::from_secs(60);

/// Outstanding request-facts entries are capped: each carries up to 64 KiB
/// of body prefix (and header vectors), so an unbounded map is a direct
/// OOM lever on a small host. At the cap expired entries are evicted first;
/// if it is still full the enrichment for the new request is dropped — every
/// consumer treats a missing entry as a no-op, so the request itself is
/// unaffected. (2026-10-17 audit: the old 65536-entry threshold allowed
/// hundreds of MB of retained bodies under a slow-upstream flood.)
const PENDING_ACCESS_MAX_ENTRIES: usize = 2048;

static PENDING_ACCESS: LazyLock<DashMap<String, PendingAccess>> =
    LazyLock::new(DashMap::new);

/// Body prefixes held by the entries of [`PENDING_ACCESS`]. The entry cap
/// bounds the pool at 2048 exchanges; this bounds the bytes their request and
/// response prefixes pin (see [`LOG_BODY_BUDGET_BYTES`]). An entry whose
/// prefix does not fit keeps its facts and logs the body as truncated.
static PENDING_BODIES: BodyBudget = BodyBudget::new(LOG_BODY_BUDGET_BYTES);

/// One pending entry's share of a [`BodyBudget`]. Returned on drop, so the
/// bytes come back whichever path takes the entry out of the pool: shipped,
/// answered by the plugin, swept, or evicted.
struct BodyCharge {
    budget: &'static BodyBudget,
    held: usize,
    access_slot: bool,
}

impl BodyCharge {
    fn new(budget: &'static BodyBudget) -> Self {
        Self {
            budget,
            held: 0,
            access_slot: false,
        }
    }

    /// Charges `bytes` more. Returns false, charging nothing, when the pool's
    /// budget cannot take them.
    fn try_add(&mut self, bytes: usize) -> bool {
        let fits = self.budget.try_reserve(bytes);
        if fits {
            self.held += bytes;
        }
        fits
    }

    /// Gives back `bytes` of what this entry was charged.
    fn release(&mut self, bytes: usize) {
        let bytes = bytes.min(self.held);
        self.held -= bytes;
        self.budget.release(bytes);
    }
}

impl Drop for BodyCharge {
    fn drop(&mut self) {
        self.budget.release(self.held);
        if self.access_slot {
            ACCESS_SLOTS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

static ACCESS_SLOTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static ACCESS_SWEEP: AtomicU64 = AtomicU64::new(0);

fn register_pending_access(request_id: &str, mut pending: PendingAccess) {
    use std::sync::atomic::Ordering::Relaxed;
    let reserve = || {
        ACCESS_SLOTS
            .try_update(Relaxed, Relaxed, |n| {
                (n < PENDING_ACCESS_MAX_ENTRIES).then_some(n + 1)
            })
            .is_ok()
    };
    if !reserve() {
        let now = unix_now();
        let last = ACCESS_SWEEP.load(Relaxed);
        if now.saturating_sub(last) < 5
            || ACCESS_SWEEP
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_err()
        {
            return;
        }
        PENDING_ACCESS.retain(|_, v| v.start.elapsed() < PENDING_ACCESS_TTL);
        if !reserve() {
            return;
        }
    }
    pending.body_charge.access_slot = true;
    PENDING_ACCESS.insert(request_id.to_string(), pending);
}

/// Flags the pending access entry as security-relevant. Every path that
/// writes a security event for the request funnels through here, so the
/// static-asset access-log filter can keep those entries no matter what the
/// path looks like. A missing entry is fine: plugin-generated answers (block
/// and challenge pages) remove the entry before answering and are never
/// filtered in the first place.
fn mark_waf_triggered(request_id: &str) {
    if let Some(mut entry) = PENDING_ACCESS.get_mut(request_id) {
        entry.waf_triggered = true;
    }
}

/// Whether a path exception in force for this request skips the challenge
/// layer. The challenge plugin consults this instead of re-deriving the
/// site's exception list: it runs as its own plugin with no site-rule
/// context, and the WAF has already stamped the request id and resolved the
/// exception by the time it runs. A no-op when the entry is gone.
pub fn pending_path_bypasses_challenge(request_id: &str) -> bool {
    PENDING_ACCESS
        .get(request_id)
        .is_some_and(|entry| entry.path_bypasses_challenge)
}

/// Whether a path exception skipped the rate-limit layer for this request.
pub fn pending_path_bypasses_rate_limit(request_id: &str) -> bool {
    PENDING_ACCESS
        .get(request_id)
        .is_some_and(|entry| entry.path_bypasses_rate_limit)
}

/// Backfills the request-body facts of a pending access entry once the
/// request-body filter has seen the body. A no-op when the entry is gone
/// (the request was already answered or swept).
///
/// The prefix is charged against the pool's body budget. When it does not
/// fit, the entry records the size and logs the body as truncated instead.
fn amend_pending_access_body(
    request_id: &str,
    body: Option<Vec<u8>>,
    size: u64,
    truncated: bool,
) {
    if let Some(mut entry) = PENDING_ACCESS.get_mut(request_id) {
        let entry = &mut *entry;
        if let Some(replaced) = entry.request_body.take() {
            entry.body_charge.release(replaced.len());
        }
        let offered = body.as_ref().is_some_and(|bytes| !bytes.is_empty());
        let kept = body.filter(|bytes| entry.body_charge.try_add(bytes.len()));
        entry.request_body_truncated = truncated || (offered && kept.is_none());
        entry.request_body = kept;
        entry.request_body_size = size;
    }
}

/// Records who the request is from on the pending access entry.
///
/// Called by the OIDC plugin once a session has been validated, which happens
/// after this entry was created: the WAF runs first in the chain. A no-op when
/// the entry is gone (already answered or swept), which is why the caller does
/// not depend on it.
pub fn amend_pending_access_identity(request_id: &str, identity: &str) {
    if identity.is_empty() {
        return;
    }
    if let Some(mut entry) = PENDING_ACCESS.get_mut(request_id) {
        entry.user_identity = identity.to_string();
    }
}

/// The identity to log, preferring what the context holds.
///
/// The pending entry is written by the OIDC plugin in the *request* phase and
/// read back here in the *response* phase, which makes it the more fragile of
/// the two paths — anything that changes the request id in between orphans the
/// write (the entry is keyed on it). The context is the same value the
/// security-event path already reads successfully, so it is consulted again
/// here and wins when it has something to say: the identity is then logged
/// even if the amendment never landed.
fn identity_from(ctx: &Ctx, amended: String) -> String {
    match ctx.state.user_identity.clone() {
        Some(identity) if !identity.is_empty() => identity,
        _ => amended,
    }
}

/// What a completed (or capped) body inspection concluded, shared by the
/// request phase and the request-body filter.
enum VerdictOutcome {
    /// No engine ran for this request; proxying continues untouched.
    Skipped,
    /// The request passed (or the verdict was only recorded); proxying
    /// continues.
    Continue,
    /// The header phase found a Block/Challenge, but a body-based allow rule
    /// may still flip it. The request continues; the deferred body phase must
    /// deliver the final verdict or fall back to this decision on timeout.
    Deferred,
    /// The plugin answers the request itself (block or challenge page).
    Respond(HttpResponse),
}

/// The verdict context a deferred body needs once its bytes are complete:
/// snapshotted in the request phase, consumed by the request-body filter.
struct DeferredVerdict {
    choice: EngineChoice,
    context: Option<Arc<SiteContext>>,
    observe: bool,
    /// A path exception skipped the challenge layer for this request, so a
    /// Challenge verdict from the body phase must not serve a challenge page.
    skip_challenge: bool,
    /// The header phase already decided Block/Challenge, but the body-based
    /// allow rule may flip it. Used as a fail-closed fallback if the body
    /// stage times out or never reaches the final verdict.
    header_block: bool,
    site_id: String,
    host: String,
    request_data: RequestData,
}

/// Per-request body staging: chunks the request-body filter withholds
/// from the upstream until the client is done, so the engine can inspect
/// the complete body before a single byte reaches the source. Entries
/// live in `DEFERRED_BODY` keyed by request id, are removed on completion
/// and swept when a request dies mid-exchange.
struct DeferredBody {
    /// Bytes withheld from the upstream so far.
    buffer: BytesMut,
    /// Once the staged body passed the inspection cap the rest flows
    /// upstream untouched (only the prefix is inspected) — the old retry
    /// buffer silently lost those bytes instead.
    passthrough: bool,
    /// Whether the engine runs on this body at completion; `false` for
    /// log-capture-only requests.
    inspect: bool,
    /// Access-log body prefix capture.
    log_prefix: LogBodyPrefix,
    /// `Some` for inspect entries: everything the completion-time verdict
    /// needs, snapshotted in the request phase.
    deferred: Option<DeferredVerdict>,
    created_at: Instant,
    /// Fail-open deadline: past this instant the staged (and any further)
    /// body is released to the upstream un-inspected, so a client dripping
    /// bytes slowly cannot hold the upstream connection forever.
    deadline: Instant,
}

/// Whether a request whose scan surface was truncated must be answered `413`.
///
/// Three exemptions, each with a reason: a `block` verdict keeps its own path
/// (the block page says more), observation mode never blocks, and the policy
/// has to actually ask for rejection. Truncation is otherwise the
/// "pad past the inspection surface" bypass, so the default answer is yes.
fn truncated_request_rejects(
    policy: TruncatedBodyPolicy,
    stage: BodyStagePolicy,
    action_is_block: bool,
    observe: bool,
) -> bool {
    !observe
        && !action_is_block
        && (policy == TruncatedBodyPolicy::Reject
            || stage == BodyStagePolicy::Strict)
}

/// Whether a body-stage failure may reject the request.
///
/// Observation mode promises "record, never block", so a site in it releases
/// what it staged and lets the request through even under `strict`. The
/// decision is a pure function so both body-stage rejections
/// (`408` on the stage deadline, `413` on the inspection cap) share one rule
/// and one test.
fn body_stage_rejects(policy: BodyStagePolicy, observing: bool) -> bool {
    policy == BodyStagePolicy::Strict && !observing
}

/// Per-request ACME http-01 path prefix. Requests under it are never
/// evaluated: blocking or challenging a CA validation request would make
/// the site's certificate unissuable.
pub(crate) const ACME_HTTP_01_PATH_PREFIX: &str =
    "/.well-known/acme-challenge/";

/// Returns true only for a syntactically plausible ACME HTTP-01 token.
/// A prefix-only exemption would release traversal and arbitrary payloads;
/// the CA token is base64url-ish and never contains `/`, `.` or `%`.
fn is_acme_challenge_path(path: &str) -> bool {
    let Some(token) = path.strip_prefix(ACME_HTTP_01_PATH_PREFIX) else {
        return false;
    };
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Hard ceiling for the withheld-body stage, applied on top of the
/// configured stage timeout: a slow-drip client must not pin an upstream
/// connection longer than this even with a generous read timeout.
const DEFERRED_BODY_MAX_STAGE_SECS: u64 = 30;

/// Resolves the withheld-body stage deadline: the smaller of the
/// configured timeout (mirroring the site's `downstream_read_timeout`)
/// and the hard 30s ceiling; unset means 30s.
///
/// Relation to [`effective_body_stage_timeout`]: both resolve a withheld-
/// body timeout under the same 30s ceiling, but they source different
/// inputs — this one takes the site's downstream read timeout as a
/// `Duration`, the other resolves site vs. global plugin conf in whole
/// seconds. They are deliberately kept separate: merging them would need
/// a shared mutable resolution site or a wider config-summarizing type.
fn stage_deadline_timeout(configured: Option<Duration>) -> Duration {
    configured
        .unwrap_or(Duration::from_secs(DEFERRED_BODY_MAX_STAGE_SECS))
        .min(Duration::from_secs(DEFERRED_BODY_MAX_STAGE_SECS))
}

/// Resolves the seconds a withheld-body stage may run for one request.
///
/// The site value wins; the plugin's global conf value is the fallback and
/// "neither" means the 30s default. A 0 site value counts as unset (the
/// proto defines it that way), and anything above the 30s ceiling is
/// clamped. Pure so the per-site resolution is unit-testable.
fn effective_body_stage_timeout(site: Option<u32>, global: Option<i64>) -> u32 {
    let max = DEFERRED_BODY_MAX_STAGE_SECS as u32;
    let resolve = |secs: Option<u64>| {
        secs.filter(|v| *v > 0)
            .map_or(max, |v| v.min(max as u64) as u32)
    };
    // A 0 site value means "unset" on the wire: fall back to the global
    // conf, else the 30s default.
    let site = site.filter(|v| *v > 0);
    match site {
        Some(site) => resolve(Some(site as u64)),
        None => resolve(global.map(|g| g.max(0) as u64)),
    }
}

/// Concurrent withheld-body staging is capped: each entry may hold the whole
/// inspect window (up to `max_body_size`, megabytes). Past the cap the
/// request is not staged at all — its body flows to the upstream untouched
/// (fail-open), the same outcome as the inspect timeout.
const DEFERRED_BODY_MAX_ENTRIES: usize = 1024;

/// Hard ceiling for bytes held by all deferred body stages. The entry limit
/// is derived from this and the configured per-request cap: with an 8 MiB
/// cap at most 8 bodies are staged, instead of the old 1024 × 8 MiB worst
/// case (~8 GiB) that the fixed entry count allowed.
const DEFERRED_BODY_MAX_BYTES: usize = 64 * 1024 * 1024;

fn deferred_body_max_entries(max_body_size: usize) -> usize {
    (DEFERRED_BODY_MAX_BYTES / max_body_size.max(1))
        .clamp(1, DEFERRED_BODY_MAX_ENTRIES)
}

static DEFERRED_BODY: LazyLock<DashMap<String, DeferredBody>> =
    LazyLock::new(DashMap::new);

/// Request ids whose staged body expired before it finished. A chunk that
/// arrives afterwards must be rejected, not passed upstream uninspected.
static SWEPT_BODIES: LazyLock<DashMap<String, Instant>> =
    LazyLock::new(DashMap::new);

/// Verdict snapshots parked for requests whose body cannot be predicted from
/// the headers — h2/h3 GET/HEAD carry a body with neither `Content-Length`
/// nor `Transfer-Encoding`, and the body is delimited by END_STREAM. The
/// entry is created only when the first chunk actually arrives, so a bodyless
/// GET never pays for a staging slot.
static LAZY_WAF_STAGE: LazyLock<DashMap<String, (Instant, DeferredVerdict)>> =
    LazyLock::new(DashMap::new);

/// Upper bound on parked verdicts, so a flood of bodyless h2 GETs cannot turn
/// the lazy table into an unbounded map.
const LAZY_WAF_STAGE_MAX: usize = 4096;

/// Decides what happens to one streaming body chunk. Pure so the staging
/// state machine is unit-testable without a proxy session.
///
/// * `Withhold` — the chunk was absorbed into `buffer` and must not reach
///   the upstream: the caller replaces the outgoing body with an empty
///   chunk (pingora skips empty chunks entirely — never `None`, which
///   signals end of body and would truncate the upstream request).
/// * `Flush(bytes)` — the cap was hit with this chunk: inspect `buffer`
///   (now holding the prefix plus this chunk) once, then hand these bytes
///   upstream and let the rest through.
/// * `PassThrough` — staging is off (log-capture-only entry, or already
///   past the cap): leave the chunk as-is.
fn stage_chunk(
    cap: usize,
    inspect: bool,
    passthrough: &mut bool,
    buffer: &mut BytesMut,
    chunk: Option<&[u8]>,
) -> StageAction {
    if !inspect || *passthrough {
        return StageAction::PassThrough;
    }
    if let Some(chunk) = chunk {
        buffer.extend_from_slice(chunk);
    }
    if buffer.len() > cap {
        *passthrough = true;
        StageAction::Flush(std::mem::take(buffer).freeze())
    } else {
        StageAction::Withhold
    }
}

/// The per-chunk decision [`stage_chunk`] returns.
enum StageAction {
    Withhold,
    Flush(Bytes),
    PassThrough,
}

/// Ships, or drops, entries whose exchange never completed: a client that
/// vanished mid-body (or an upstream that died before responding) would
/// otherwise leave its entry behind forever. Entries that already hold
/// response facts are logged with what arrived; the rest are dropped. Runs
/// off the data plane's periodic task.
pub fn sweep_stale_access(ttl: Duration) -> usize {
    let expired: Vec<String> = PENDING_ACCESS
        .iter()
        .filter(|entry| entry.value().start.elapsed() >= ttl)
        .map(|entry| entry.key().clone())
        .collect();
    let agent = PingWafAgent::instance();
    let mut swept = 0;
    for request_id in expired {
        let Some((_, mut pending)) = PENDING_ACCESS.remove(&request_id) else {
            continue;
        };
        swept += 1;
        let Some(agent) = agent.as_ref() else {
            continue;
        };
        if let Some(mut facts) = pending.response.take() {
            if should_skip_access_log(agent, &pending) {
                continue;
            }
            facts.abandoned = true;
            emit_access(agent, &request_id, pending, facts);
        }
    }
    // Body-staging entries expire on their own deadline, not on a second,
    // longer timer. `created_at + ttl` used to remove them silently before
    // the deadline branch could run, so a client that sent headers and then
    // waited got an uninspected body with no event. The tombstone makes a
    // late chunk fail closed instead of flowing through.
    let now = Instant::now();
    SWEPT_BODIES.retain(|_, expires| *expires > now);
    let expired_bodies: Vec<String> = DEFERRED_BODY
        .iter()
        .filter(|entry| now >= entry.value().deadline)
        .map(|entry| entry.key().clone())
        .collect();
    for request_id in &expired_bodies {
        let Some((_, body)) = DEFERRED_BODY.remove(request_id) else {
            continue;
        };
        if !body.inspect || body.passthrough {
            continue;
        }
        warn!(
            request_id = %request_id,
            "body stage expired; a late chunk will be rejected"
        );
        SWEPT_BODIES.insert(request_id.clone(), now + Duration::from_secs(300));
    }
    LAZY_WAF_STAGE.retain(|_, (created, _)| created.elapsed() < ttl);
    swept + expired_bodies.len()
}

/// Security event for a body that was only partly inspected.
///
/// The prefix cap is a deliberate trade-off, but it must be visible: without
/// this event an operator cannot tell "checked and clean" from "checked the
/// first 64 KiB and forwarded the rest".
fn body_prefix_event(
    dv: &DeferredVerdict,
    request_id: &str,
    details: &str,
) -> SecurityEvent {
    SecurityEvent {
        site_id: dv.site_id.clone(),
        request_id: request_id.to_string(),
        client_ip: dv.request_data.client_ip.clone(),
        method: dv.request_data.method.clone(),
        scheme: dv.request_data.scheme.clone(),
        protocol: dv.request_data.protocol.clone(),
        host: dv.host.clone(),
        path: dv.request_data.path.clone(),
        query_string: dv.request_data.query.clone(),
        rule_id: String::new(),
        enforced_rule_id: String::new(),
        rule_name: String::new(),
        event_type: "body_prefix_only".to_string(),
        action: "pass".to_string(),
        score: 0,
        details: details.to_string(),
        response_status: 0,
        user_agent: dv
            .request_data
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default(),
        country_code: dv.request_data.country_code.clone().unwrap_or_default(),
        matched_tags: Vec::new(),
        user_identity: String::new(),
    }
}

/// Emit an access log entry, either when the response is complete or
/// immediately for plugin-generated responses (which never reach
/// `handle_response`).
fn emit_access(
    agent: &PingWafAgent,
    request_id: &str,
    pending: PendingAccess,
    response: ResponseFacts,
) {
    let total_latency_ms = pending.start.elapsed().as_millis() as u64;
    let response_body_truncated = response.truncated();
    // Streaming counts the real bytes; the announced content length only
    // fills in when nothing streamed (HEAD, 204/304, swept entries).
    let response_size = if response.body_size > 0 {
        response.body_size
    } else {
        response.announced
    };
    agent.log_access(AccessLogEntry {
        site_id: pending.site_id,
        request_id: request_id.to_string(),
        client_ip: pending.client_ip,
        method: pending.method,
        scheme: pending.scheme,
        host: pending.host,
        path: pending.path,
        query_string: pending.query,
        protocol: pending.protocol,
        status_code: response.status_code,
        response_size,
        upstream_addr: response.upstream_addr,
        upstream_latency_ms: response.upstream_latency_ms,
        upstream_status: response.upstream_status,
        total_latency_ms,
        cache_status: response.cache_status.clone(),
        user_agent: pending.user_agent,
        referer: pending.referer,
        tls_version: pending.tls_version,
        country_code: pending.country_code,
        asn: pending.asn,
        user_identity: pending.user_identity,
        request_headers: pending.request_headers,
        request_body: pending.request_body,
        request_body_size: pending.request_body_size,
        request_body_truncated: pending.request_body_truncated,
        response_headers: response.headers,
        response_body: response.body,
        response_body_size: response_size,
        response_body_truncated,
    });
}

/// Whether the request path looks like a static asset: the last path
/// segment's extension (after the final dot, case-insensitive, query and
/// fragment stripped) is one of the configured suffixes.
fn is_static_path(path: &str, suffixes: &[String]) -> bool {
    if suffixes.is_empty() {
        return false;
    }
    let clean = path.split(['?', '#']).next().unwrap_or(path);
    let Some((_, ext)) = clean.rsplit_once('.') else {
        return false;
    };
    // An extension must not contain separators or be empty.
    if ext.is_empty() || ext.contains('/') {
        return false;
    }
    let ext = ext.to_lowercase();
    suffixes.iter().any(|s| s == &ext)
}

/// Skip decision for a proxied request's access entry: only when the
/// deployment switched static-asset filtering on, the path is static, and
/// the request produced no security event. Everything else — the filter off,
/// an unknown suffix list, a WAF event, or an old control plane that never
/// sent `log_settings` — logs as before (fail-open).
fn should_skip_access_log(
    agent: &PingWafAgent,
    pending: &PendingAccess,
) -> bool {
    let Some(settings) = agent.log_settings() else {
        return false;
    };
    if !settings.skip_static_access_logs() {
        return false;
    }
    if pending.waf_triggered {
        return false;
    }
    is_static_path(&pending.path, &settings.static_suffixes)
}

/// Emits the access entry for a response the plugin answers with itself. The
/// entry records what the client is about to receive — status, headers and
/// truncated body — so a blocked or challenged request is as replayable in
/// the log as a proxied one.
fn emit_generated_access(
    agent: Option<&Arc<PingWafAgent>>,
    request_id: &str,
    response: &HttpResponse,
) {
    let Some(agent) = agent else {
        return;
    };
    let Some((_, pending)) = PENDING_ACCESS.remove(request_id) else {
        return;
    };
    let limit = pending.body_limit;
    emit_access(
        agent,
        request_id,
        pending,
        ResponseFacts::from_generated(response, limit),
    );
}

/// Emits the access entry for a response the standalone challenge plugin
/// answered itself (L3-005). The regular WAF pipeline registers the pending
/// access facts itself, but the challenge plugin can respond on a request
/// whose facts were never registered — without this the 503/403 it served
/// never appeared in `analytics/status-codes`. Reuses an existing pending
/// entry when the WAF plugin already made one; otherwise rebuilds the facts
/// from the session.
/// The clearance cookie uses a host, whereas log shipping requires the
/// synced site UUID. Resolve it before logging gate decisions. Verification
/// retries have no registered request and must not consume pending entries.
pub(crate) fn emit_challenge_access(
    session: &Session,
    ctx: &Ctx,
    site_id: &str,
    client_ip: &str,
    response: &HttpResponse,
) {
    let Some(agent) = PingWafAgent::instance() else {
        return;
    };
    let Some(request_id) = ctx.state.request_id.clone() else {
        return;
    };
    let req_header = session.req_header();
    let Some(rules) = agent.get_rules_for_domain(site_id) else {
        return;
    };
    let verify = req_header.uri.path() == VERIFY_ENDPOINT
        && req_header.method == http::Method::POST;
    let country = lookup_country(client_ip).unwrap_or_default();
    if !verify {
        let is_challenge =
            response.status == http::StatusCode::SERVICE_UNAVAILABLE;
        agent.log_security_event(SecurityEvent {
            site_id: rules.site_id.to_string(),
            request_id: request_id.clone(),
            client_ip: client_ip.into(),
            method: req_header.method.as_str().into(),
            scheme: if ctx.conn.tls_version.is_some() {
                "https"
            } else {
                "http"
            }
            .into(),
            protocol: format!("{:?}", req_header.version),
            host: site_id.to_owned(),
            path: req_header.uri.path().into(),
            query_string: String::new(),
            rule_id: "cc_gate".into(),
            enforced_rule_id: "cc_gate".into(),
            rule_name: "CC protection".into(),
            event_type: "challenge".into(),
            action: if is_challenge { "challenge" } else { "block" }.into(),
            score: 0,
            details: "CC gate".into(),
            response_status: response.status.as_u16() as u32,
            user_agent: req_header
                .headers
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .into(),
            country_code: country.clone(),
            matched_tags: Vec::new(),
            user_identity: String::new(),
        });
        if PENDING_ACCESS.contains_key(&request_id) {
            emit_generated_access(Some(&agent), &request_id, response);
            return;
        }
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut user_agent = String::new();
    let mut referer = String::new();
    for (name, value) in req_header.headers.iter() {
        let Ok(v) = value.to_str() else {
            continue;
        };
        match name.as_str() {
            "user-agent" => user_agent = v.to_string(),
            "referer" => referer = v.to_string(),
            _ => {},
        }
        headers.push((name.as_str().to_string(), v.to_string()));
    }
    let scheme = if ctx.conn.tls_version.is_some() {
        "https"
    } else {
        "http"
    };
    let protocol = match req_header.version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };
    let pending = PendingAccess {
        site_id: rules.site_id.to_string(),
        client_ip: client_ip.to_string(),
        method: req_header.method.as_str().to_string(),
        scheme: scheme.to_string(),
        protocol: protocol.to_string(),
        host: get_host(req_header).unwrap_or_default(),
        path: req_header.uri.path().to_string(),
        query: req_header.uri.query().unwrap_or_default().to_string(),
        user_agent,
        referer,
        tls_version: ctx
            .conn
            .tls_version
            .clone()
            .unwrap_or_default()
            .to_string(),
        country_code: country,
        asn: client_ip
            .parse()
            .ok()
            .and_then(lookup_asn_addr)
            .unwrap_or(0),
        // Filled in by the OIDC plugin when a session names the caller; this
        // response is generated before that plugin runs.
        user_identity: String::new(),
        request_headers: cap_headers(
            headers
                .iter()
                .map(|(name, value)| (name.clone(), value.as_str())),
        ),
        request_body: None,
        request_body_size: 0,
        request_body_truncated: false,
        body_limit: log_body_limit(),
        body_charge: BodyCharge::new(&PENDING_BODIES),
        response: None,
        waf_triggered: false,
        // This entry is built for a response the plugin generated itself —
        // the request-phase exception evaluation never ran for it.
        path_bypasses_challenge: false,
        path_bypasses_rate_limit: false,
        start: Instant::now(),
    };
    let limit = pending.body_limit;
    emit_access(
        &agent,
        &request_id,
        pending,
        ResponseFacts::from_generated(response, limit),
    );
}

/// Header the WAF and every other edge defence stamps on a response they
/// generated, so a visitor (or the site owner reading a report) can tell a
/// PingWAF block from an upstream 403 that happens to carry the same status
/// code. Mirrors Cloudflare's `cf-mitigated`.
const MITIGATED_HEADER: &str = "x-pingwaf-mitigated";

/// Adds the mitigation marker to a response the WAF itself produced.
///
/// [`block_page`](crate::challenge::block_page) already stamps it; this is the
/// single choke point the WAF verdict paths go through, so a future response
/// builder cannot drop the marker (D26). The value is a fixed vocabulary word
/// — `block` or `challenge` — and never carries a rule id, rule name or any
/// other detail, so the header cannot leak what matched.
fn stamp_mitigated(
    mut response: HttpResponse,
    challenge: bool,
) -> HttpResponse {
    let value = if challenge { "challenge" } else { "block" };
    let header = (
        HeaderName::from_static(MITIGATED_HEADER),
        HeaderValue::from_static(value),
    );
    let headers = response.headers.get_or_insert_with(Vec::new);
    // Replace rather than append, so a marker set by the page builder cannot
    // end up duplicated on the wire.
    headers.retain(|(name, _)| name.as_str() != MITIGATED_HEADER);
    headers.push(header);
    response
}

/// Content types whose bodies are text-like and thus worth storing.
fn is_textual_content_type(value: &str) -> bool {
    let mime = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || matches!(
            mime.as_str(),
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-www-form-urlencoded"
        )
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
}

/// Whether the response body should be captured for the access log. Capture
/// is skipped when the outcome is knowable from the headers alone (HEAD,
/// bodyless statuses) or the bytes would not be replayable text (compressed
/// or binary payloads).
fn should_capture_response_body(
    method: &str,
    status: u16,
    response: &pingora::http::ResponseHeader,
) -> bool {
    if method == "HEAD" || status < 200 || status == 204 || status == 304 {
        return false;
    }
    if let Some(encoding) = response
        .headers
        .get("content-encoding")
        .and_then(|value| value.to_str().ok())
        && !encoding.is_empty()
        && !encoding.eq_ignore_ascii_case("identity")
    {
        return false;
    }
    if let Some(length) = response
        .headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        && length == 0
    {
        return false;
    }
    match response
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
    {
        Some(value) => is_textual_content_type(value),
        // Unknown payload: capture, best effort.
        None => true,
    }
}

/// The response's announced body size, used when the body itself was not
/// captured.
fn announced_body_size(response: &pingora::http::ResponseHeader) -> u64 {
    response
        .headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Body bytes kept per access log entry per direction, resolved from the
/// agent config; capped so a misconfiguration cannot bloat the log store.
fn log_body_limit() -> usize {
    PingWafAgent::instance()
        .map(|agent| agent.config.max_body_log_size.min(MAX_LOG_BODY_LIMIT))
        .unwrap_or(0)
}

/// Web Application Firewall plugin.
pub struct WafPlugin {
    plugin_step: PluginStep,
    /// Locally configured engine; shared and hot-reloadable.
    engine: Arc<RwLock<WafEngine>>,
    mode: WafMode,
    // TODO: parsed from config but not yet wired into WafEngine (detections/
    // ml_enabled/ml_threshold are currently ignored at runtime)
    #[allow(dead_code)]
    paranoia_level: u8,
    #[allow(dead_code)]
    anomaly_threshold: u32,
    #[allow(dead_code)]
    detections: Vec<String>,
    #[allow(dead_code)]
    ml_enabled: bool,
    #[allow(dead_code)]
    ml_threshold: f64,
    /// Inspect the full request body with the WAF engine. Off by default:
    /// scanning arbitrary bodies is expensive. Independent of this flag the
    /// first KiB of every body is captured for the access log.
    inspect_body: bool,
    max_body_size: usize,
    /// Guards used when a `Challenge` verdict has to mint a page for a site
    /// that carries no challenge configuration (standalone mode): this
    /// plugin's `pow_difficulty` as the base, the documented adaptive ceiling
    /// and per-IP issuance budget. A site that does carry settings uses those
    /// instead — see [`mint_challenge`].
    mint_fallback: ChallengeLimits,
    /// Max time a body may stay withheld from the upstream before the
    /// fail-open flush (`min(configured, 30s)`, default 30s).
    body_stage_timeout: Duration,
    /// What to do when the staging budget runs out. `balanced` (default)
    /// forwards the checked prefix and emits `body_prefix_only`; `strict`
    /// rejects instead of forwarding an uninspected tail.
    body_stage_policy: BodyStagePolicy,
    /// What to do when `Content-Encoding` cannot be undone. `inspect_wire`
    /// (default) scans the encoded bytes and marks the body uninspected;
    /// `reject` answers 415.
    encoded_body_policy: EncodedBodyPolicy,
    /// What to do when the scan surface was truncated (query/form/value/body
    /// cap or the inspection deadline). `monitor` (default) forwards and
    /// emits an event; `reject` answers 413. `body_stage_policy = strict`
    /// keeps its old "reject a truncated body" behaviour either way.
    truncated_body_policy: TruncatedBodyPolicy,
    hash_value: String,
    /// Per-domain engines built from agent rules, keyed by host.
    site_contexts: DashMap<String, CachedSite>,
    /// Shared compiled contexts keyed by site id. Alternates and wildcard
    /// matches map to the same `Arc<SiteContext>` instead of rebuilding the
    /// WAF engine/access policies for every hostname.
    site_contexts_by_id: DashMap<String, CachedSite>,
    /// Sweep gate for the `site_contexts` host cache (TTL + hard cap).
    context_sweep: HostCacheSweep,
    /// Separate sweep gate for the by-site id table, so a deleted site's
    /// compiled automaton cannot stay resident forever.
    site_context_sweep: HostCacheSweep,
    /// Rate limit counters of every site. Kept on the plugin so they survive
    /// per-site context rebuilds.
    rate_counters: RateCounters,
}

/// How a body whose staging budget ran out is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyStagePolicy {
    /// Inspect the prefix, forward the rest, emit an event (default).
    Balanced,
    /// Reject instead of forwarding an uninspected tail.
    Strict,
    /// Do not withhold bytes at all; the body is marked uninspected.
    Throughput,
}

impl BodyStagePolicy {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "" => Self::Balanced,
            "balanced" => Self::Balanced,
            "strict" | "fail_closed" | "fail-closed" => Self::Strict,
            "throughput" => Self::Throughput,
            // A typo used to select the most permissive tier silently. The
            // operator asked for something; give them the safe reading and
            // tell them the value was not understood.
            other => {
                warn!(
                    value = %other,
                    "unknown body_stage_policy; treating it as strict"
                );
                Self::Strict
            },
        }
    }
}

/// How a body with an encoding we cannot undo is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncodedBodyPolicy {
    /// Scan the wire bytes and mark the body uninspected (default).
    InspectWire,
    /// Reject with 415.
    Reject,
}

impl EncodedBodyPolicy {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "inspect_wire" | "inspect-wire" | "monitor" => {
                Self::InspectWire
            },
            "reject" | "fail_closed" | "fail-closed" => Self::Reject,
            other => {
                warn!(
                    value = %other,
                    "unknown encoded_body_policy; rejecting encoded bodies"
                );
                Self::Reject
            },
        }
    }
}

/// How a request whose scan surface was truncated is handled.
///
/// Truncation happens when a query/form/value/body cap (or the inspection
/// deadline) stopped the scan early. The bytes past the cap were not
/// inspected, so forwarding the request is exactly the "pad the payload past
/// the inspection surface" bypass; `reject` closes it with a `413`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TruncatedBodyPolicy {
    /// Forward it and emit `body_scan_truncated` / `body_scan_deadline`.
    Monitor,
    /// Reject with `413` instead of forwarding a partly-scanned request.
    Reject,
}

impl TruncatedBodyPolicy {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            // Unset keeps the documented default: forward, but emit an event.
            "" | "monitor" => Self::Monitor,
            "reject" | "fail_closed" | "fail-closed" => Self::Reject,
            // `strict` is the natural typo for a fail-closed policy and used
            // to select `monitor`, i.e. the opposite of what was asked.
            other => {
                warn!(
                    value = %other,
                    "unknown truncated_body_policy; rejecting truncated requests"
                );
                Self::Reject
            },
        }
    }
}

fn parse_mode(value: &str) -> WafMode {
    match value.to_lowercase().as_str() {
        "off" => WafMode::Off,
        "monitor" => WafMode::Monitor,
        "block" => WafMode::Block,
        // Fail close on a typo, but say so: a silently-blocking unknown
        // value looks like the site enforcing rules nobody configured.
        _ => {
            warn!(
                value = %value,
                "unknown waf plugin mode; enforcing as block"
            );
            WafMode::Block
        },
    }
}

fn action_str(action: &WafAction) -> &'static str {
    match action {
        WafAction::Pass => "pass",
        WafAction::Monitor => "monitor",
        WafAction::Block => "block",
        WafAction::Challenge => "challenge",
    }
}

/// Parses a site monitor list for attack categories; unknown names are
/// ignored with a warning so a stale control-plane value can never silently
/// re-enable enforcement of a category the operator turned off.
fn parse_monitor_categories(names: &[String]) -> CategorySet {
    let mut set = CategorySet::EMPTY;
    for name in names {
        match CategorySet::parse_name(name) {
            Some(category) => set = set.union(category),
            None => warn!(name = %name, "unknown monitor category; ignoring"),
        }
    }
    set
}

/// Parses a site monitor list for backend stacks. Starts from the empty set
/// (unlike [`StackSet::from_names`], which always includes GENERIC) because
/// language-agnostic detection must not be downgradable via stack switches.
fn parse_monitor_stacks(names: &[String]) -> StackSet {
    let mut set = StackSet::EMPTY;
    for name in names {
        match StackSet::parse_name(name) {
            Some(stack) => set = set.union(stack),
            None => warn!(name = %name, "unknown monitor stack; ignoring"),
        }
    }
    set
}

/// Parses a per-rule managed monitor list; unknown ids are ignored with a
/// warning (the rule may have been removed from the engine since the setting
/// was written).
fn parse_monitor_managed_rules(names: &[String]) -> HashSet<String> {
    let known = pingwaf_waf::MANAGED_RULE_IDS
        .iter()
        .copied()
        .collect::<HashSet<&str>>();
    names
        .iter()
        .filter(|id| {
            let keep = known.contains(id.as_str());
            if !keep {
                warn!(id = %id, "unknown managed rule id; ignoring");
            }
            keep
        })
        .cloned()
        .collect()
}

/// Build the immutable named-IP-group lookup for one site configuration.
fn site_ip_group_map(
    site_rules: &CacheSiteRules,
) -> HashMap<String, Vec<String>> {
    site_rules
        .ip_groups
        .iter()
        .map(|group| (group.group_key.clone(), group.ip_ranges.clone()))
        .collect()
}

/// Build a [`WafEngine`] from control-plane site WAF config.
fn build_site_engine(
    cfg: &CacheWafConfig,
    ip_groups: &HashMap<String, Vec<String>>,
) -> WafEngine {
    let mode = match cfg.mode {
        CacheWafMode::Off => WafMode::Off,
        CacheWafMode::Monitor => WafMode::Monitor,
        CacheWafMode::Block => WafMode::Block,
    };
    // Per-rule modes:
    // - `off`: the rule is fully disabled — it is NOT compiled, evaluated,
    //   scored, or logged at all.
    // - `monitor`: the rule is evaluated and feeds the score/event log, but
    //   never carries its action (downgraded, no enforcement).
    // - `block`: the rule is evaluated and enforced.
    // The site-level engine mode stays the master switch on top of this.
    // A legacy `allow + off` row is kept as an allow rule: `off` used to make
    // the whitelist disappear and later block rules match again. The API now
    // rejects the pair and migration 000096 backfills it, but old agent
    // snapshots and restored backups can still contain it.
    let effective_mode = |r: &CacheWafRule| {
        if r.action == CacheWafAction::Allow && r.mode == CacheWafMode::Off {
            CacheWafMode::Monitor
        } else {
            r.mode
        }
    };
    let mut rule_exceptions: HashMap<String, Vec<Expression>> = HashMap::new();
    for exception in &cfg.rule_exceptions {
        match parse_expression(&exception.expression).and_then(|mut expr| {
            expr.resolve_ip_groups(ip_groups)?;
            Ok(expr)
        }) {
            Ok(expr) => rule_exceptions
                .entry(exception.target_rule_id.clone())
                .or_default()
                .push(expr),
            Err(err) => {
                warn!(target = %exception.target_rule_id, %err, "WAF rule exception could not be compiled")
            },
        }
    }
    let monitor_custom_rules: std::collections::HashSet<String> = cfg
        .custom_rules
        .iter()
        // Only monitor rules participate in the event/score stream.
        .filter(|r| r.enabled && effective_mode(r) == CacheWafMode::Monitor)
        .map(|r| r.id.to_string())
        .collect();
    // Active rules: enabled and not off. Off rules must not be compiled or
    // evaluated (R-01); `enabled = false` rules are likewise skipped.
    let rules: Vec<CompiledRule> = cfg
        .custom_rules
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| {
            if effective_mode(r) == CacheWafMode::Off {
                return None;
            }
            let action = match r.action {
                CacheWafAction::Block => RuleAction::Block,
                CacheWafAction::Log => RuleAction::Log,
                CacheWafAction::Challenge => RuleAction::Challenge,
                CacheWafAction::JsChallenge => RuleAction::JsChallenge,
                CacheWafAction::Allow => RuleAction::Allow,
                // Not a custom-rule action; the control plane never sends
                // one, so the rule is dropped instead of guessed at.
                CacheWafAction::BasicAuth => {
                    warn!(
                        rule = %r.id,
                        "custom rule carries a non-rule action; rule skipped"
                    );
                    return None;
                },
            };
            match CompiledRule::compile_with_ip_groups(
                Arc::clone(&r.id),
                Arc::clone(&r.name),
                &r.expression,
                action,
                r.severity as u8,
                r.tags.clone(),
                ip_groups,
            ) {
                Ok(rule) => Some(rule),
                Err(err) => {
                    // Dropping a rule silently means the console shows it in
                    // force while nothing matches: say so, loudly and once per
                    // rebuild.
                    warn!(
                        rule_id = %r.id,
                        error = %err,
                        "custom WAF rule skipped: the expression could not be compiled"
                    );
                    None
                },
            }
        })
        .collect();

    let engine_config = WafEngineConfig {
        mode,
        // Advanced mode turns on the strict rule set; a site without the
        // switch keeps the default level.
        level: if cfg.advanced_mode {
            WafLevel::Strict
        } else {
            WafLevel::default()
        },
        stacks: StackSet::default(),
        monitor_categories: parse_monitor_categories(&cfg.monitor_categories),
        monitor_stacks: parse_monitor_stacks(&cfg.monitor_stacks),
        monitor_managed_rules: parse_monitor_managed_rules(
            &cfg.monitor_managed_rules,
        ),
        // `mode = off` / disabled built-in rules arrive as overrides: the
        // engine drops them before compilation (no evaluation, no events).
        disabled_managed_rules: cfg
            .managed_overrides
            .iter()
            .filter(|o| !o.enabled && !o.rule_id.is_empty())
            .map(|o| o.rule_id.clone())
            .collect(),
        monitor_custom_rules,
        rule_exceptions,
        threshold: if cfg.anomaly_threshold > 0 {
            cfg.anomaly_threshold
        } else {
            40
        },
        paranoia_level: (cfg.paranoia_level as u8).clamp(1, 4),
        max_decode_layers: 3,
        rules,
        enable_managed_rules: true,
        fast_path_block_on_critical: true,
        inspection_deadline: pingwaf_waf::engine::DEFAULT_INSPECTION_DEADLINE,
    };
    WafEngine::new(&engine_config)
}

impl WafPlugin {
    /// Create a new plugin from configuration.
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(params = params.to_string(), "new waf plugin");
        // Do not force the embedded GeoIP database here: sites without geo
        // rules would pay its parse and resident memory for nothing. The
        // `LazyLock` still initialises on the first geo lookup, and the
        // request path only takes that cost when a geo rule actually runs.
        Self::try_from(params)
    }

    /// Return the one compiled context for a site id, rebuilding only when
    /// the control-plane fingerprint changes. Host aliases then share the
    /// engine and access policies instead of each compiling a copy.
    fn context_for_site(
        &self,
        site_rules: &Arc<CacheSiteRules>,
    ) -> Arc<SiteContext> {
        let now = crate::host_cache::unix_now();
        match self
            .site_contexts_by_id
            .entry(site_rules.site_id.to_string())
        {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if Arc::ptr_eq(&entry.get().rules, site_rules) {
                    touch(&entry.get().last_used, now);
                    Arc::clone(&entry.get().context)
                } else {
                    let context = Arc::new(SiteContext::build(site_rules));
                    entry.insert(CachedSite {
                        rules: Arc::clone(site_rules),
                        context: Arc::clone(&context),
                        last_used: AtomicU64::new(now),
                    });
                    context
                }
            },
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let context = Arc::new(SiteContext::build(site_rules));
                entry.insert(CachedSite {
                    rules: Arc::clone(site_rules),
                    context: Arc::clone(&context),
                    last_used: AtomicU64::new(now),
                });
                context
            },
        }
    }

    /// Resolve the site data for `host`, consulting the agent rule cache when
    /// available and caching compiled contexts per domain.
    fn resolve_site(&self, host: &str) -> ResolvedSite {
        let Some(agent) = PingWafAgent::instance() else {
            // Standalone mode has no control plane to lose: the locally
            // configured engine always serves.
            return ResolvedSite {
                choice: EngineChoice::Base,
                site_id: host.to_string(),
                context: None,
            };
        };
        let fallback = |host: String| {
            // Without synced rules the request would be proxied by the base
            // engine alone. An edge that must fail closed refuses instead;
            // the decision is the site's own failover policy when the
            // registry knows the domain, else the control-plane-wide
            // default from the last sync, else the agent's local
            // `--fail-open` setting. A connected agent always keeps
            // serving, whatever the policies say.
            let choice =
                if agent.is_connected() || agent.effective_fail_open(&host) {
                    EngineChoice::Base
                } else {
                    EngineChoice::FailClosed
                };
            // The host no longer resolves in the cache (deleted or renamed
            // site): drop any compiled context so the per-domain cache
            // cannot grow without bound across config churn.
            self.site_contexts.remove(&host);
            ResolvedSite {
                choice,
                site_id: host,
                context: None,
            }
        };
        if host.is_empty() {
            return fallback(String::new());
        }
        let now = crate::host_cache::unix_now();
        self.context_sweep
            .prune(&self.site_contexts, now, |cached| {
                cached.last_used.load(std::sync::atomic::Ordering::Relaxed)
            });
        self.site_context_sweep.prune(
            &self.site_contexts_by_id,
            now,
            |cached| {
                cached.last_used.load(std::sync::atomic::Ordering::Relaxed)
            },
        );
        let Some(site_rules) = agent.get_rules_for_domain(host) else {
            return fallback(host.to_string());
        };

        // Build under the shard entry lock (single-flight): concurrent first
        // requests for the same host used to each compile a full SiteContext
        // (including the Aho-Corasick automaton) and then overwrite each
        // other — wasteful at exactly the moment the cache is cold
        // (2026-10-18 audit). Compiling inside the entry serialises those
        // callers on this shard for the duration of one build.
        let context = match self.site_contexts.entry(host.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if Arc::ptr_eq(&entry.get().rules, &site_rules) {
                    touch(&entry.get().last_used, now);
                    Arc::clone(&entry.get().context)
                } else {
                    let context = self.context_for_site(&site_rules);
                    entry.insert(CachedSite {
                        rules: Arc::clone(&site_rules),
                        context: Arc::clone(&context),
                        last_used: std::sync::atomic::AtomicU64::new(now),
                    });
                    context
                }
            },
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let context = self.context_for_site(&site_rules);
                entry.insert(CachedSite {
                    rules: Arc::clone(&site_rules),
                    context: Arc::clone(&context),
                    last_used: std::sync::atomic::AtomicU64::new(now),
                });
                context
            },
        };

        let choice = context.choice(&site_rules);
        ResolvedSite {
            choice,
            site_id: site_rules.site_id.to_string(),
            context: Some(context),
        }
    }

    /// Which protection produced an engine-verdict event. Managed rules keep
    /// their own type so the dashboard can deep-link the built-in catalogue;
    /// every other engine hit is a site (custom) rule.
    fn engine_event_type(verdict: &WafVerdict) -> &'static str {
        match verdict.matched_rules.first() {
            Some(id) if id.starts_with("PINGWAF-") => "managed",
            _ => "waf",
        }
    }

    /// Event type for a body that was not fully inspected.
    ///
    /// A clean verdict still carries the inspection marker in `details`;
    /// without this event the operator could not tell a fully inspected body
    /// from one that was decoded only in part.
    fn body_inspection_event(verdict: &WafVerdict) -> Option<&'static str> {
        if verdict.details.contains("body=uninspected") {
            Some("body_encoded_uninspected")
        } else if verdict.details.contains("request=truncated") {
            // Query/form/value/body caps: the request fell out of the scan
            // surface. Never let that read as a clean pass.
            Some("body_scan_truncated")
        } else if verdict.details.contains("request=deadline") {
            // The soft inspection deadline stopped deep detection early.
            Some("body_scan_deadline")
        } else if verdict.details.contains("body=prefix") {
            Some("body_expanded_cap")
        } else {
            None
        }
    }

    /// Record threshold detection without counting the request twice
    /// or claiming that the triggering response was mitigated.
    fn log_response_rate_event(
        pending: &PendingResponseRates,
        rule: &PendingResponseRate,
        status: u16,
        user_identity: &str,
    ) {
        let Some(agent) = PingWafAgent::instance() else {
            return;
        };

        mark_waf_triggered(&pending.request_id);

        agent.log_security_event(SecurityEvent {
            site_id: pending.site_id.clone(),
            request_id: pending.request_id.clone(),
            client_ip: pending.client_ip.clone(),
            method: pending.method.clone(),
            scheme: pending.scheme.clone(),
            protocol: pending.protocol.clone(),
            host: pending.host.clone(),
            path: pending.path.clone(),
            query_string: pending.query.clone(),
            rule_id: rule.rule_id.clone(),
            enforced_rule_id: String::new(),
            rule_name: rule.rule_name.clone(),
            event_type: "rate_limit".to_string(),
            action: action_str(&WafAction::Monitor).to_string(),
            score: 0,
            details: format!(
                "response rate limit threshold exceeded;                  HTTP status={}; count={}; threshold={};                  period={}s; configured_action={:?};                  mitigation_timeout={}s",
                status,
                rule.threshold.saturating_add(1),
                rule.threshold,
                rule.period_secs,
                rule.action,
                rule.mitigation_secs,
            ),
            response_status: status.into(),
            user_agent: pending.user_agent.clone(),
            country_code: pending.country_code.clone(),
            matched_tags: vec![rule.rule_id.clone()],
            user_identity: user_identity.to_string(),
        });
    }

    /// Ship a security event to the control plane (best effort, non-blocking).
    fn log_event(
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        verdict: &WafVerdict,
        rule_name: &str,
        event_type: &str,
    ) {
        let Some(agent) = PingWafAgent::instance() else {
            return;
        };
        // The request produced a security event: its access entry must
        // survive the static-asset filter even if the path looks static.
        mark_waf_triggered(request_id);
        let blocked =
            matches!(verdict.action, WafAction::Block | WafAction::Challenge);
        agent.record_request(blocked);
        let user_agent = request_data
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let response_status = match verdict.action {
            WafAction::Block
                if verdict.enforced_rule_id.as_deref().is_some_and(|id| {
                    id == "adaptive_cc" || id.starts_with("url_cc:")
                }) =>
            {
                429
            },
            WafAction::Block => 403,
            WafAction::Challenge => 503,
            _ => 0,
        };
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: verdict.matched_rules.first().cloned().unwrap_or_default(),
            enforced_rule_id: verdict
                .enforced_rule_id
                .clone()
                .unwrap_or_default(),
            rule_name: rule_name.to_string(),
            event_type: event_type.to_string(),
            action: action_str(&verdict.action).to_string(),
            score: verdict.score as u32,
            details: verdict.details.clone(),
            response_status,
            user_agent,
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: verdict.matched_rules.clone(),
            // The WAF runs before the OIDC plugin, so no session has
            // named the caller yet: an event raised here is anonymous by
            // construction. The access log, written on the response, is
            // where the identity appears.
            user_identity: String::new(),
        });
    }

    /// Records a hit of a path exception that skipped protection layers.
    /// Written directly rather than through the verdict pipeline: nothing
    /// was detected or enforced — an operator-configured bypass is being
    /// applied. `action = "log"` keeps the event out of the block/challenge
    /// accounting on the server (`waf_action = log`, score NULL) while
    /// still landing in `security_events`.
    fn log_path_bypass(
        agent: &PingWafAgent,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        bypass: &PathBypass,
    ) {
        // The request produced a security event: its access entry must
        // survive the static-asset filter even if the path looks static.
        mark_waf_triggered(request_id);
        agent.record_request(false);
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: bypass.id.clone(),
            enforced_rule_id: String::new(),
            rule_name: bypass.name.clone(),
            event_type: "path_bypass".to_string(),
            action: "log".to_string(),
            score: 0,
            details: format!("bypassed: {}", bypass.layers.describe()),
            response_status: 0,
            user_agent: request_data
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: Vec::new(),
            user_identity: String::new(),
        });
    }

    /// Records an access restriction (IP/geo rule, bot or rate limit) that
    /// observation mode refused to enforce. The security event is written as a
    /// `monitor` verdict — nothing was actually blocked or challenged — while
    /// the server log names what enforcement would have done.
    #[allow(clippy::too_many_arguments)]
    fn log_observed(
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        would_have: WafAction,
        rule_id: &str,
        detail: &str,
        rule_name: &str,
        event_type: &str,
    ) {
        tracing::info!(
            site_id,
            request_id,
            rule = rule_id,
            would_have = ?would_have,
            "[observation] detection recorded without enforcing"
        );
        let verdict = WafVerdict {
            action: WafAction::Monitor,
            score: 0,
            matched_rules: (!rule_id.is_empty())
                .then(|| rule_id.to_string())
                .into_iter()
                .collect(),
            enforced_rule_id: None,
            details: detail.to_string(),
            breakdown: ScoreBreakdown::clean(),
        };
        Self::log_event(
            site_id,
            request_id,
            host,
            request_data,
            &verdict,
            rule_name,
            event_type,
        );
    }

    /// Records a refusal served because the client IP sits under an active
    /// dynamic ban (L3-002). Written directly rather than through the
    /// verdict pipeline: no detection ran — an existing decision is being
    /// enforced. The detail names the ban reason and when the ban lifts.
    fn log_ip_ban_event(
        agent: &PingWafAgent,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        reason: &str,
    ) {
        agent.record_request(true);
        let unblocks_at =
            match agent.blocked_expires_at(site_id, &request_data.client_ip) {
                Some(Some(at)) => format!("; unblocks_at={}", at.to_rfc3339()),
                Some(None) => "; unblocks_at=never (permanent)".to_string(),
                None => String::new(),
            };
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: "ip_ban".to_string(),
            enforced_rule_id: String::new(),
            rule_name: "Dynamic IP ban".to_string(),
            event_type: "defense".to_string(),
            action: "block".to_string(),
            score: 0,
            details: format!("ip banned: {reason}{unblocks_at}"),
            response_status: 403,
            user_agent: request_data
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: Vec::new(),
            // The WAF runs before the OIDC plugin, so no session has
            // named the caller yet: an event raised here is anonymous by
            // construction. The access log, written on the response, is
            // where the identity appears.
            user_identity: String::new(),
        });
    }

    /// Reports a fail-closed refusal. No rule produced this decision — the
    /// edge simply cannot protect the site without its control plane — so
    /// the event is written directly instead of through the verdict
    /// pipeline.
    fn log_fail_closed(
        agent: &PingWafAgent,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
    ) {
        agent.record_request(true);
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: String::new(),
            enforced_rule_id: String::new(),
            rule_name: String::new(),
            event_type: "fail_closed".to_string(),
            action: "block".to_string(),
            score: 0,
            details: "control plane unreachable and fail_open is disabled"
                .to_string(),
            response_status: 503,
            user_agent: request_data
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: Vec::new(),
            // The WAF runs before the OIDC plugin, so no session has
            // named the caller yet: an event raised here is anonymous by
            // construction. The access log, written on the response, is
            // where the identity appears.
            user_identity: String::new(),
        });
    }

    /// Answers a request stopped by an access restriction: security event,
    /// access log with the real status, then the block page or the challenge.
    #[allow(clippy::too_many_arguments)]
    fn deny_request(
        agent: Option<&Arc<PingWafAgent>>,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        denial: &Denial,
        original_url: &str,
        mint_fallback: ChallengeLimits,
        skip_challenge: bool,
        event_type: &str,
    ) -> RequestPluginResult {
        let verdict = WafVerdict {
            action: if denial.challenge {
                WafAction::Challenge
            } else {
                WafAction::Block
            },
            score: 0,
            matched_rules: vec![denial.rule_id.clone()],
            enforced_rule_id: Some(denial.rule_id.clone()),
            details: denial.detail.clone(),
            breakdown: ScoreBreakdown::clean(),
        };
        Self::log_event(
            site_id,
            request_id,
            host,
            request_data,
            &verdict,
            &denial.rule_name,
            event_type,
        );
        if denial.challenge && skip_challenge {
            // The path exception exempts this path from challenges. The
            // security event above still records what would have happened;
            // the visitor simply continues to the origin.
            if let Some(agent) = agent {
                agent.record_request(false);
            }
            return RequestPluginResult::Continue;
        }
        let (response, challenged) = if denial.challenge {
            // A client holding a valid clearance for this site already
            // solved its challenge: re-issuing it would loop forever, so
            // let it pass.
            // Bind the clearance to the host the challenge plugin also uses
            // as its subject. The two plugins share one cookie name, so a
            // UUID-vs-host mismatch makes each reject the other's cookie and
            // re-challenge forever.
            if clearance_valid(clearance_cookie(&request_data.headers), host) {
                return RequestPluginResult::Continue;
            }
            let outcome = mint_challenge(MintRequest {
                request_id,
                original_url,
                site_id: host,
                client_ip: &request_data.client_ip,
                user_agent: request_user_agent(&request_data.headers),
                // The WAF keeps no per-IP request window, so this mint
                // carries failure pressure only.
                request_rate: 0,
                kind: ChallengeKind::Js,
                fallback: mint_fallback,
                fallback_rate_threshold: u32::MAX,
            });
            let challenged = outcome.is_challenge();
            (outcome.into_response(), challenged)
        } else {
            (block_page(request_id, &verdict.details), false)
        };
        let response = stamp_mitigated(response, challenged);
        emit_generated_access(agent, request_id, &response);
        RequestPluginResult::Respond(response)
    }

    /// Runs the detection engine for an assembled request and maps the
    /// verdict onto proxy behaviour. Shared by the request phase (headers
    /// only — the body has not arrived yet) and the request-body filter
    /// (complete body, or the staged prefix of an over-cap body).
    ///
    /// `defer_events`: the body phase will re-run this verdict on the
    /// complete body and ship the final security event and request count
    /// there, so the request-phase pass must not log or count — otherwise
    /// one request produces two events and two counts (P0-8).
    /// `defer_block`: the site has an `allow` rule that reads the request
    /// body, so a header-phase Block verdict is not final — the body may
    /// still flip the request to Pass. The request continues and the staged
    /// body decides (P0-9).
    #[allow(clippy::too_many_arguments)]
    fn enforce_verdict(
        &self,
        agent: Option<&Arc<PingWafAgent>>,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        choice: &EngineChoice,
        context: Option<&Arc<SiteContext>>,
        observe: bool,
        skip_challenge: bool,
        defer_events: bool,
        defer_block: bool,
    ) -> VerdictOutcome {
        match choice {
            EngineChoice::Disabled => {
                if let Some(agent) = agent
                    && !defer_events
                {
                    agent.record_request(false);
                }
                return VerdictOutcome::Continue;
            },
            EngineChoice::Base if self.mode == WafMode::Off => {
                if let Some(agent) = agent
                    && !defer_events
                {
                    agent.record_request(false);
                }
                return VerdictOutcome::Skipped;
            },
            _ => {},
        }
        let mut verdict = match choice {
            EngineChoice::Site(engine) => {
                // Apply CRS once, with the final body. The compiled instance
                // is shared across all sites and swapped outside the hot path.
                let crs = context
                    .and_then(|s| s.crs_enforce)
                    .filter(|_| !defer_events)
                    .and_then(|enforce| {
                        Some((agent?.rule_cache.assets.crs()?, enforce))
                    });
                engine.inspect_with_crs(
                    request_data,
                    crs.as_ref().map(|(c, enforce)| (c.as_ref(), *enforce)),
                )
            },
            EngineChoice::Base => {
                let guard =
                    self.engine.read().unwrap_or_else(|e| e.into_inner());
                guard.inspect(request_data)
            },
            EngineChoice::Disabled | EngineChoice::FailClosed => {
                unreachable!("handled above")
            },
        };

        // An encoding we cannot undo means the body was never really
        // inspected. `reject` turns that into a 415 instead of a clean pass.
        if self.encoded_body_policy == EncodedBodyPolicy::Reject
            && verdict.details.contains("body=uninspected")
        {
            // 415 is terminal: the body stage will not run to do the deferred
            // count, so count here even when the caller deferred events.
            if let Some(agent) = agent {
                agent.record_request(false);
            }
            return VerdictOutcome::Respond(
                HttpResponse::builder(http::StatusCode::UNSUPPORTED_MEDIA_TYPE)
                    .no_store()
                    .finish(),
            );
        }

        // `body_stage_policy = strict` promises an uninspected tail is
        // rejected instead of forwarded. The normalization caps are the same
        // shape: a request whose query/form/value was cut short is exactly
        // "padded past the inspection surface", which the 2026-11-13 audit
        // turned into a stable bypass. Strict sites reject it instead of
        // passing it silently.
        let scan_incomplete = verdict.details.contains("request=truncated")
            || verdict.details.contains("request=deadline");
        // Every verdict except Block passes the request on: Pass forwards it
        // and Monitor forwards it after logging. Both are exactly the shape a
        // truncation policy exists to stop, so the gate must not ask for
        // `Pass` alone — a truncated request almost always scores a weak
        // Monitor hit, and the 413 never fired (2026-11-19 review, DR32-03).
        // A Block verdict keeps its own path: the block page and its event
        // say more than a 413.
        // Observation mode records and forwards, always: its block/challenge
        // verdicts are already demoted to monitor, so rejecting here would
        // reintroduce blocking under the one mode that promises none
        // (review of 0.32.33, H2). `observe` is the *site's* flag — the same
        // signal the demotion above uses — not the plugin's global mode: a
        // site can be in observation while the plugin default stays `block`.
        if scan_incomplete
            && truncated_request_rejects(
                self.truncated_body_policy,
                self.body_stage_policy,
                verdict.action == WafAction::Block,
                observe,
            )
        {
            if !defer_events {
                Self::log_event(
                    site_id,
                    request_id,
                    host,
                    request_data,
                    &verdict,
                    "body_inspection",
                    "body_scan_truncated",
                );
            }
            if let Some(agent) = agent {
                agent.record_request(false);
            }
            return VerdictOutcome::Respond(
                HttpResponse::builder(http::StatusCode::PAYLOAD_TOO_LARGE)
                    .no_store()
                    .finish(),
            );
        }

        // Custom rule ids carry no name of their own; the site context maps
        // the one that fired back to its configured name.
        let rule_name_of = |verdict: &WafVerdict| -> String {
            // Prefer the rule that actually enforced the verdict: the control
            // plane keys `rule_id` on it (L3-006), and taking the name from
            // `matched_rules.first()` made id and name disagree whenever a
            // detection signature fired before the enforcing rule.
            let Some(id) = verdict
                .enforced_rule_id
                .as_ref()
                .or_else(|| verdict.matched_rules.first())
            else {
                return String::new();
            };
            if id.starts_with("OWASP-CRS-") {
                return id.clone();
            }
            context
                .and_then(|context| context.rule_name(id))
                .unwrap_or_default()
        };

        if verdict.action == WafAction::Pass {
            if !defer_events {
                if let Some(event_type) = Self::body_inspection_event(&verdict)
                {
                    Self::log_event(
                        site_id,
                        request_id,
                        host,
                        request_data,
                        &verdict,
                        "body_inspection",
                        event_type,
                    );
                }
                if let Some(agent) = agent {
                    agent.record_request(false);
                }
            }
            return VerdictOutcome::Continue;
        }

        // Monitor: log the event but let the request through.
        if verdict.action == WafAction::Monitor {
            let rule_name = rule_name_of(&verdict);
            if !defer_events {
                Self::log_event(
                    site_id,
                    request_id,
                    host,
                    request_data,
                    &verdict,
                    &rule_name,
                    Self::engine_event_type(&verdict),
                );
            }
            return VerdictOutcome::Continue;
        }

        // Observation mode: a Block/Challenge verdict is recorded as a
        // monitor event — nothing was actually blocked — and the request
        // proceeds.
        if observe {
            let rule_name = rule_name_of(&verdict);
            tracing::info!(
                site_id = %site_id,
                request_id = %request_id,
                path = %request_data.path,
                would_have = ?verdict.action,
                score = verdict.score,
                "[observation] WAF verdict recorded without enforcing"
            );
            let observed = WafVerdict {
                action: WafAction::Monitor,
                enforced_rule_id: None,
                ..verdict.clone()
            };
            if !defer_events {
                Self::log_event(
                    site_id,
                    request_id,
                    host,
                    request_data,
                    &observed,
                    &rule_name,
                    Self::engine_event_type(&observed),
                );
            }
            return VerdictOutcome::Continue;
        }

        // Block / Challenge: log the security event, then emit the access
        // entry with the real status — a Respond result never reaches
        // handle_response, so this is the only chance to log it.
        //
        // A body-based `allow` rule is the one exception (P0-9): its
        // whitelist exemption reads `http.request.body`, which the request
        // phase has not seen. Blocking here would answer with a 403 before
        // the body phase could re-run the verdict and flip it to Pass, so
        // the block is deferred: the request continues, the body is staged,
        // and the body phase delivers the final verdict.
        if defer_block {
            return VerdictOutcome::Deferred;
        }
        let rule_name = rule_name_of(&verdict);
        let blocked_response = (verdict.action == WafAction::Block)
            .then(|| block_page(request_id, &verdict.details));
        if blocked_response.is_some()
            && let Some(agent) = agent
        {
            let reason = if rule_name.is_empty() {
                verdict
                    .enforced_rule_id
                    .as_deref()
                    .or_else(|| {
                        verdict.matched_rules.first().map(String::as_str)
                    })
                    .unwrap_or("WAF block verdict")
            } else {
                &rule_name
            };
            if let Some(detail) = agent.rule_cache.record_waf_block(
                site_id,
                &request_data.client_ip,
                reason,
            ) {
                verdict.details.push_str("; auto_ban_created=true ");
                verdict.details.push_str(&detail);
            }
        }
        Self::log_event(
            site_id,
            request_id,
            host,
            request_data,
            &verdict,
            &rule_name,
            Self::engine_event_type(&verdict),
        );
        let (response, challenged) = if let Some(response) = blocked_response {
            (response, false)
        } else {
            if skip_challenge {
                // The path exception exempts this request from challenges.
                // The security event above still records the verdict, but the
                // visitor continues to the origin.
                if let Some(agent) = agent {
                    agent.record_request(false);
                }
                return VerdictOutcome::Continue;
            }
            // Challenge verdict. A client that already holds a valid
            // clearance for this site solved its challenge before: issuing
            // the same challenge again would loop forever, so let it
            // through.
            if clearance_valid(clearance_cookie(&request_data.headers), host) {
                if let Some(agent) = agent {
                    agent.record_request(false);
                }
                return VerdictOutcome::Continue;
            }
            // Challenge verdict — delegate to the challenge subsystem through
            // the same guarded mint the CC gate uses, so the site's
            // difficulty and per-IP issuance budget apply here too.
            let original_url = if request_data.query.is_empty() {
                request_data.path.clone()
            } else {
                format!("{}?{}", request_data.path, request_data.query)
            };
            let outcome = mint_challenge(MintRequest {
                request_id,
                original_url: &original_url,
                site_id: host,
                client_ip: &request_data.client_ip,
                user_agent: request_user_agent(&request_data.headers),
                request_rate: 0,
                kind: ChallengeKind::Js,
                fallback: self.mint_fallback,
                fallback_rate_threshold: u32::MAX,
            });
            let challenged = outcome.is_challenge();
            (outcome.into_response(), challenged)
        };
        // D26: an upstream 403 and a WAF block share the status code; the
        // marker is what makes the origin of the response unambiguous.
        let response = stamp_mitigated(response, challenged);
        // The access entry is emitted here, before `handle_request` gets the
        // Respond outcome: fill the request facts first.
        backfill_pending_facts(request_id, request_data);
        emit_generated_access(agent, request_id, &response);
        VerdictOutcome::Respond(response)
    }
}

impl TryFrom<&PluginConf> for WafPlugin {
    type Error = Error;

    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let category = PluginCategory::Waf.to_string();

        let mode = parse_mode(&get_str_conf(value, "mode"));
        let advanced_mode = get_bool_conf(value, "advanced_mode");
        let level = if advanced_mode {
            WafLevel::Strict
        } else {
            WafLevel::parse(&get_str_conf(value, "level")).unwrap_or_default()
        };
        let stack_names = get_str_slice_conf(value, "stacks");
        let stacks = if stack_names.is_empty() {
            StackSet::default()
        } else {
            StackSet::from_names(stack_names.iter().map(String::as_str))
        };
        let paranoia_level =
            (get_int_conf_or_default(value, "paranoia_level", 2) as u8)
                .clamp(1, 4);
        let threshold = get_int_conf_or_default(value, "anomaly_threshold", 40);
        let anomaly_threshold = if threshold > 0 {
            threshold.min(10_000) as u32
        } else {
            40
        };
        let detections = get_str_slice_conf(value, "detections");
        let monitor_categories = parse_monitor_categories(&get_str_slice_conf(
            value,
            "monitor_categories",
        ));
        let monitor_stacks =
            parse_monitor_stacks(&get_str_slice_conf(value, "monitor_stacks"));
        let monitor_managed_rules = parse_monitor_managed_rules(
            &get_str_slice_conf(value, "monitor_managed_rules"),
        );
        let ml_enabled = get_bool_conf(value, "ml_enabled");
        let ml_threshold = value
            .get("ml_threshold")
            .and_then(|v| v.as_float())
            .unwrap_or(0.5);
        let inspect_body =
            advanced_mode || get_bool_conf(value, "inspect_body");
        // `get_int_conf_or_default` is i64: a negative value cast to usize
        // would otherwise become ~1.8e19 and disable the staging cap.
        let max_body_size =
            get_int_conf_or_default(value, "max_body_size", 64 * 1024)
                .clamp(1, 8 * 1024 * 1024) as usize;
        let pow_difficulty =
            get_int_conf_or_default(value, "pow_difficulty", 20) as u32;
        // A rule/access/rate-limit challenge is minted through the same
        // guarded path as the CC gate; these are the fallbacks for a site
        // without challenge settings (standalone mode). `pow_max_difficulty`
        // defaults to the documented adaptive ceiling, so pinning the
        // difficulty means setting it equal to `pow_difficulty`.
        let mint_fallback = ChallengeLimits::standalone(
            pow_difficulty,
            get_int_conf_or_default(
                value,
                "pow_max_difficulty",
                i64::from(pingwaf_challenge::DEFAULT_MAX_DIFFICULTY),
            )
            .clamp(0, i64::from(u32::MAX)) as u32,
            get_int_conf_or_default(
                value,
                "pow_issue_limit_per_min",
                i64::from(DEFAULT_ISSUE_LIMIT_PER_MIN),
            )
            .clamp(0, i64::from(u32::MAX)) as u32,
            DEFAULT_VERIFY_LIMIT_PER_MIN,
        );
        // Mirrors the site's `downstream_read_timeout`: withheld bodies are
        // released once the client stops making progress. Hard-capped at
        // 30s; unset means 30s.
        let body_stage_policy =
            BodyStagePolicy::parse(&get_str_conf(value, "body_stage_policy"));
        let encoded_body_policy = EncodedBodyPolicy::parse(&get_str_conf(
            value,
            "encoded_body_policy",
        ));
        let truncated_body_policy = TruncatedBodyPolicy::parse(&get_str_conf(
            value,
            "truncated_body_policy",
        ));
        let body_stage_timeout =
            stage_deadline_timeout(Some(Duration::from_secs(
                get_int_conf_or_default(
                    value,
                    "body_stage_timeout_secs",
                    DEFERRED_BODY_MAX_STAGE_SECS as i64,
                )
                .clamp(0, DEFERRED_BODY_MAX_STAGE_SECS as i64)
                    as u64,
            )));

        let plugin_step = match super::get_step_conf_in(
            value,
            "waf",
            PluginStep::EarlyRequest,
            &[PluginStep::EarlyRequest, PluginStep::Request],
        ) {
            Ok(step) => step,
            Err(e) => {
                return Err(Error::Invalid {
                    category,
                    message: e.to_string(),
                });
            },
        };

        let engine_config = WafEngineConfig {
            mode,
            level,
            stacks,
            monitor_categories,
            monitor_stacks,
            monitor_managed_rules,
            disabled_managed_rules: Default::default(),
            // Standalone mode has no custom rules to downgrade.
            monitor_custom_rules: Default::default(),
            rule_exceptions: Default::default(),
            threshold: anomaly_threshold,
            paranoia_level,
            max_decode_layers: 3,
            rules: Vec::new(),
            enable_managed_rules: true,
            fast_path_block_on_critical: true,
            inspection_deadline:
                pingwaf_waf::engine::DEFAULT_INSPECTION_DEADLINE,
        };

        Ok(Self {
            plugin_step,
            engine: Arc::new(RwLock::new(WafEngine::new(&engine_config))),
            mode,
            paranoia_level,
            anomaly_threshold,
            detections,
            ml_enabled,
            ml_threshold,
            inspect_body,
            max_body_size,
            mint_fallback,
            body_stage_timeout,
            body_stage_policy,
            encoded_body_policy,
            truncated_body_policy,
            hash_value,
            site_contexts: DashMap::new(),
            site_contexts_by_id: DashMap::new(),
            context_sweep: HostCacheSweep::default(),
            site_context_sweep: HostCacheSweep::default(),
            rate_counters: RateCounters::default(),
        })
    }
}

#[async_trait]
impl Plugin for WafPlugin {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        // Request-phase start, used to stamp `Server-Timing` on responses this
        // plugin generates itself (there is no upstream to time).
        let started = Instant::now();
        // ACME http-01 validation requests are answered by the proxy before
        // the plugin chain runs; skip them here too, as a second line of
        // defense: no rule evaluation, no challenge, no block page — a CA
        // validation request must never see a 403. Restrict the exemption to
        // a real token shape: a bare prefix would also release
        // `/.well-known/acme-challenge/../../admin` from every rule.
        if is_acme_challenge_path(session.req_header().uri.path()) {
            return Ok(RequestPluginResult::Skipped);
        }
        // The clearance endpoint is served by the challenge plugin. A rule
        // that matches every path (or `/_pingwaf/...`) must not challenge the
        // verification POST itself — that turns the challenge page into a
        // loop with no way to obtain a cookie. Exact path and method only, so
        // `/_pingwaf/challenge/verify/../admin` is not exempted.
        if session.req_header().method == http::Method::POST
            && session.req_header().uri.path() == VERIFY_ENDPOINT
        {
            return Ok(RequestPluginResult::Skipped);
        }
        // The visitor-auth endpoints are the site's own front door, and they run
        // *after* this plugin in the chain — so a rule that matched them would
        // answer the login page with a block page, and the visitor would have
        // no way in at all. Found by driving the flow: a burst of sign-ins
        // tripped a rule and every subsequent visit to `/_pingwaf/login`
        // returned 403 "Request Blocked" until the IP was unblocked by hand.
        //
        // Only the endpoints themselves are skipped, and only when the chain
        // actually carries the plugin that serves them. A prefix test would
        // hand `/_pingwaf/<anything>` — including `/_pingwaf/../admin`, which
        // most origins normalise back — to the upstream with no rule
        // evaluation at all, on every site, whether or not it has a login page.
        // That is a way *around* the WAF, which is the opposite of what a
        // front door should be.
        //
        // The site check matters for the same reason: on a site with no login
        // page these paths are not an endpoint at all, they are just a path,
        // and a path that skips every rule is a hole.
        if crate::visitor_auth::is_owned_path(session.req_header().uri.path())
            && site_serves_a_login_page(session)
        {
            return Ok(RequestPluginResult::Skipped);
        }
        // Method attribution (see pingwaf-profiler): the timer books the
        // `waf` module row as well, so there is no second timer to keep in
        // sync.
        let _profile = pingwaf_profiler::timed_method(
            pingwaf_profiler::Method::WafHandleRequest,
        );

        // ── Extract immutable request facts (all borrowed data is cloned) ──
        let req_header = session.req_header();
        let method = req_header.method.as_str().to_string();
        let path = req_header.uri.path().to_string();
        let query = req_header.uri.query().unwrap_or_default().to_string();
        let mut headers: Vec<(String, String)> =
            Vec::with_capacity(req_header.headers.len());
        let mut user_agent = String::new();
        let mut referer = String::new();
        for (name, value) in req_header.headers.iter() {
            let Ok(v) = value.to_str() else {
                continue;
            };
            match name.as_str() {
                "user-agent" => user_agent = v.to_string(),
                "referer" => referer = v.to_string(),
                _ => {},
            }
            headers.push((name.as_str().to_string(), v.to_string()));
        }
        let host = get_host(req_header).unwrap_or_default().to_string();
        let scheme = if ctx.conn.tls_version.is_some() {
            "https".to_string()
        } else {
            "http".to_string()
        };
        // Matches http::Version's Debug output without the formatting
        // machinery on the hot path.
        let protocol = match req_header.version {
            Version::HTTP_09 => "HTTP/0.9",
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_11 => "HTTP/1.1",
            Version::HTTP_2 => "HTTP/2.0",
            Version::HTTP_3 => "HTTP/3.0",
            // Hidden `__NonExhaustive` variant; never constructible here.
            _ => "HTTP/1.1",
        }
        .to_string();
        // ── Resolve the engine and access restrictions for this domain ──
        // Before the client IP: sites behind a CDN/proxy derive it from a
        // trusted forwarded header instead of the TCP peer, so IP access
        // rules, rate limiting and logs all key on the real visitor address.
        let resolved = self.resolve_site(&host);
        let site_id = resolved.site_id.clone();
        let context = resolved.context.clone();
        let choice = resolved.choice;
        if let Some(ip) = context.as_ref().and_then(|site| {
            site.proxy_trust
                .enabled
                .then(|| {
                    resolve_client_ip_with_trust(session, &site.proxy_trust)
                })
                .flatten()
        }) {
            ctx.conn.client_ip = Some(ip);
        }
        let client_ip = ensure_client_ip(session, ctx).to_string();
        let client_addr: Option<IpAddr> = client_ip.parse().ok();

        // Get or create the request id early so the access log, security
        // events and the X-Request-ID header all share one stable value.
        let request_id = match ctx.state.request_id.clone() {
            Some(id) => id,
            None => {
                let id = generate_request_id();
                ctx.state.request_id = Some(id.clone());
                let _ = session
                    .req_header_mut()
                    .insert_header(&HTTP_HEADER_NAME_X_REQUEST_ID, &id);
                id
            },
        };
        // Observation mode: detections keep running but nothing is enforced.
        // Access control (mTLS, basic auth, a paused site) is never downgraded.
        let observe =
            context.as_ref().is_some_and(|site| site.observation_mode);

        // Country of the client: it feeds geo restrictions, the
        // `ip.src.country` rule variable and the flag shown with the access
        // log, so it is only resolved when an agent consumes those facts.
        let agent = PingWafAgent::instance();
        let country = if agent.is_some() {
            client_addr.and_then(lookup_country_addr)
        } else {
            None
        };
        // AS number of the client, for the same consumer: the traffic pages
        // rank networks by request count, and the control plane cannot
        // resolve a name without the number. Resolved here (not per log line)
        // so the pending entry carries it into every response path.
        let asn = if agent.is_some() {
            client_addr.and_then(lookup_asn_addr)
        } else {
            None
        };

        // ── Full-request log capture and body inspection moved to the
        // request-body filter: body bytes are no longer read here. Reading
        // on the hot path forced pingora's retry buffer (a hard 64 KB cap
        // whose overflow discarded the whole buffered prefix); now the
        // bytes stream through `handle_request_body`, which stages chunks
        // until the client is done, inspects the complete body once, and
        // then either flushes it intact or answers with a block page — a
        // blocked request never exposes a single body byte to the source,
        // and bodies beyond 64 KB forward complete again. This block only
        // snapshots what that stage needs. Requests the plugin answers in
        // the request phase (paused sites, IP/mTLS/access denials) never
        // reach the filter, so their access log carries no body prefix —
        // the refusal reason itself is logged regardless. ──
        let body_limit = log_body_limit();
        // Advanced-mode sites ask for body inspection even when the plugin
        // switch is off; the plugin-level switch stays authoritative for the
        // truncation cap.
        let site_inspect_body =
            context.as_ref().is_some_and(|site| site.inspect_body);
        let should_inspect = self.inspect_body || site_inspect_body;
        // Log capture only matters when an agent consumes it; body inspection
        // works standalone — a static deployment blocks POST payloads just
        // the same. Skipped for the challenge verify endpoint, whose handler
        // consumes the body itself, and for requests that cannot carry a
        // body at all (the filter would only ever see the end-of-stream
        // call with no bytes behind it).
        let wants_body = (agent.is_some() && body_limit > 0) || should_inspect;
        // HTTP/2 and HTTP/3 forbid `Transfer-Encoding` and may legally omit
        // `Content-Length` — there the body is delimited by END_STREAM — so a
        // header-only test missed the body of every modern client's POST and
        // took the payload out of inspection. Any method that can carry a
        // body is registered instead, and `stage_chunk` stops at the cap on
        // its own; a request that ends up sending no bytes reaches the
        // end-of-stream branch with an empty buffer, which is harmless.
        let has_body = {
            let method = session.req_header().method.as_str();
            if !matches!(method, "GET" | "HEAD") {
                true
            } else {
                let headers = &session.req_header().headers;
                headers.contains_key(http::header::TRANSFER_ENCODING.as_str())
                    || headers
                        .get(http::header::CONTENT_LENGTH)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok())
                        .is_some_and(|len| len > 0)
            }
        };

        // Track the request for access logging until the response phase —
        // including WAF-disabled sites, so traffic data stays complete.
        // The path exception is resolved here so the challenge plugin can
        // consult the flag through the pending-access registry: it runs in
        // its own plugin, after the WAF has stamped the request id, and has
        // no site-rule context of its own.
        let path_bypass = context
            .as_ref()
            .and_then(|site| resolve_path_bypass(site, &path));
        let path_bypasses_challenge = path_bypass
            .as_ref()
            .is_some_and(|bypass| bypass.layers.skips_challenge());
        let path_bypasses_rate_limit = path_bypass
            .as_ref()
            .is_some_and(|bypass| bypass.layers.skips("rate_limit"));
        if agent.is_some() {
            // The request facts are left empty here and backfilled once the
            // engine has run: for a request that never reaches the body stage
            // they are *moved* from `RequestData` into this entry, so the
            // access log owns the strings instead of a second copy. Paths that
            // answer before the body stage backfill by copy (they return
            // immediately, so the clone is paid only on those cold paths).
            register_pending_access(
                &request_id,
                PendingAccess {
                    site_id: site_id.clone(),
                    client_ip: String::new(),
                    method: String::new(),
                    scheme: String::new(),
                    protocol: String::new(),
                    host: host.clone(),
                    path: String::new(),
                    query: String::new(),
                    user_agent: user_agent.clone(),
                    referer: referer.clone(),
                    tls_version: ctx
                        .conn
                        .tls_version
                        .clone()
                        .unwrap_or_default()
                        .to_string(),
                    country_code: String::new(),
                    asn: asn.unwrap_or(0),
                    // Backfilled by the OIDC plugin
                    // (`amend_pending_access_identity`) once it has validated
                    // a session: this entry is built during the request phase,
                    // which runs before that plugin.
                    user_identity: String::new(),
                    request_headers: Vec::new(),
                    // The body prefix is backfilled by the request-body
                    // filter (`amend_pending_access_body`) once the bytes
                    // have streamed through it.
                    request_body: None,
                    request_body_size: 0,
                    request_body_truncated: false,
                    body_limit,
                    body_charge: BodyCharge::new(&PENDING_BODIES),
                    response: None,
                    waf_triggered: false,
                    // Set when a path exception skips the challenge layer
                    // for this request; the challenge plugin reads it back
                    // through `pending_path_bypasses_challenge`.
                    path_bypasses_challenge,
                    path_bypasses_rate_limit,
                    start: Instant::now(),
                },
            );
        }

        let request_data = RequestData {
            method,
            path: path.clone(),
            query: query.clone(),
            headers,
            host: host.clone(),
            body: None,
            client_ip,
            country_code: country,
            scheme,
            protocol,
        };

        // ── Paused sites answer with a maintenance page before any other
        // rule runs. TLS termination and the log pipeline stay untouched, so
        // the certificate keeps serving and the traffic remains visible. ──
        if context.as_ref().is_some_and(|site| site.paused) {
            let response = paused_page(&request_id);
            backfill_pending_facts(&request_id, &request_data);
            emit_generated_access(agent.as_ref(), &request_id, &response);
            return Ok(RequestPluginResult::Respond(with_server_timing(
                response, ctx, session, started,
            )));
        }

        // ── Fail-closed edges: an agent configured with `fail_open = false`
        // that has lost its control plane refuses traffic it has no synced
        // rules for, instead of proxying it unprotected. Like the paused
        // page this keeps TLS and the log pipeline alive, and every refusal
        // is reported as a `fail_closed` security event. ──
        if matches!(choice, EngineChoice::FailClosed) {
            let response = fail_closed_page(&request_id);
            backfill_pending_facts(&request_id, &request_data);
            emit_generated_access(agent.as_ref(), &request_id, &response);
            if let Some(agent) = &agent {
                Self::log_fail_closed(
                    agent,
                    &site_id,
                    &request_id,
                    &host,
                    &request_data,
                );
            }
            return Ok(RequestPluginResult::Respond(with_server_timing(
                response, ctx, session, started,
            )));
        }

        // ── Dynamic IP blocks: an IP the edge already refused (an auto-block
        // from an earlier WAF/rate-limit verdict or a server-issued block
        // command) is rejected before any rule runs. Like the paused-site
        // and mTLS denials this enforces an existing decision, so observation
        // mode never downgrades it — with one exception: a WAF auto-block is
        // an artifact of the engine's previous configuration. A site that has
        // since left block mode (monitor/off) or entered observation must not
        // keep refusing clients the engine would no longer block, so those
        // entries are skipped here and cleared on the next config sync.
        // Rate-limit and control-plane blocks keep enforcing regardless.
        // Unknown hosts carry no synced site id and therefore can never match
        // a block. ──
        if !site_id.is_empty()
            && let Some(agent) = &agent
        {
            let waf_blocks_suppressed = observe
                || context
                    .as_ref()
                    .is_some_and(|site| !site.waf_auto_ban_enforcing);
            if let Some(reason) =
                agent.blocked_reason(&site_id, &request_data.client_ip)
                && !(waf_blocks_suppressed && reason.starts_with("waf: "))
            {
                // L3-002: a refusal during an active ban is a defence action
                // and must stay auditable — without this event the whole
                // ban window was invisible to security events and analytics.
                // `rule_id` is the fixed `ip_ban` so these stay separable
                // from ordinary rule 403s.
                Self::log_ip_ban_event(
                    agent,
                    &site_id,
                    &request_id,
                    &host,
                    &request_data,
                    &reason,
                );
                let response = block_page(
                    &request_id,
                    "IP temporarily blocked by WAF defense",
                );
                backfill_pending_facts(&request_id, &request_data);
                emit_generated_access(Some(agent), &request_id, &response);
                return Ok(RequestPluginResult::Respond(with_server_timing(
                    response, ctx, session, started,
                )));
            }
        }

        // ── Path exceptions: an operator-curated path skips the protection
        // layers it names. Evaluated only after the three branches above —
        // a paused site, a fail-closed agent and an active IP ban are
        // enforced decisions no exception may bypass. The exception is
        // honoured in every WAF mode, including block mode; only those hard
        // gates run first. The access-log entry has been registered above,
        // so bypassed requests remain visible. ──
        if let Some(bypass) = &path_bypass {
            // The exception itself is an auditable decision: keep the access
            // entry even when `log_hits=false` (the static-asset filter would
            // otherwise drop `/static/...` exceptions without a trace).
            mark_waf_triggered(&request_id);
            if bypass.log_hits
                && let Some(agent) = &agent
            {
                Self::log_path_bypass(
                    agent,
                    &site_id,
                    &request_id,
                    &host,
                    &request_data,
                    bypass,
                );
            }
            tracing::info!(
                site_id = %site_id,
                request_id = %request_id,
                exception = %bypass.id,
                layers = %bypass.layers.describe(),
                "path exception active"
            );
        }
        let bypasses = |layer: &str| {
            path_bypass.as_ref().is_some_and(|b| b.layers.skips(layer))
        };

        // ── mTLS: a site that requires a client certificate refuses the
        // request before any other rule runs. Revoked certificates and
        // organization mismatches are refused here too, since the TLS layer
        // only proves the chain is trusted, not which site it was issued for.
        // The denial is logged as access only - it is not a WAF verdict. ──
        if !bypasses("mtls")
            && let Some(mtls) =
                context.as_ref().and_then(|site| site.mtls.as_ref())
            && let Some(reason) = mtls.denial(ctx)
        {
            let response = block_page(&request_id, reason);
            backfill_pending_facts(&request_id, &request_data);
            emit_generated_access(agent.as_ref(), &request_id, &response);
            return Ok(RequestPluginResult::Respond(with_server_timing(
                response, ctx, session, started,
            )));
        }

        // ── Access restrictions: IP rules and geo stop a request before the
        // WAF engine runs, and apply whether or not it is enabled. A rule
        // whose action is `basic_auth` is not an outright denial: it feeds
        // the gate below so the request continues once authenticated ──
        let mut access = PolicyOutcome::NoMatch;
        if let Some(site) = &context
            && !bypasses("access")
        {
            access = site.policy.evaluate(
                &request_data.client_ip,
                client_addr,
                request_data.country_code.as_deref(),
                &path,
            );
            if let Some(denial) =
                access.denial().filter(|denial| !denial.basic_auth)
            {
                if observe {
                    Self::log_observed(
                        &site_id,
                        &request_id,
                        &host,
                        &request_data,
                        if denial.challenge {
                            WafAction::Challenge
                        } else {
                            WafAction::Block
                        },
                        &denial.rule_id,
                        &denial.detail,
                        &denial.rule_name,
                        "ip_geo",
                    );
                } else {
                    let original_url = if query.is_empty() {
                        path
                    } else {
                        format!("{path}?{query}")
                    };
                    backfill_pending_facts(&request_id, &request_data);
                    return Ok(Self::deny_request(
                        agent.as_ref(),
                        &site_id,
                        &request_id,
                        &host,
                        &request_data,
                        denial,
                        &original_url,
                        self.mint_fallback,
                        bypasses("challenge"),
                        "ip_geo",
                    ));
                }
            }
        }

        // ── Basic authentication: the site-wide gate and any access rule
        // with the `basic_auth` action share one credential set. It runs
        // before bot/rate/WAF checks and inside the WAF plugin, which sits
        // ahead of the cache plugin, so neither a cached response nor a
        // later verdict can skip it. An `allow` rule is the one exemption:
        // it means the client is trusted outright ──
        let gate = context.as_ref().and_then(|site| site.basic_auth.as_ref());
        let gate_in_scope = gate.is_some_and(|gate| {
            gate.path.as_ref().is_none_or(|scope| scope.matches(&path))
        });
        let gate_required = match &access {
            PolicyOutcome::Allowed => false,
            // A `basic_auth` rule already matched the client through its own
            // path scope. The gate's scope only governs the *site-wide*
            // switch; it must not turn a matched rule into a silent bypass.
            // With no usable gate the request is still refused below.
            PolicyOutcome::Denied(denial) => denial.basic_auth,
            PolicyOutcome::NoMatch => {
                gate.is_some_and(|gate| gate.site_wide) && gate_in_scope
            },
        };
        let gate_required = gate_required && !bypasses("basic_auth");
        if gate_required {
            let authenticated =
                gate.is_some_and(|gate| gate.verify(&request_data.headers));
            if !authenticated {
                if let Some(delay) = gate.and_then(|gate| gate.delay) {
                    tokio::time::sleep(delay).await;
                }
                let realm = gate
                    .map(|gate| gate.realm.as_str())
                    .unwrap_or(DEFAULT_BASIC_REALM);
                let reason = access
                    .denial()
                    .map(|denial| {
                        format!("{}; authentication required", denial.detail)
                    })
                    .unwrap_or_else(|| {
                        "site-wide basic authentication".to_string()
                    });
                let response = basic_auth_page(&request_id, realm, &reason);
                backfill_pending_facts(&request_id, &request_data);
                emit_generated_access(agent.as_ref(), &request_id, &response);
                return Ok(RequestPluginResult::Respond(with_server_timing(
                    response, ctx, session, started,
                )));
            }
            if let Some(gate) = gate
                && gate.hide_credentials
            {
                session
                    .req_header_mut()
                    .remove_header(&http::header::AUTHORIZATION);
            }
        }

        // ── Bot protection: UA classification runs after IP/geo and before
        // the engine, applying whether or not the WAF engine is enabled ──
        // ── AI crawler control: per-family actions, independent of the
        // traditional bot whitelist ──
        if let Some(rules) =
            context.as_ref().map(|site| site.ai_bots.as_slice())
            && !bypasses("ai_bot")
            && let Some(rule) =
                rules.iter().find(|rule| rule.matches(&user_agent))
        {
            let denial = rule.denial();
            match rule.action {
                AiAction::Allow => {},
                AiAction::Monitor => {
                    Self::log_observed(
                        &site_id,
                        &request_id,
                        &host,
                        &request_data,
                        WafAction::Monitor,
                        &denial.rule_id,
                        &denial.detail,
                        &denial.rule_name,
                        "ai_bot",
                    );
                },
                AiAction::Block => {
                    // Observation mode must degrade every protection to
                    // logging, including this one (2026-10 review).
                    if observe {
                        Self::log_observed(
                            &site_id,
                            &request_id,
                            &host,
                            &request_data,
                            WafAction::Block,
                            &denial.rule_id,
                            &denial.detail,
                            &denial.rule_name,
                            "ai_bot",
                        );
                    } else {
                        let original_url = if query.is_empty() {
                            path.clone()
                        } else {
                            format!("{path}?{query}")
                        };
                        backfill_pending_facts(&request_id, &request_data);
                        return Ok(Self::deny_request(
                            agent.as_ref(),
                            &site_id,
                            &request_id,
                            &host,
                            &request_data,
                            &denial,
                            &original_url,
                            self.mint_fallback,
                            bypasses("challenge"),
                            "ai_bot",
                        ));
                    }
                },
            }
        }

        // An exact node exemption never returns Continue early: all
        // unrelated protections must still run, even after JS clearance.
        let node = context.as_ref().and_then(|site| {
            site.automation
                .iter()
                .find(|rule| rule.matches(client_addr, &request_data))
        });
        let skip_cc = node.is_some_and(traffic::Exception::skips_cc);
        if skip_cc {
            ctx.features
                .get_or_insert_with(Default::default)
                .plugin_state
                .get_or_insert_with(Default::default)
                .insert(traffic::SKIP_CC, Box::new(()));
        }
        let bot = context
            .as_ref()
            .and_then(|site| site.bot.as_ref())
            .filter(|_| node.is_none() && !bypasses("bot"));
        let adaptive = context
            .as_ref()
            .and_then(|site| site.adaptive.as_ref())
            .filter(|_| {
                !skip_cc && !bypasses("challenge") && !bypasses("rate_limit")
            })
            .and_then(|a| a.select(&request_data));
        let signals = context
            .as_ref()
            .filter(|_| bot.is_some() || adaptive.is_some())
            .map(|site| {
                traffic::Signals::collect(
                    site,
                    &site_id,
                    &request_data,
                    client_addr,
                    ctx,
                    adaptive.as_ref(),
                    bot,
                )
            })
            .unwrap_or_default();
        if let Some(sample) = context.as_ref().and_then(|s| s.hello.as_ref())
            && let Some(digest) = signals.tls
            && sample.load().as_deref() != Some(&digest)
        {
            sample.store(Some(Arc::new(digest)));
        }
        if let Some(bot) = bot {
            match bot.classify(client_addr, &user_agent, &signals).await {
                BotDecision::Pass => {},
                BotDecision::Deny(denial)
                    if denial.challenge
                        && (signals.cleared || bypasses("challenge")) => {},
                BotDecision::Deny(denial) => {
                    if observe {
                        Self::log_observed(
                            &site_id,
                            &request_id,
                            &host,
                            &request_data,
                            if denial.challenge {
                                WafAction::Challenge
                            } else {
                                WafAction::Block
                            },
                            &denial.rule_id,
                            &denial.detail,
                            &denial.rule_name,
                            "bot",
                        );
                    } else {
                        let original_url = if query.is_empty() {
                            path.clone()
                        } else {
                            format!("{path}?{query}")
                        };
                        backfill_pending_facts(&request_id, &request_data);
                        return Ok(Self::deny_request(
                            agent.as_ref(),
                            &site_id,
                            &request_id,
                            &host,
                            &request_data,
                            &denial,
                            &original_url,
                            self.mint_fallback,
                            bypasses("challenge"),
                            "bot",
                        ));
                    }
                },
                BotDecision::LogOnly(denial) => {
                    let verdict = WafVerdict {
                        action: WafAction::Monitor,
                        score: 0,
                        matched_rules: vec![denial.rule_id.clone()],
                        enforced_rule_id: None,
                        details: denial.detail.clone(),
                        breakdown: ScoreBreakdown::clean(),
                    };
                    Self::log_event(
                        &site_id,
                        &request_id,
                        &host,
                        &request_data,
                        &verdict,
                        &denial.rule_name,
                        "bot",
                    );
                },
            }
        }

        for decision in adaptive
            .map(|a| a.assess(&request_data, &signals, ctx, observe))
            .into_iter()
            .flatten()
            .flatten()
        {
            let challenge = decision.challenge;
            let action = if challenge {
                WafAction::Challenge
            } else {
                WafAction::Block
            };
            if decision.observe {
                Self::log_observed(
                    &site_id,
                    &request_id,
                    &host,
                    &request_data,
                    action,
                    &decision.rule_id,
                    &decision.detail,
                    &decision.name,
                    "rate_limit",
                );
            } else {
                let verdict = WafVerdict {
                    action,
                    score: 0,
                    matched_rules: vec![decision.rule_id.clone()],
                    enforced_rule_id: Some(decision.rule_id),
                    details: decision.detail,
                    breakdown: ScoreBreakdown::clean(),
                };
                Self::log_event(
                    &site_id,
                    &request_id,
                    &host,
                    &request_data,
                    &verdict,
                    &decision.name,
                    "rate_limit",
                );
                let (response, challenged) = if challenge {
                    let url = if query.is_empty() {
                        path
                    } else {
                        format!("{path}?{query}")
                    };
                    let outcome = mint_challenge(MintRequest {
                        request_id: &request_id,
                        original_url: &url,
                        site_id: &host,
                        client_ip: &request_data.client_ip,
                        user_agent: &user_agent,
                        request_rate: signals.hits.saturating_mul(6),
                        kind: ChallengeKind::Js,
                        fallback: self.mint_fallback,
                        fallback_rate_threshold: u32::MAX,
                    });
                    let challenged = outcome.is_challenge();
                    (outcome.into_response(), challenged)
                } else {
                    (
                        traffic::rate_response(
                            signals.html,
                            &request_id,
                            decision.retry_after,
                        ),
                        false,
                    )
                };
                let response = stamp_mitigated(response, challenged);
                backfill_pending_facts(&request_id, &request_data);
                emit_generated_access(agent.as_ref(), &request_id, &response);
                return Ok(RequestPluginResult::Respond(with_server_timing(
                    response, ctx, session, started,
                )));
            }
        }

        // ── Rate limiting: fixed-window counters run after IP/geo/bot and
        // before the engine, applying whether or not the WAF engine is
        // enabled ──
        if !bypasses("rate_limit")
            && let Some(rate) =
                context.as_ref().and_then(|c| c.rate_limits.as_ref())
        {
            let cleared =
                rate.rules.iter().any(|r| r.action == RateAction::Challenge)
                    && clearance_valid(
                        clearance_cookie(&request_data.headers),
                        &host,
                    );
            let outcome = rate.evaluate(
                &self.rate_counters,
                &request_data,
                &host,
                cleared,
                client_addr,
            );
            // Carry response-based rules into the upstream response
            // phase independently of the access logging pipeline.
            if !outcome.pending_response.is_empty() {
                let features =
                    ctx.features.get_or_insert_with(Default::default);

                let states =
                    features.plugin_state.get_or_insert_with(Default::default);

                states.insert(
                    RESPONSE_RATE_STATE_KEY,
                    Box::new(PendingResponseRates {
                        site_id: site_id.to_string(),
                        request_id: request_id.to_string(),
                        host: host.to_string(),
                        client_ip: request_data.client_ip.clone(),
                        method: request_data.method.clone(),
                        scheme: request_data.scheme.clone(),
                        protocol: request_data.protocol.clone(),
                        path: request_data.path.clone(),
                        query: request_data.query.clone(),
                        user_agent: request_data
                            .headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default(),
                        country_code: request_data
                            .country_code
                            .clone()
                            .unwrap_or_default(),
                        rules: outcome.pending_response,
                    }),
                );
            }

            for tripped in &outcome.logged {
                let verdict = WafVerdict {
                    action: WafAction::Monitor,
                    score: 0,
                    matched_rules: vec![tripped.rule_id.clone()],
                    enforced_rule_id: None,
                    details: tripped.detail.clone(),
                    breakdown: ScoreBreakdown::clean(),
                };
                Self::log_event(
                    &site_id,
                    &request_id,
                    &host,
                    &request_data,
                    &verdict,
                    &tripped.rule_name,
                    "rate_limit",
                );
            }
            if let Some(tripped) = outcome.deny {
                if observe {
                    Self::log_observed(
                        &site_id,
                        &request_id,
                        &host,
                        &request_data,
                        if tripped.challenge {
                            WafAction::Challenge
                        } else {
                            WafAction::Block
                        },
                        &tripped.rule_id,
                        &tripped.detail,
                        &tripped.rule_name,
                        "rate_limit",
                    );
                } else {
                    let original_url = if query.is_empty() {
                        path.clone()
                    } else {
                        format!("{path}?{query}")
                    };
                    let verdict = WafVerdict {
                        action: if tripped.challenge {
                            WafAction::Challenge
                        } else {
                            WafAction::Block
                        },
                        score: 0,
                        matched_rules: vec![tripped.rule_id.clone()],
                        enforced_rule_id: Some(tripped.rule_id.clone()),
                        details: tripped.detail.clone(),
                        breakdown: ScoreBreakdown::clean(),
                    };
                    Self::log_event(
                        &site_id,
                        &request_id,
                        &host,
                        &request_data,
                        &verdict,
                        &tripped.rule_name,
                        "rate_limit",
                    );
                    if tripped.challenge && bypasses("challenge") {
                        // The path exception exempts this path from
                        // challenges; the event above records the rule.
                        if let Some(agent) = &agent {
                            agent.record_request(false);
                        }
                        backfill_pending_facts(&request_id, &request_data);
                        return Ok(RequestPluginResult::Continue);
                    }
                    // Defense in depth: refuse the client at the edge for the
                    // mitigation window so a repeat offender never reaches
                    // the counters (or the origin) again in that time.
                    let response_based = rate.rules.iter().any(|rule| {
                        rule.id == tripped.rule_id
                            && rule.response_status_codes.is_some()
                    });

                    if !tripped.challenge
                        && !response_based
                        && let Some(agent) = &agent
                    {
                        agent.block_ip(
                            &site_id,
                            &request_data.client_ip,
                            Some(Duration::from_secs(tripped.retry_after)),
                            &format!("rate limit: {}", tripped.rule_name),
                        );
                    }
                    let response = if tripped.challenge {
                        // A rate-limit rule that answers with a challenge
                        // mints it through the same guarded path as the CC
                        // gate: the site's difficulty and the shared per-IP
                        // issuance budget apply, and the page is stamped as a
                        // challenge (or as a rate limit when the budget
                        // refuses it).
                        let outcome = mint_challenge(MintRequest {
                            request_id: &request_id,
                            original_url: &original_url,
                            site_id: &host,
                            client_ip: &request_data.client_ip,
                            user_agent: request_user_agent(
                                &request_data.headers,
                            ),
                            request_rate: 0,
                            kind: ChallengeKind::Js,
                            fallback: self.mint_fallback,
                            fallback_rate_threshold: u32::MAX,
                        });
                        let challenged = outcome.is_challenge();
                        stamp_mitigated(outcome.into_response(), challenged)
                    } else {
                        rate_limit_page(
                            &request_id,
                            &tripped.detail,
                            tripped.retry_after,
                        )
                    };
                    backfill_pending_facts(&request_id, &request_data);
                    emit_generated_access(
                        agent.as_ref(),
                        &request_id,
                        &response,
                    );
                    return Ok(RequestPluginResult::Respond(
                        with_server_timing(response, ctx, session, started),
                    ));
                }
            }
        }

        // Disabled/off sites still need the request-phase accounting and the
        // body prefix used by the access log. `enforce_verdict` returns
        // Continue without running rules; the deferred-body block below then
        // stages the log prefix with `inspect = false`.
        if matches!(choice, EngineChoice::Base) && self.mode == WafMode::Off {
            if let Some(agent) = &agent {
                agent.record_request(false);
            }
            backfill_pending_facts(&request_id, &request_data);
            return Ok(RequestPluginResult::Skipped);
        }

        // ── Inspect ──
        // The request phase sees headers only: the body has not arrived
        // yet — it streams through `handle_request_body`, which re-runs
        // this verdict with the full body once the client is done.
        // A `waf` bypass keeps the request-phase accounting (every other
        // path through here records via the verdict pipeline) but skips the
        // engine verdict entirely.
        //
        // When the engine will re-run on the complete body (a staged body
        // the request-body filter inspects), the request-phase pass must not
        // log events or count the request: the body phase is the final
        // verdict and ships both exactly once (P0-8). The exception to the
        // exception: a Block verdict is still final here — the response goes
        // out and the body never arrives — unless the site has a body-based
        // `allow` rule that could still flip it (P0-9).
        let engine_runs = match &choice {
            EngineChoice::Site(_) => true,
            EngineChoice::Base => self.mode != WafMode::Off,
            EngineChoice::Disabled | EngineChoice::FailClosed => false,
        };
        let body_inspected = wants_body
            && has_body
            && !bypasses("waf")
            && should_inspect
            && engine_runs;
        let defer_events = body_inspected;
        let defer_block = body_inspected
            && context
                .as_ref()
                .is_some_and(|site| site.allow_rules_need_body);
        let outcome = if bypasses("waf") {
            if let Some(agent) = &agent {
                agent.record_request(false);
            }
            VerdictOutcome::Continue
        } else {
            let outcome = self.enforce_verdict(
                agent.as_ref(),
                &site_id,
                &request_id,
                &host,
                &request_data,
                &choice,
                context.as_ref(),
                observe,
                bypasses("challenge"),
                defer_events,
                defer_block,
            );
            if let VerdictOutcome::Respond(response) = outcome {
                backfill_pending_facts(&request_id, &request_data);
                return Ok(RequestPluginResult::Respond(with_server_timing(
                    response, ctx, session, started,
                )));
            }
            outcome
        };
        // From here on the request may be moved into the body stage, so the
        // data lives in an Option: whichever exit is taken, the pending entry
        // is backfilled exactly once (by move on the non-staged tail).
        let mut request_data = Some(request_data);
        let verify_endpoint = {
            let request = request_data
                .as_ref()
                .expect("request data is present until the body stage");
            request.method == "POST" && request.path == VERIFY_ENDPOINT
        };
        // The header phase found a Block/Challenge but a body-based allow
        // rule may still flip it. Record the fallback decision and let the
        // request reach the body stage; that stage (or the timeout handler)
        // owns the final answer.
        let deferred_header_block = matches!(outcome, VerdictOutcome::Deferred);
        let outcome = match outcome {
            VerdictOutcome::Deferred => VerdictOutcome::Continue,
            other => other,
        };

        // The request is on its way to the upstream: register the body
        // stage so the request-body filter can withhold and inspect the
        // incoming chunks. A request the plugin answered above never
        // reaches the filter and creates no entry.
        if wants_body && has_body && !bypasses("waf") && !verify_endpoint {
            let engine_runs = match &choice {
                EngineChoice::Site(_) => true,
                EngineChoice::Base => self.mode != WafMode::Off,
                EngineChoice::Disabled | EngineChoice::FailClosed => false,
            };
            let inspect = should_inspect && engine_runs && !bypasses("waf");
            let max_entries = deferred_body_max_entries(self.max_body_size);
            // One site must not be able to exhaust the process-wide pool and
            // turn every other site into a 503. The per-site scan is only
            // paid for once the pool is under pressure; below that the global
            // limit already bounds memory.
            let site_quota = (max_entries / 4).max(1);
            let site_saturated = DEFERRED_BODY.len() >= max_entries / 2
                && DEFERRED_BODY
                    .iter()
                    .filter(|entry| {
                        entry
                            .value()
                            .deferred
                            .as_ref()
                            .is_some_and(|dv| dv.site_id == site_id)
                    })
                    .count()
                    >= site_quota;
            if DEFERRED_BODY.len() >= max_entries {
                DEFERRED_BODY
                    .retain(|_, v| v.created_at.elapsed() < PENDING_ACCESS_TTL);
            }
            if site_saturated || DEFERRED_BODY.len() >= max_entries {
                // The staging pool is saturated: inspecting this body is not
                // possible, and forwarding it uninspected would hand an
                // attacker a process-wide bypass. Fail closed instead, and
                // only for the site that exceeded its own quota.
                if let Some(agent) = &agent {
                    agent.record_request(false);
                }
                warn!(
                    request_id = %request_id,
                    site_id = %site_id,
                    "body stage pool exhausted; rejecting request"
                );
                backfill_pending_facts(
                    &request_id,
                    request_data
                        .as_ref()
                        .expect("request data is present until the body stage"),
                );
                return Ok(RequestPluginResult::Respond(with_server_timing(
                    HttpResponse::builder(
                        http::StatusCode::SERVICE_UNAVAILABLE,
                    )
                    .no_store()
                    .finish(),
                    ctx,
                    session,
                    started,
                )));
            }
            DEFERRED_BODY.insert(
                request_id.clone(),
                DeferredBody {
                    buffer: BytesMut::new(),
                    passthrough: !inspect,
                    inspect,
                    log_prefix: LogBodyPrefix::new(body_limit),
                    deferred: inspect.then(|| {
                        backfill_pending_facts(
                            &request_id,
                            request_data.as_ref().expect(
                                "request data is present until the body stage",
                            ),
                        );
                        DeferredVerdict {
                            choice: choice.clone(),
                            context: context.clone(),
                            observe,
                            skip_challenge: bypasses("challenge"),
                            header_block: deferred_header_block,
                            site_id: site_id.clone(),
                            host: host.clone(),
                            request_data: request_data.take().expect(
                                "request data is present until the body stage",
                            ),
                        }
                    }),
                    created_at: Instant::now(),
                    // Per-site stage timeout, snapshotted from the request's
                    // own site context (fallback: the plugin's global value).
                    deadline: Instant::now()
                        + Duration::from_secs(effective_body_stage_timeout(
                            context.as_ref().map(|c| c.body_stage_timeout_secs),
                            Some(self.body_stage_timeout.as_secs() as i64),
                        ) as u64),
                },
            );
        } else if wants_body && !verify_endpoint {
            // GET/HEAD without CL/TE: h2/h3 may still carry a body. Park the
            // verdict and let the first chunk decide whether to stage it.
            let engine_runs = match &choice {
                EngineChoice::Site(_) => true,
                EngineChoice::Base => self.mode != WafMode::Off,
                EngineChoice::Disabled | EngineChoice::FailClosed => false,
            };
            if should_inspect && engine_runs {
                if LAZY_WAF_STAGE.len() >= LAZY_WAF_STAGE_MAX {
                    warn!(
                        request_id = %request_id,
                        "lazy body stage table full; h2/h3 body cannot be staged"
                    );
                    backfill_pending_facts(
                        &request_id,
                        request_data.as_ref().expect(
                            "request data is present until the body stage",
                        ),
                    );
                    return Ok(RequestPluginResult::Continue);
                }
                LAZY_WAF_STAGE.insert(
                    request_id.clone(),
                    (Instant::now(), {
                        backfill_pending_facts(
                            &request_id,
                            request_data.as_ref().expect(
                                "request data is present until the body stage",
                            ),
                        );
                        DeferredVerdict {
                            choice: choice.clone(),
                            context: context.clone(),
                            observe,
                            skip_challenge: bypasses("challenge"),
                            header_block: false,
                            site_id: site_id.clone(),
                            host: host.clone(),
                            request_data: request_data.take().expect(
                                "request data is present until the body stage",
                            ),
                        }
                    }),
                );
            }
        }

        if let Some(request) = request_data.take() {
            backfill_pending_facts_owned(&request_id, request);
        }

        Ok(match outcome {
            VerdictOutcome::Continue | VerdictOutcome::Deferred => {
                RequestPluginResult::Continue
            },
            VerdictOutcome::Skipped => RequestPluginResult::Skipped,
            VerdictOutcome::Respond(_) => {
                unreachable!("handled above")
            },
        })
    }

    fn handle_request_body(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<Option<HttpResponse>> {
        let Some(request_id) = ctx.state.request_id.clone() else {
            return Ok(None);
        };
        // Take the entry out: every path below either completes it (and
        // leaves it out) or re-inserts it for the next chunk.
        let mut entry = match DEFERRED_BODY.remove(&request_id).map(|e| e.1) {
            Some(entry) => entry,
            None => {
                // h2/h3 GET/HEAD: the verdict was parked because the headers
                // could not tell whether a body would follow.
                if let Some((_, (created_at, dv))) =
                    LAZY_WAF_STAGE.remove(&request_id)
                {
                    let timeout = effective_body_stage_timeout(
                        dv.context.as_ref().map(|c| c.body_stage_timeout_secs),
                        Some(self.body_stage_timeout.as_secs() as i64),
                    ) as u64;
                    DeferredBody {
                        buffer: BytesMut::new(),
                        passthrough: false,
                        inspect: true,
                        log_prefix: LogBodyPrefix::new(log_body_limit()),
                        deferred: Some(dv),
                        created_at,
                        deadline: Instant::now() + Duration::from_secs(timeout),
                    }
                } else {
                    // The stage expired (see `sweep_stale_access`): the body
                    // that arrives now can no longer be inspected, so it must
                    // not reach the upstream. Reject instead of silently
                    // passing it through.
                    let expired = SWEPT_BODIES
                        .get(&request_id)
                        .map(|expires| *expires.value());
                    if let Some(expires) = expired
                        && Instant::now() < expires
                    {
                        warn!(
                            request_id = %request_id,
                            "body arrived after its stage expired; rejecting"
                        );
                        return Ok(Some(
                            HttpResponse::builder(
                                http::StatusCode::REQUEST_TIMEOUT,
                            )
                            .no_store()
                            .finish(),
                        ));
                    }
                    SWEPT_BODIES.remove(&request_id);
                    return Ok(None);
                }
            },
        };
        // Body staging is the one WAF stage that can hold megabytes per
        // in-flight request, so it gets its own module and method row.
        let _body_timer = pingwaf_profiler::timed_method(
            pingwaf_profiler::Method::WafBodyRead,
        );
        let staged_bytes =
            entry.buffer.len() + body.as_ref().map_or(0, |chunk| chunk.len());
        let _body_memory = pingwaf_profiler::track_method_memory(
            pingwaf_profiler::Method::WafBodyRead,
            staged_bytes as u64,
        );
        // Fail-open deadline: while still withholding bytes, an entry past
        // its deadline releases everything buffered (plus the current
        // chunk) to the upstream un-inspected and the entry is dropped, so
        // the rest of the body flows through untouched. Without this a
        // slow-drip client could pin an upstream connection indefinitely.
        if entry.inspect
            && !entry.passthrough
            && Instant::now() >= entry.deadline
        {
            let observing = entry
                .deferred
                .as_ref()
                .is_some_and(|deferred| deferred.observe);
            if body_stage_rejects(self.body_stage_policy, observing) {
                warn!(
                    request_id = %request_id,
                    "body stage timeout; rejecting (strict policy)"
                );
                return Ok(Some(
                    HttpResponse::builder(http::StatusCode::REQUEST_TIMEOUT)
                        .no_store()
                        .finish(),
                ));
            }
            warn!(
                request_id = %request_id,
                "body stage timeout; flushing withheld body upstream (fail-open)"
            );
            // The header phase may already have decided Block/Challenge and
            // only deferred it for a body-based allow rule. If the body stage
            // times out, the allow rule can no longer flip that decision:
            // re-evaluate the headers and enforce the fallback instead of
            // forwarding a known-bad request upstream.
            let mut fallback_counted = false;
            if let Some(dv) = entry.deferred.as_ref()
                && dv.header_block
            {
                let outcome = self.enforce_verdict(
                    PingWafAgent::instance().as_ref(),
                    &dv.site_id,
                    &request_id,
                    &dv.host,
                    &dv.request_data,
                    &dv.choice,
                    dv.context.as_ref(),
                    dv.observe,
                    dv.skip_challenge,
                    false,
                    false,
                );
                if let VerdictOutcome::Respond(response) = outcome {
                    return Ok(Some(with_server_timing(
                        response,
                        ctx,
                        session,
                        Instant::now(),
                    )));
                }
                fallback_counted = true;
            }
            if let Some(agent) = PingWafAgent::instance()
                && let Some(dv) = entry.deferred.as_ref()
            {
                // A security event was emitted for this request, so its
                // access entry must survive the static-asset log filter
                // even though the request itself continues (fail-open).
                mark_waf_triggered(&request_id);
                agent.log_security_event(SecurityEvent {
                    site_id: dv.site_id.clone(),
                    request_id: request_id.clone(),
                    client_ip: dv.request_data.client_ip.clone(),
                    method: dv.request_data.method.clone(),
                    scheme: dv.request_data.scheme.clone(),
                    protocol: dv.request_data.protocol.clone(),
                    host: dv.host.clone(),
                    path: dv.request_data.path.clone(),
                    query_string: dv.request_data.query.clone(),
                    rule_id: String::new(),
                    enforced_rule_id: String::new(),
                    rule_name: String::new(),
                    event_type: "body_stage_timeout".to_string(),
                    action: "pass".to_string(),
                    score: 0,
                    details: "withheld request body timed out; released \
                              to the upstream un-inspected"
                        .to_string(),
                    response_status: 0,
                    user_agent: dv
                        .request_data
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default(),
                    country_code: dv
                        .request_data
                        .country_code
                        .clone()
                        .unwrap_or_default(),
                    matched_tags: Vec::new(),
                    // The WAF runs before the OIDC plugin, so no session has
                    // named the caller yet: an event raised here is anonymous by
                    // construction. The access log, written on the response, is
                    // where the identity appears.
                    user_identity: String::new(),
                });
            }
            if !fallback_counted && let Some(agent) = PingWafAgent::instance() {
                // The request phase deferred its count to the body phase;
                // this timeout is the body phase's final word.
                agent.record_request(false);
            }
            let (log_body, log_body_size, log_truncated) =
                entry.log_prefix.finish();
            amend_pending_access_body(
                &request_id,
                log_body,
                log_body_size,
                log_truncated,
            );
            let staged = std::mem::take(&mut entry.buffer).freeze();
            if !staged.is_empty() || body.is_some() {
                let mut out = staged.to_vec();
                if let Some(chunk) = body.as_deref() {
                    out.extend_from_slice(chunk);
                }
                *body = Some(Bytes::from(out));
            }
            return Ok(None);
        }
        if let Some(chunk) = body.as_deref() {
            entry.log_prefix.absorb(chunk);
        }

        if !end_of_stream {
            if let Some(chunk) = body.as_deref() {
                match stage_chunk(
                    self.max_body_size,
                    entry.inspect,
                    &mut entry.passthrough,
                    &mut entry.buffer,
                    Some(chunk),
                ) {
                    StageAction::Withhold => {
                        // An empty chunk: pingora skips it entirely, so
                        // the upstream stays byte-silent and keeps its
                        // end-of-body state. Never `None` — that would
                        // truncate the upstream request.
                        *body = Some(Bytes::new());
                    },
                    StageAction::Flush(staged) => {
                        let observing = entry
                            .deferred
                            .as_ref()
                            .is_some_and(|deferred| deferred.observe);
                        if body_stage_rejects(self.body_stage_policy, observing)
                        {
                            warn!(
                                request_id = %request_id,
                                "body exceeded the inspection cap; rejecting (strict policy)"
                            );
                            return Ok(Some(
                                HttpResponse::builder(
                                    http::StatusCode::PAYLOAD_TOO_LARGE,
                                )
                                .no_store()
                                .finish(),
                            ));
                        }
                        warn!(
                            request_id = %request_id,
                            "body exceeded the inspection cap; only the prefix is inspected"
                        );
                        if let Some(agent) = PingWafAgent::instance()
                            && let Some(dv) = entry.deferred.as_ref()
                        {
                            // Same invariant as body_stage_timeout: a
                            // security event pins the access entry against
                            // the static-asset log filter.
                            mark_waf_triggered(&request_id);
                            agent.log_security_event(body_prefix_event(
                                dv,
                                &request_id,
                                "request body exceeded max_body_size; only the prefix was inspected",
                            ));
                        }
                        // The cap was hit mid-body: what is staged (prefix
                        // plus this chunk) is inspected once, here, while
                        // the upstream still has no body byte; the rest of
                        // the body then flows through untouched.
                        if let Some(dv) = entry.deferred.as_mut() {
                            dv.request_data.body = Some(staged.clone());
                            let agent = PingWafAgent::instance();
                            let (log_body, log_body_size, log_truncated) =
                                entry.log_prefix.finish();
                            amend_pending_access_body(
                                &request_id,
                                log_body,
                                log_body_size,
                                log_truncated,
                            );
                            let outcome = self.enforce_verdict(
                                agent.as_ref(),
                                &dv.site_id,
                                &request_id,
                                &dv.host,
                                &dv.request_data,
                                &dv.choice,
                                dv.context.as_ref(),
                                dv.observe,
                                dv.skip_challenge,
                                // The body phase is the final verdict: it
                                // logs and counts here, exactly once.
                                false,
                                false,
                            );
                            if let VerdictOutcome::Respond(response) = outcome {
                                return Ok(Some(with_server_timing(
                                    response,
                                    ctx,
                                    session,
                                    Instant::now(),
                                )));
                            }
                            // The verdict passed: hand the staged bytes
                            // over and stop withholding. The entry is done
                            // — its log capture is amended and the rest of
                            // the body flows through — so it is dropped
                            // instead of re-inserted; later chunks (and the
                            // end-of-stream call) find no entry and pass
                            // through untouched.
                            *body = Some(staged);
                            return Ok(None);
                        }
                        // An inspect entry without a verdict snapshot
                        // cannot exist, but fall through to passthrough
                        // semantics if it ever does.
                        entry.passthrough = true;
                    },
                    StageAction::PassThrough => {},
                }
            } else if entry.inspect && !entry.passthrough {
                // A body chunk was expected but nothing arrived; keep
                // staging.
                *body = Some(Bytes::new());
            }
            DEFERRED_BODY.insert(request_id, entry);
            return Ok(None);
        }

        // Completion: the client is done sending. Log capture and — for
        // staged bodies — the full-body verdict run once, then the entry
        // is gone.
        let (log_body, log_body_size, log_body_truncated) =
            entry.log_prefix.finish();
        amend_pending_access_body(
            &request_id,
            log_body,
            log_body_size,
            log_body_truncated,
        );
        if entry.inspect && !entry.passthrough {
            if let Some(chunk) = body.as_deref() {
                entry.buffer.extend_from_slice(chunk);
            }
            let full = std::mem::take(&mut entry.buffer).freeze();
            let agent = PingWafAgent::instance();
            if let Some(dv) = entry.deferred.as_mut() {
                dv.request_data.body = Some(full.clone());
                let outcome = self.enforce_verdict(
                    agent.as_ref(),
                    &dv.site_id,
                    &request_id,
                    &dv.host,
                    &dv.request_data,
                    &dv.choice,
                    dv.context.as_ref(),
                    dv.observe,
                    dv.skip_challenge,
                    // The body phase is the final verdict: it logs and
                    // counts here, exactly once.
                    false,
                    false,
                );
                // The block page goes back through the proxy; the
                // staged body is dropped with the aborted upstream
                // exchange — the source never saw a byte of it.
                if let VerdictOutcome::Respond(response) = outcome {
                    return Ok(Some(with_server_timing(
                        response,
                        ctx,
                        session,
                        Instant::now(),
                    )));
                }
            }
            // Passed: hand the complete body upstream in one write, which
            // also carries the end-of-body flag.
            *body = Some(full);
            return Ok(None);
        }
        // Log-only or already-passthrough entries left the chunk (if any)
        // untouched.
        Ok(None)
    }

    fn handle_upstream_response(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        let status = upstream_response.status.as_u16();

        // Informational responses are not final responses.
        if status < 200 {
            return Ok(ResponsePluginResult::Unchanged);
        }

        traffic::record_origin(ctx, status);

        // Consume the pending state exactly once. Requests served
        // locally or from cache do not require response accounting.
        let pending = ctx
            .features
            .as_mut()
            .and_then(|features| features.plugin_state.as_mut())
            .and_then(|states| states.remove(RESPONSE_RATE_STATE_KEY))
            .and_then(|state| state.downcast::<PendingResponseRates>().ok());

        let Some(pending) = pending else {
            return Ok(ResponsePluginResult::Unchanged);
        };

        let now = unix_now();

        for rule in &pending.rules {
            if self.rate_counters.count_response(rule, status, now) {
                debug!(
                    rule_id = %rule.rule_id,
                    status = status,
                    threshold = rule.threshold,
                    period_secs = rule.period_secs,
                    mitigation_secs = rule.mitigation_secs,
                    "response rate limit threshold exceeded"
                );

                Self::log_response_rate_event(
                    &pending,
                    rule,
                    status,
                    ctx.state.user_identity.as_deref().unwrap_or_default(),
                );
            }
        }

        // Return the original upstream response unchanged.
        // Mitigation is evaluated on subsequent requests.
        Ok(ResponsePluginResult::Unchanged)
    }

    async fn handle_response(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        // Runs after `handle_cache_headers`, which stamped the same phase
        // into `x-cache-status`: the phase is final here, and this is the
        // only stage where the cache state is reachable (the body stage has
        // no cache accessor).
        let cache_status = if session.cache.enabled() {
            session.cache.phase().as_str().to_string()
        } else {
            String::new()
        };
        // Every response that passed through the WAF carries the timings,
        // including ones the plugin answers itself (block/challenge).
        let timing = server_timing_value(
            waf_processing_ms(ctx),
            ctx.timing
                .upstream_processing
                .map(|value| value.max(0) as u64),
            cache_timing_desc(session),
            ctx.timing.created_at.elapsed().as_millis() as u64,
        );
        let merged = merge_server_timing(
            upstream_response
                .headers
                .get("server-timing")
                .and_then(|value| value.to_str().ok()),
            &timing,
        );
        let _ = upstream_response.insert_header("server-timing", merged);

        let Some(request_id) = ctx.state.request_id.clone() else {
            return Ok(ResponsePluginResult::Unchanged);
        };
        // Without an agent nothing was registered at request time.
        let Some(agent) = PingWafAgent::instance() else {
            return Ok(ResponsePluginResult::Unchanged);
        };
        let status = upstream_response.status.as_u16();
        let upstream_latency_ms =
            ctx.timing.upstream_processing.unwrap_or(0).max(0) as u64;
        let headers = cap_headers(upstream_response.headers.iter().filter_map(
            |(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_string(), value))
            },
        ));

        // Body-less responses (204/304, HEAD) never stream: finish them here
        // with the announced content length. Everything else is held until
        // the body phase so the log records the bytes actually sent —
        // chunked responses announce no length at all.
        enum HeaderOutcome {
            /// Entry finished at the header phase; ship these facts now.
            Immediate(ResponseFacts),
            /// Entry held for the body phase to count streamed bytes.
            Held,
        }
        let outcome = {
            let Some(mut entry) = PENDING_ACCESS.get_mut(&request_id) else {
                return Ok(ResponsePluginResult::Unchanged);
            };
            let capture_body = entry.body_limit > 0
                && should_capture_response_body(
                    &entry.method,
                    status,
                    upstream_response,
                );
            let body_less = status == 204
                || status == 304
                || entry.method.eq_ignore_ascii_case("HEAD");
            if body_less {
                HeaderOutcome::Immediate(ResponseFacts {
                    status_code: status as u32,
                    upstream_status: status as u32,
                    upstream_addr: ctx.upstream.address.clone(),
                    upstream_latency_ms,
                    headers,
                    body: None,
                    body_size: announced_body_size(upstream_response),
                    announced: 0,
                    capture_body: false,
                    abandoned: false,
                    cache_status,
                })
            } else {
                // The entry is held for the body phase, which counts the
                // streamed bytes before shipping it. The identity is written
                // now rather than there: a response whose body never reaches
                // its end-of-stream — the client vanished, the upstream died
                // mid-body — is shipped by the sweep instead, and the sweep
                // has no request context to read it from. Writing it here
                // means it survives whichever path the entry takes.
                entry.user_identity = identity_from(
                    ctx,
                    std::mem::take(&mut entry.user_identity),
                );
                entry.response = Some(ResponseFacts {
                    status_code: status as u32,
                    upstream_status: status as u32,
                    upstream_addr: ctx.upstream.address.clone(),
                    upstream_latency_ms,
                    headers,
                    body: None,
                    body_size: 0,
                    announced: announced_body_size(upstream_response),
                    capture_body,
                    abandoned: false,
                    cache_status,
                });
                HeaderOutcome::Held
            }
        };
        if let HeaderOutcome::Immediate(facts) = outcome {
            let Some((_, mut pending)) = PENDING_ACCESS.remove(&request_id)
            else {
                return Ok(ResponsePluginResult::Unchanged);
            };
            if should_skip_access_log(&agent, &pending) {
                return Ok(ResponsePluginResult::Unchanged);
            }
            pending.user_identity = identity_from(ctx, pending.user_identity);
            emit_access(&agent, &request_id, pending, facts);
        }
        Ok(ResponsePluginResult::Unchanged)
    }

    fn handle_response_body(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        let Some(request_id) = ctx.state.request_id.clone() else {
            return Ok(ResponseBodyPluginResult::Unchanged);
        };
        if end_of_stream {
            // The response is complete: take the entry and ship it.
            let Some((_, mut pending)) = PENDING_ACCESS.remove(&request_id)
            else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            pending.user_identity = identity_from(ctx, pending.user_identity);
            let Some(agent) = PingWafAgent::instance() else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            let Some(mut facts) = pending.response.take() else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            // Body content is only kept when the header phase deemed it
            // worth capturing; byte counting happens regardless.
            let limit = if facts.capture_body {
                pending.body_limit
            } else {
                0
            };
            if let Some(chunk) = body.as_ref() {
                facts.absorb(chunk, limit);
            }
            if should_skip_access_log(&agent, &pending) {
                return Ok(ResponseBodyPluginResult::Unchanged);
            }
            emit_access(&agent, &request_id, pending, facts);
            return Ok(ResponseBodyPluginResult::Unchanged);
        }
        let Some(mut entry) = PENDING_ACCESS.get_mut(&request_id) else {
            return Ok(ResponseBodyPluginResult::Unchanged);
        };
        let entry = &mut *entry;
        let Some(facts) = entry.response.as_mut() else {
            return Ok(ResponseBodyPluginResult::Unchanged);
        };
        if let Some(chunk) = body.as_ref() {
            facts.absorb_held(chunk, entry.body_limit, &mut entry.body_charge);
        }
        Ok(ResponseBodyPluginResult::Unchanged)
    }
}

register_plugin!("waf", WafPlugin);

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pingap_core::PluginStep;
    use pingap_util::base64_encode;
    use pingora::proxy::Session;
    use pingwaf_agent::cache::RuleCache;
    use pingwaf_agent::cache::WafRule;
    use pingwaf_agent::client::ControlPlaneClient;
    use pingwaf_agent::config::AgentConfig;
    use pingwaf_agent::heartbeat::MetricsCollector;
    use pingwaf_challenge::ClearanceLevel;
    use pingwaf_proto::control_plane as proto;
    use tokio_test::io::Builder;

    #[test]
    fn deferred_body_entry_limit_tracks_the_per_request_cap() {
        assert_eq!(deferred_body_max_entries(64 * 1024), 1024);
        assert_eq!(deferred_body_max_entries(8 * 1024 * 1024), 8);
        assert_eq!(deferred_body_max_entries(0), 1024);
        assert_eq!(deferred_body_max_entries(usize::MAX), 1);
    }

    #[test]
    fn identical_ip_ranges_share_one_compiled_instance() {
        let a = vec!["10.0.0.0/24".to_string(), "192.168.1.1".to_string()];
        // Same content, different vector instances (what two sites carry).
        let b = vec!["10.0.0.0/24".to_string(), "192.168.1.1".to_string()];
        let shared_a = shared_ip_rules(&a);
        let shared_b = shared_ip_rules(&b);
        assert!(Arc::ptr_eq(&shared_a, &shared_b));
        assert!(Arc::strong_count(&shared_a) > 1);

        // A different set must not share.
        let c = vec!["10.0.1.0/24".to_string()];
        assert!(!Arc::ptr_eq(&shared_a, &shared_ip_rules(&c)));
        // Whitespace-only differences normalise to the same content.
        let a_trimmed =
            vec![" 10.0.0.0/24 ".to_string(), " 192.168.1.1 ".to_string()];
        assert!(Arc::ptr_eq(&shared_a, &shared_ip_rules(&a_trimmed)));
    }

    #[test]
    fn acme_exemption_requires_a_token_shape() {
        assert!(is_acme_challenge_path(
            "/.well-known/acme-challenge/LoqXcYV8-q"
        ));
        assert!(!is_acme_challenge_path("/.well-known/acme-challenge/"));
        assert!(!is_acme_challenge_path(
            "/.well-known/acme-challenge/../../admin"
        ));
        assert!(!is_acme_challenge_path("/.well-known/acme-challenge/x%2Fy"));
        assert!(!is_acme_challenge_path("/other"));
    }

    #[test]
    fn request_body_staging_withholds_until_the_cap() {
        let mut passthrough = false;
        let mut buffer = BytesMut::new();

        // Chunks accumulate in the buffer and are withheld from the
        // upstream (the caller replaces the outgoing chunk with an empty
        // one).
        assert!(matches!(
            stage_chunk(
                10,
                true,
                &mut passthrough,
                &mut buffer,
                Some(b"12345".as_slice())
            ),
            StageAction::Withhold
        ));
        assert!(matches!(
            stage_chunk(
                10,
                true,
                &mut passthrough,
                &mut buffer,
                Some(b"6789".as_slice())
            ),
            StageAction::Withhold
        ));
        assert_eq!(&buffer[..], b"123456789");
        assert!(!passthrough);

        // Crossing the cap flushes prefix plus current chunk as one piece
        // and switches the entry to passthrough.
        let StageAction::Flush(staged) = stage_chunk(
            10,
            true,
            &mut passthrough,
            &mut buffer,
            Some(b"0123".as_slice()),
        ) else {
            panic!("expected a flush once the cap is crossed");
        };
        assert_eq!(&staged[..], b"1234567890123");
        assert!(passthrough);
        assert!(buffer.is_empty());

        // Later chunks flow through untouched.
        assert!(matches!(
            stage_chunk(
                10,
                true,
                &mut passthrough,
                &mut buffer,
                Some(b"x".as_slice())
            ),
            StageAction::PassThrough
        ));
    }

    #[test]
    fn request_body_staging_is_skipped_for_log_only_entries() {
        let mut passthrough = false;
        let mut buffer = BytesMut::new();
        assert!(matches!(
            stage_chunk(
                10,
                false,
                &mut passthrough,
                &mut buffer,
                Some(b"data".as_slice())
            ),
            StageAction::PassThrough
        ));
        assert!(buffer.is_empty());
        assert!(!passthrough);
    }

    #[test]
    fn test_waf_params() {
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(
                r###"
mode = "block"
paranoia_level = 3
anomaly_threshold = 30
detections = ["sqli", "xss", "rce", "lfi", "ssrf"]
ml_enabled = true
ml_threshold = 0.75
"###,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(WafMode::Block, plugin.mode);
        assert_eq!(3, plugin.paranoia_level);
        assert_eq!(30, plugin.anomaly_threshold);
        assert!(plugin.ml_enabled);
        assert_eq!(5, plugin.detections.len());
        assert_eq!(PluginStep::EarlyRequest, plugin.plugin_step);
    }

    fn cache_waf_config(
        advanced_mode: bool,
        monitor_categories: Vec<String>,
        monitor_stacks: Vec<String>,
    ) -> CacheWafConfig {
        CacheWafConfig {
            crs_mode: String::new(),
            enabled: true,
            mode: CacheWafMode::Block,
            paranoia_level: 2,
            sqli_detection: true,
            xss_detection: true,
            rce_detection: true,
            lfi_detection: true,
            ssrf_detection: true,
            auto_ban: None,
            bot_detection: true,
            custom_rules: Vec::new(),
            managed_overrides: Vec::new(),
            rule_exceptions: Vec::new(),
            ml_enabled: false,
            ml_model_path: String::new(),
            ml_threshold: 0.0,
            anomaly_threshold: 0,
            advanced_mode,
            monitor_categories,
            monitor_stacks,
            monitor_managed_rules: Vec::new(),
            body_stage_timeout_secs: 30,
        }
    }

    /// A minimal site: the WAF config carries the knobs under test,
    /// everything else is empty/disabled.
    fn site_rules(waf: Option<CacheWafConfig>) -> CacheSiteRules {
        CacheSiteRules {
            site_id: "site-1".into(),
            domain: "example.com".into(),
            alternate_domains: Vec::new(),
            status: pingwaf_agent::cache::SiteStatus::Active,
            downstream_timeout_secs: 60,
            waf_config: waf,
            ip_groups: Vec::new(),
            rate_limit_rules: Vec::new(),
            ip_access_rules: Vec::new(),
            geo_config: None,
            cache_rules: Vec::new(),
            challenge_config: None,
            rewrite_rules: Vec::new(),
            error_pages: Vec::new(),
            ssl_config: None,
            upstreams: Vec::new(),
            routes: Vec::new(),
            bot_protection: None,
            basic_auth: None,
            observation_mode: false,
            cache_settings: None,
            forwarded_headers: None,
            proxy_trust: pingwaf_agent::cache::ProxyTrustConfig {
                enabled: false,
                header: String::new(),
                last_hop_only: true,
                trusted_ranges: Vec::new(),
            },
            response_replace: None,
            ai_crawl: None,
            oidc: None,
            path_exceptions: Vec::new(),
        }
    }

    /// Guards a standalone WAF plugin would use for a mint, with the
    /// difficulty pinned at `base` so a test can assert what the page says.
    fn test_mint_fallback(base: u32) -> ChallengeLimits {
        ChallengeLimits::standalone(
            base,
            base,
            DEFAULT_ISSUE_LIMIT_PER_MIN,
            DEFAULT_VERIFY_LIMIT_PER_MIN,
        )
    }

    fn probe(query: &str) -> RequestData {
        RequestData {
            method: "GET".into(),
            path: "/page".into(),
            query: query.into(),
            headers: vec![
                ("User-Agent".into(), "Mozilla/5.0".into()),
                ("Host".into(), "bench.example.net".into()),
            ],
            host: "bench.example.net".into(),
            body: None,
            client_ip: "203.0.113.10".into(),
            country_code: None,
            scheme: "https".into(),
            protocol: "HTTP/1.1".into(),
        }
    }

    #[test]
    fn site_engine_advanced_mode_enables_strict_rules() {
        // The freemarker EL probe only fires at the strict level, so a block
        // on it proves the site switch reached the engine level knob.
        let query =
            r#"tpl=${"freemarker.template.utility.Execute"?new()("id")}"#;
        let plain = build_site_engine(
            &cache_waf_config(false, Vec::new(), Vec::new()),
            &HashMap::new(),
        );
        let advanced = build_site_engine(
            &cache_waf_config(true, Vec::new(), Vec::new()),
            &HashMap::new(),
        );
        assert_ne!(
            plain.inspect(&probe(query)).action,
            WafAction::Block,
            "details: {}",
            plain.inspect(&probe(query)).details
        );
        assert_eq!(advanced.inspect(&probe(query)).action, WafAction::Block);
    }

    #[test]
    fn site_engine_honours_monitor_managed_rules() {
        // The scanner UA only fires PINGWAF-1010; downgrading that one rule
        // id must turn the Block into a Monitor.
        let mut r = probe("/");
        r.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("User-Agent"));
        r.headers.push(("User-Agent".into(), "sqlmap/1.7".into()));
        let enforcing = build_site_engine(
            &cache_waf_config(false, Vec::new(), Vec::new()),
            &HashMap::new(),
        );
        assert_eq!(enforcing.inspect(&r).action, WafAction::Block);

        let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
        cfg.monitor_managed_rules =
            vec!["PINGWAF-1010".into(), "not-a-rule".into()];
        let downgraded = build_site_engine(&cfg, &HashMap::new());
        let v = downgraded.inspect(&r);
        assert_eq!(v.action, WafAction::Monitor, "details: {}", v.details);
        assert!(v.matched_rules.contains(&"PINGWAF-1010".to_string()));
    }

    /// The site-level posture reaches the plugin: a row with `mode=monitor`
    /// selects the site engine and its mode, while a site without a posture
    /// row falls back to the plugin-level base engine (whose generated config
    /// states the documented monitor default, not the old fail-closed block).
    #[test]
    fn site_level_mode_reaches_the_engine() {
        let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
        cfg.mode = CacheWafMode::Monitor;
        cfg.custom_rules =
            vec![custom_rule("block-it", CacheWafMode::Block, "blocked")];
        let rules = site_rules(Some(cfg));
        let ctx = SiteContext::build(&rules);
        assert!(!ctx.waf_auto_ban_enforcing);
        assert!(matches!(ctx.choice(&rules), EngineChoice::Site(_)));

        let no_posture = site_rules(None);
        let base = SiteContext::build(&no_posture);
        assert!(!base.waf_auto_ban_enforcing);
        assert!(matches!(base.choice(&no_posture), EngineChoice::Base));
    }

    fn custom_rule(id: &str, mode: CacheWafMode, needle: &str) -> WafRule {
        WafRule {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            expression: format!(
                r#"http.request.uri.query contains "{needle}""#
            ),
            action: CacheWafAction::Block,
            severity: 3,
            tags: Vec::new(),
            enabled: true,
            mode,
            priority: 0,
        }
    }

    /// Old agents or restored backups can still carry `allow + off`; dropping
    /// it would silently turn the whitelist back into a block.
    #[test]
    fn site_custom_waf_rule_can_reference_named_ip_group() {
        let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
        let mut rule =
            custom_rule("trusted-only", CacheWafMode::Block, "unused");
        rule.expression =
            r#"ip.src in ip.src.group("trusted_networks")"#.to_string();
        cfg.custom_rules = vec![rule];
        let groups = HashMap::from([(
            "trusted_networks".to_string(),
            vec!["203.0.113.0/24".to_string()],
        )]);

        let engine = build_site_engine(&cfg, &groups);
        assert_eq!(
            engine.inspect(&probe("/")).action,
            WafAction::Block,
            "the custom WAF rule should match a member of the named group"
        );
    }

    #[test]
    fn legacy_allow_off_still_whitelists() {
        let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
        let mut allow =
            custom_rule("legacy-allow", CacheWafMode::Off, "allowmark");
        allow.action = CacheWafAction::Allow;
        cfg.custom_rules = vec![
            allow,
            custom_rule("block-same", CacheWafMode::Block, "allowmark"),
        ];
        let engine = build_site_engine(&cfg, &HashMap::new());
        let verdict = engine.inspect(&probe("?q=allowmark"));
        assert_eq!(verdict.action, WafAction::Pass);
    }

    #[test]
    fn off_rules_are_not_compiled_or_evaluated() {
        let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
        cfg.custom_rules = vec![
            custom_rule("rule-off", CacheWafMode::Off, "offmark"),
            custom_rule("rule-monitor", CacheWafMode::Monitor, "monmark"),
            custom_rule("rule-block", CacheWafMode::Block, "blkmark"),
        ];
        let engine = build_site_engine(&cfg, &HashMap::new());

        // Off rule: its payload must not match — no rule id in the verdict
        // and no enforcement outcome.
        let v = engine.inspect(&probe("?q=offmark"));
        assert!(
            !v.matched_rules.iter().any(|id| id == "rule-off"),
            "off rule was evaluated: {}",
            v.details
        );
        assert_ne!(v.action, WafAction::Block, "details: {}", v.details);

        // Monitor rule: still detected (feeds score/events) but downgraded
        // — the hit never enforces the rule's own Block action.
        let v = engine.inspect(&probe("?q=monmark"));
        assert!(v.matched_rules.contains(&"rule-monitor".to_string()));
        assert_eq!(v.action, WafAction::Monitor, "details: {}", v.details);

        // Block rule: fully enforced.
        let v = engine.inspect(&probe("?q=blkmark"));
        assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    }

    #[test]
    fn body_policies_parse_with_safe_defaults() {
        assert_eq!(BodyStagePolicy::parse(""), BodyStagePolicy::Balanced);
        assert_eq!(BodyStagePolicy::parse("STRICT"), BodyStagePolicy::Strict);
        assert_eq!(
            BodyStagePolicy::parse("fail-closed"),
            BodyStagePolicy::Strict
        );
        assert_eq!(
            EncodedBodyPolicy::parse(""),
            EncodedBodyPolicy::InspectWire
        );
        assert_eq!(
            EncodedBodyPolicy::parse("reject"),
            EncodedBodyPolicy::Reject
        );
    }

    #[test]
    fn body_inspection_event_names_the_reason() {
        let pass = |details: &str| WafVerdict {
            action: WafAction::Pass,
            score: 0,
            matched_rules: Vec::new(),
            enforced_rule_id: None,
            details: details.to_string(),
            breakdown: ScoreBreakdown::clean(),
        };
        assert_eq!(WafPlugin::body_inspection_event(&pass("")), None);
        assert_eq!(
            WafPlugin::body_inspection_event(&pass(
                "body=uninspected(unsupported-content-encoding:br)"
            )),
            Some("body_encoded_uninspected")
        );
        assert_eq!(
            WafPlugin::body_inspection_event(&pass(
                "body=prefix(checked=1048576, reason=DecompressedCap)"
            )),
            Some("body_expanded_cap")
        );
        assert_eq!(
            WafPlugin::body_inspection_event(&pass(
                "request=truncated(query-params,value-len)"
            )),
            Some("body_scan_truncated")
        );
        assert_eq!(
            WafPlugin::body_inspection_event(&pass("request=deadline")),
            Some("body_scan_deadline")
        );
    }

    #[test]
    fn truncated_body_policy_parses() {
        assert_eq!(
            TruncatedBodyPolicy::parse(""),
            TruncatedBodyPolicy::Monitor
        );
        assert_eq!(
            TruncatedBodyPolicy::parse("monitor"),
            TruncatedBodyPolicy::Monitor
        );
        assert_eq!(
            TruncatedBodyPolicy::parse("reject"),
            TruncatedBodyPolicy::Reject
        );
        assert_eq!(
            TruncatedBodyPolicy::parse("FAIL-CLOSED"),
            TruncatedBodyPolicy::Reject
        );
        // Unknown values fail closed: `strict` is the natural typo for a
        // fail-closed policy and used to select `monitor`, the opposite.
        assert_eq!(
            TruncatedBodyPolicy::parse("strict"),
            TruncatedBodyPolicy::Reject
        );
        assert_eq!(
            TruncatedBodyPolicy::parse("rejcet"),
            TruncatedBodyPolicy::Reject
        );
    }

    /// The 413 gate: rejection only when a policy asks for it, never for a
    /// block verdict and never in observation mode (review of 0.32.33, H2).
    #[test]
    fn truncated_requests_are_rejected_only_when_the_policy_says_so() {
        use BodyStagePolicy::{Balanced, Strict};
        use TruncatedBodyPolicy::{Monitor as TruncMon, Reject};

        // Default policy, block-mode site: forward with an event.
        assert!(!truncated_request_rejects(TruncMon, Balanced, false, false));
        // Either knob rejects.
        assert!(truncated_request_rejects(Reject, Balanced, false, false));
        assert!(truncated_request_rejects(TruncMon, Strict, false, false));
        // A block verdict keeps its own page.
        assert!(!truncated_request_rejects(Reject, Strict, true, false));
        // Observation mode forwards even under the strictest combination.
        assert!(!truncated_request_rejects(Reject, Strict, false, true));
    }

    /// Body-stage failures follow the same rule: observation mode releases
    /// what it staged instead of answering 408/413.
    #[test]
    fn body_stage_never_rejects_in_observation_mode() {
        use BodyStagePolicy::{Balanced, Strict, Throughput};

        assert!(body_stage_rejects(Strict, false));
        assert!(!body_stage_rejects(Strict, true));
        assert!(!body_stage_rejects(Balanced, false));
        assert!(!body_stage_rejects(Throughput, false));
    }

    #[test]
    fn body_and_encoded_policies_fail_closed_on_unknown_values() {
        assert_eq!(BodyStagePolicy::parse(""), BodyStagePolicy::Balanced);
        assert_eq!(BodyStagePolicy::parse("strictt"), BodyStagePolicy::Strict);
        assert_eq!(
            EncodedBodyPolicy::parse(""),
            EncodedBodyPolicy::InspectWire
        );
        assert_eq!(
            EncodedBodyPolicy::parse("rejcet"),
            EncodedBodyPolicy::Reject
        );
    }

    #[test]
    fn engine_event_type_follows_matched_rule() {
        let verdict = |ids: Vec<String>| WafVerdict {
            action: WafAction::Block,
            score: 10,
            matched_rules: ids.clone(),
            enforced_rule_id: ids.first().cloned(),
            details: String::new(),
            breakdown: ScoreBreakdown::clean(),
        };
        assert_eq!(
            WafPlugin::engine_event_type(&verdict(vec!["PINGWAF-1010".into()])),
            "managed"
        );
        assert_eq!(
            WafPlugin::engine_event_type(&verdict(vec![
                "site-rule-uuid".into()
            ])),
            "waf"
        );
        assert_eq!(WafPlugin::engine_event_type(&verdict(Vec::new())), "waf");
    }

    #[test]
    fn parse_monitor_managed_rules_drops_unknown_ids() {
        let parsed = parse_monitor_managed_rules(&[
            "PINGWAF-1010".to_string(),
            "PINGWAF-1002".to_string(),
            "PINGWAF-9999".to_string(),
            String::new(),
        ]);
        assert_eq!(
            parsed,
            ["PINGWAF-1010".to_string(), "PINGWAF-1002".to_string()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn site_engine_monitor_categories_downgrade_to_monitor() {
        let engine = build_site_engine(
            &cache_waf_config(false, vec!["sqli".into()], Vec::new()),
            &HashMap::new(),
        );
        let v = engine.inspect(&probe("id=1' OR 1=1 --"));
        assert_eq!(v.action, WafAction::Monitor, "details: {}", v.details);
    }

    #[test]
    fn site_engine_toml_monitor_keys_flow_into_the_engine() {
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(
                r###"
mode = "block"
monitor_categories = ["sqli", "bogus"]
monitor_stacks = ["java"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let engine = plugin.engine.read().unwrap_or_else(|e| e.into_inner());
        let sqli = engine.inspect(&probe("id=1' OR 1=1 --"));
        assert_eq!(
            sqli.action,
            WafAction::Monitor,
            "details: {}",
            sqli.details
        );
    }

    #[tokio::test]
    async fn toml_advanced_mode_enables_strict_rules_and_body() {
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(
                r###"
mode = "block"
advanced_mode = true
"###,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(plugin.inspect_body, "advanced mode implies body inspection");
        let engine = plugin.engine.read().unwrap_or_else(|e| e.into_inner());
        let tpl = engine.inspect(&probe(
            r#"tpl=${"freemarker.template.utility.Execute"?new()("id")}"#,
        ));
        assert_eq!(
            tpl.action,
            WafAction::Block,
            "strict-only rules must be active, details: {}",
            tpl.details
        );
    }

    #[tokio::test]
    async fn test_blocks_sqli() {
        let _agent_lock = lock_agent().await;
        // Start from no instance: a leftover agent from a sibling test
        // would otherwise observe (and count) this request.
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected a block response");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
        // The block page carries the same timing header as a proxied response.
        let timing = resp
            .headers
            .as_ref()
            .unwrap()
            .iter()
            .find(|(name, _)| name.as_str() == "server-timing")
            .map(|(_, value)| value.to_str().unwrap().to_string())
            .expect("server-timing on a block page");
        assert!(timing.contains("waf;dur="), "{timing}");
        assert!(timing.contains("total;dur="), "{timing}");
    }

    /// Reads one header off a generated response.
    fn mitigated_of(resp: &HttpResponse) -> Option<String> {
        resp.headers.as_ref().and_then(|headers| {
            headers
                .iter()
                .find(|(name, _)| name.as_str() == "x-pingwaf-mitigated")
                .map(|(_, value)| {
                    value.to_str().unwrap_or_default().to_string()
                })
        })
    }

    /// D26: a WAF block and an upstream 403 share the status code, so the WAF
    /// response carrying the mitigation marker is what tells them apart.
    #[tokio::test]
    async fn test_waf_block_carries_the_mitigation_header() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected a block response");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
        assert_eq!(mitigated_of(&resp).as_deref(), Some("block"));
    }

    /// D26: a clean request never carries the marker — its presence alone must
    /// mean security intervened.
    #[tokio::test]
    async fn test_a_clean_request_carries_no_mitigation_header() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let input_header =
            "GET /api/users?page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(matches!(result, RequestPluginResult::Continue));
    }

    /// D26: the marker value is a fixed vocabulary word, never a rule id,
    /// rule name or matched payload — the header must not leak what fired.
    #[test]
    fn test_the_mitigation_header_leaks_no_rule_detail() {
        let blocked = stamp_mitigated(
            block_page("req-1", "SQLi rule matched PINGWAF-1002"),
            false,
        );
        assert_eq!(mitigated_of(&blocked).as_deref(), Some("block"));

        let challenged = stamp_mitigated(
            block_page("req-2", "challenge for PINGWAF-1005"),
            true,
        );
        assert_eq!(mitigated_of(&challenged).as_deref(), Some("challenge"));

        for response in [&blocked, &challenged] {
            let headers = response.headers.as_ref().expect("headers");
            let marker_values: Vec<&str> = headers
                .iter()
                .filter(|(name, _)| name.as_str() == "x-pingwaf-mitigated")
                .map(|(_, value)| value.to_str().unwrap_or_default())
                .collect();
            // Exactly one marker, and never a rule identifier in it.
            assert_eq!(marker_values.len(), 1);
            let value = marker_values[0];
            assert!(matches!(value, "block" | "challenge"), "{value}");
            assert!(!value.contains("PINGWAF"), "{value}");
            assert!(!value.contains("1002"), "{value}");
        }
    }

    /// D26: stamping is idempotent in the on-the-wire sense — the marker is
    /// replaced, never duplicated, when a page builder already set it.
    #[test]
    fn test_stamping_replaces_a_preexisting_marker() {
        let once = stamp_mitigated(block_page("req-3", "blocked"), false);
        let twice = stamp_mitigated(once, false);
        let markers = twice
            .headers
            .as_ref()
            .expect("headers")
            .iter()
            .filter(|(name, _)| name.as_str() == "x-pingwaf-mitigated")
            .count();
        assert_eq!(markers, 1);
    }

    #[tokio::test]
    async fn test_passes_clean_request() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let input_header =
            "GET /api/users?page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(result == RequestPluginResult::Continue);
    }

    #[tokio::test]
    async fn test_blocks_body_without_content_length() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(
                r###"mode = "block"
inspect_body = true"###,
            )
            .unwrap(),
        )
        .unwrap();

        // The header shape an HTTP/2 or HTTP/3 client sends: no
        // `Content-Length` (legal — END_STREAM delimits the body) and no
        // `Transfer-Encoding` (forbidden by both protocols). The old
        // header-only `has_body` test found no body here, so the body stage
        // was never registered and `handle_request_body` had nothing to
        // inspect: the payload below reached the upstream unread.
        let input_header = "POST /api/search HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();

        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(result == RequestPluginResult::Continue);
        let request_id = ctx
            .state
            .request_id
            .clone()
            .expect("the plugin mints a request id");
        assert!(
            DEFERRED_BODY.contains_key(&request_id),
            "the body stage must be registered for a bodyless-header POST"
        );

        // The staged bytes are inspected at end of stream.
        let mut body = Some(bytes::Bytes::from_static(b"q=1' OR 1=1--"));
        let response = plugin
            .handle_request_body(&mut session, &mut ctx, &mut body, true)
            .unwrap();
        let response = response.expect("the payload should be blocked");
        assert_eq!(http::StatusCode::FORBIDDEN, response.status);
    }

    #[tokio::test]
    async fn test_body_stage_not_registered_for_a_bodyless_get() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(
                r###"mode = "block"
inspect_body = true"###,
            )
            .unwrap(),
        )
        .unwrap();

        // The other side of the balance: a GET really cannot carry a body,
        // so registering the stage for it would only cost a map insert and
        // an empty-buffer inspection per request.
        let input_header =
            "GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        let request_id = ctx.state.request_id.clone().unwrap();
        assert!(!DEFERRED_BODY.contains_key(&request_id));
    }

    #[tokio::test]
    async fn test_acme_challenge_path_is_skipped() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // A CA http-01 validation request must never be evaluated: no rule
        // run, no block page — otherwise certificates could never issue on
        // a WAF-protected site.
        let input_header = "GET /.well-known/acme-challenge/x-token HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(result == RequestPluginResult::Skipped);
    }

    /// The visitor-auth pages are skipped by the WAF, whatever any rule says.
    ///
    /// Regression: the visitor plugin runs *after* this one, so a rule that
    /// matched `/_pingwaf/login` answered the site's own front door with a
    /// block page. Found by driving the flow against a live deployment — a
    /// burst of sign-ins tripped a rule and every later visit to the login
    /// page returned 403 until the IP was unblocked by hand, which is a
    /// lockout with no way back in from the site itself.
    #[tokio::test]
    async fn test_visitor_auth_paths_are_skipped() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        for path in [
            crate::visitor_auth::LOGIN_PATH,
            crate::visitor_auth::LOGOUT_PATH,
            crate::visitor_auth::PORTAL_PATH,
            crate::visitor_auth::PASSKEY_LOGIN_PATH,
        ] {
            let input_header =
                format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let result = plugin
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            assert!(
                result == RequestPluginResult::Skipped,
                "{path} must be skipped, or a rule can lock a visitor out"
            );
        }

        // Nothing else under the prefix is skipped. A prefix test would hand
        // `/_pingwaf/anything` — and `/_pingwaf/../admin`, which most origins
        // normalise back — to the upstream with no rule evaluation, on every
        // site. Found by driving the login flow against a live deployment: on a
        // site with no login page, `/_pingwaf/anything` reached the origin
        // while `/.env` was still blocked.
        for path in [
            "/_pingwaf/anything",
            "/_pingwaf/../admin",
            "/_pingwaf/",
            "/_pingwaf",
        ] {
            let input_header =
                format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let result = plugin
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            assert!(
                result != RequestPluginResult::Skipped,
                "{path} must still be evaluated: it is not an endpoint"
            );
        }

        // The site's own content is still evaluated — the skip is the auth
        // surface, not everything.
        let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(
            result != RequestPluginResult::Skipped,
            "the site's own content must still be evaluated"
        );
    }

    /// An entry whose fail-open deadline has passed releases the staged
    /// bytes (plus the current chunk) to the upstream and is dropped: the
    /// rest of the body flows through untouched.
    #[tokio::test]
    async fn test_body_stage_timeout_fails_open() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(
                r###"mode = "block"
inspect_body = true"###,
            )
            .unwrap(),
        )
        .unwrap();

        let input_header = "POST /api/search HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        let request_id = ctx.state.request_id.clone().unwrap();
        assert!(DEFERRED_BODY.contains_key(&request_id));

        // Force the deadline into the past and drip one more chunk in.
        DEFERRED_BODY.entry(request_id.clone()).and_modify(|entry| {
            entry.deadline = Instant::now() - Duration::from_secs(1);
        });
        let mut body = Some(bytes::Bytes::from_static(b"q=1"));
        let response = plugin
            .handle_request_body(&mut session, &mut ctx, &mut body, false)
            .unwrap();
        assert!(response.is_none(), "fail-open must not answer the client");
        assert!(
            !DEFERRED_BODY.contains_key(&request_id),
            "the timed-out stage must be dropped"
        );
        assert_eq!(
            Some(&bytes::Bytes::from_static(b"q=1")),
            body.as_ref(),
            "the withheld body must be released upstream"
        );
    }

    #[test]
    fn test_stage_deadline_timeout() {
        // Unset -> 30s; a generous read timeout is capped at 30s; a shorter
        // one is kept.
        assert_eq!(Duration::from_secs(30), stage_deadline_timeout(None));
        assert_eq!(
            Duration::from_secs(30),
            stage_deadline_timeout(Some(Duration::from_secs(120)))
        );
        assert_eq!(
            Duration::from_secs(10),
            stage_deadline_timeout(Some(Duration::from_secs(10)))
        );
    }

    #[test]
    fn mode_off_site_builds_no_engine_and_chooses_disabled() {
        let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
        cfg.mode = CacheWafMode::Off;
        let rules = site_rules(Some(cfg));
        let site = SiteContext::build(&rules);

        assert!(
            site.engine.is_none(),
            "off sites must not compile a WAF engine"
        );
        assert!(matches!(site.choice(&rules), EngineChoice::Disabled));
        assert!(
            !site.inspect_body,
            "off sites must not stage a body for WAF"
        );
    }

    #[test]
    fn two_sites_keep_their_own_body_stage_timeout() {
        // Two sites compiled from their own configs resolve their own
        // stage deadline: the value lives in each site's context, not in
        // shared state, so the requests never leak into each other.
        let mut cfg_a = cache_waf_config(false, Vec::new(), Vec::new());
        cfg_a.body_stage_timeout_secs = 5;
        // Site B leaves it unset (0) — the site context must carry the
        // raw 0 so the global conf stays reachable at withholding time.
        let mut cfg_b = cache_waf_config(false, Vec::new(), Vec::new());
        cfg_b.body_stage_timeout_secs = 0;

        let site_a = SiteContext::build(&site_rules(Some(cfg_a)));
        let site_b = SiteContext::build(&site_rules(Some(cfg_b)));
        assert_eq!(5, site_a.body_stage_timeout_secs);
        assert_eq!(0, site_b.body_stage_timeout_secs);

        // The deadline each site's staged body gets is derived from its
        // own context value; the global plugin conf does not override it.
        let global = Some(10i64);
        assert_eq!(
            Duration::from_secs(5),
            Duration::from_secs(effective_body_stage_timeout(
                Some(site_a.body_stage_timeout_secs),
                global
            ) as u64)
        );
        // Site B is unset -> the global conf (10) applies, not the 30s
        // default and not site A's value.
        assert_eq!(
            Duration::from_secs(10),
            Duration::from_secs(effective_body_stage_timeout(
                Some(site_b.body_stage_timeout_secs),
                global
            ) as u64)
        );
    }

    #[test]
    fn explicit_site_timeout_wins_over_global() {
        // A site that explicitly sets 30 keeps it even when the global
        // conf asks for less.
        let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
        cfg.body_stage_timeout_secs = 30;
        let site = SiteContext::build(&site_rules(Some(cfg)));
        assert_eq!(30, site.body_stage_timeout_secs);
        assert_eq!(
            30,
            effective_body_stage_timeout(
                Some(site.body_stage_timeout_secs),
                Some(10)
            )
        );
    }

    #[test]
    fn unset_site_timeout_falls_back_to_the_global_default() {
        // No site config at all -> the site context carries the raw 0
        // ("unset"), so the plugin's global conf value is used.
        let site = SiteContext::build(&site_rules(None));
        assert_eq!(0, site.body_stage_timeout_secs);
        assert_eq!(
            10,
            effective_body_stage_timeout(
                Some(site.body_stage_timeout_secs),
                Some(10)
            )
        );
        // A request with no site context falls back to the global plugin
        // conf value; else the 30s default.
        assert_eq!(10, effective_body_stage_timeout(None, Some(10)));
        // A site value of 0 means "unset" on the wire -> global, else 30.
        assert_eq!(10, effective_body_stage_timeout(Some(0), Some(10)));
        assert_eq!(30, effective_body_stage_timeout(Some(0), None));
        // Neither site nor global -> the 30s default.
        assert_eq!(30, effective_body_stage_timeout(None, None));
        // Above the ceiling -> clamped to 30s.
        assert_eq!(30, effective_body_stage_timeout(Some(120), Some(5)));
    }

    #[tokio::test]
    async fn test_monitor_mode_does_not_block() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "monitor""###).unwrap(),
        )
        .unwrap();

        let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(result == RequestPluginResult::Continue);
    }

    #[tokio::test]
    async fn test_off_mode_skips() {
        let _agent_lock = lock_agent().await;
        PingWafAgent::set_agent_instance(None);
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "off""###).unwrap(),
        )
        .unwrap();

        let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(result == RequestPluginResult::Skipped);
    }

    /// Pushes a single-site config whose WAF engine runs in the given proto
    /// mode (0=off, 1=monitor, 2=block).
    async fn install_agent_with_site_mode(
        waf_mode: i32,
        auto_ban: Option<proto::WafAutoBan>,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: true,
                            mode: waf_mode,
                            auto_ban,
                            custom_rules: vec![proto::WafRule {
                                id: "auto-ban-test".into(),
                                name: "Auto ban test".into(),
                                expression: r#"http.request.uri.path eq "/waf-auto-ban-test""#.into(),
                                action: proto::WafAction::Block as i32,
                                mode: proto::WafMode::Block as i32,
                                severity: 1,
                                enabled: true,
                                ..Default::default()
                            }],
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                ..Default::default()
            })
            .unwrap();
        installed
    }

    /// A WAF auto-block is an artifact of the engine's block-mode
    /// configuration: once the site switches to monitor, the stale entry must
    /// not keep refusing clients. Rate-limit blocks keep enforcing.
    #[tokio::test]
    async fn test_waf_auto_block_skipped_in_site_monitor_mode() {
        let (_guard, agent, _dir) = install_agent_with_site_mode(1, None).await; // monitor
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // Left over from the site's block-mode era: skipped now.
        agent.block_ip("site-1", "203.0.113.7", None, "waf: stale rule");
        assert!(
            run_request(&plugin, "203.0.113.7").await
                == RequestPluginResult::Continue
        );

        // A rate-limit block is its own policy: still enforced.
        agent.block_ip(
            "site-1",
            "203.0.113.8",
            None,
            "rate limit: login brute force",
        );
        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "203.0.113.8").await
        else {
            panic!("expected the rate-limit block to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    }

    /// Under observation mode the engine produces no new blocks, so WAF
    /// auto-blocks must not silently keep refusing clients either.
    #[tokio::test]
    async fn test_waf_auto_block_skipped_under_observation() {
        let (_guard, agent, _dir) = install_test_agent().await;
        agent
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: true,
                            mode: 2, // block
                            ..Default::default()
                        }),
                        observation_mode: true,
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                ..Default::default()
            })
            .unwrap();
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        agent.block_ip("site-1", "203.0.113.7", None, "waf: stale rule");
        assert!(
            run_request(&plugin, "203.0.113.7").await
                == RequestPluginResult::Continue
        );
    }

    /// In enforcing block mode a WAF auto-block keeps refusing the client at
    /// the edge — the behavior the previous two tests guard the downgrade
    /// against.
    #[tokio::test]
    async fn test_waf_auto_block_enforced_in_block_mode() {
        let (_guard, agent, _dir) = install_agent_with_site_mode(2, None).await; // block
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        agent.block_ip("site-1", "203.0.113.7", None, "waf: fresh rule");
        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "203.0.113.7").await
        else {
            panic!("expected the auto-block to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    }

    #[tokio::test]
    async fn test_waf_auto_ban_threshold_and_unblock() {
        let policy = proto::WafAutoBan {
            enabled: true,
            threshold: 2,
            ..proto::WafAutoBan::RECOMMENDED
        };
        let (_guard, agent, _dir) =
            install_agent_with_site_mode(2, Some(policy)).await;
        let cache = &agent.rule_cache;
        let ip = "203.0.113.7";
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        let send_match =
            || run_path_request_from(&plugin, "/waf-auto-ban-test", ip);
        assert!(
            matches!(send_match().await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
        );
        assert!(!cache.is_ip_blocked("site-1", ip));
        assert!(
            matches!(send_match().await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
        );
        let expiry = cache.blocked_expires_at("site-1", ip);
        assert!(expiry.flatten().is_some());
        assert!(
            matches!(run_request(&plugin, ip).await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
        );
        assert_eq!(cache.blocked_expires_at("site-1", ip), expiry);
        cache.unblock_ip("site-1", ip);
        assert!(
            matches!(send_match().await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
        );
        assert!(!cache.is_ip_blocked("site-1", ip));
    }

    /// Builds one request with an explicit path and optional cookie header.
    async fn run_path_request(
        plugin: &WafPlugin,
        path: &str,
        cookie: Option<&str>,
    ) -> RequestPluginResult {
        let cookie_line = cookie
            .map(|value| format!("Cookie: {value}\r\n"))
            .unwrap_or_default();
        let input_header = format!(
            "GET {path} HTTP/1.1\r\nHost: example.com\r\n{cookie_line}\r\n"
        );
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap()
    }

    /// An engine Challenge verdict must not re-challenge a client that
    /// already holds a valid clearance: the challenge would loop forever.
    #[tokio::test]
    async fn test_engine_challenge_skipped_with_valid_clearance() {
        let (_guard, _agent, _dir) = install_test_agent().await;
        _agent
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: true,
                            mode: 2, // block
                            custom_rules: vec![proto::WafRule {
                                id: "challenge-admin".to_string(),
                                name: "challenge /admin".to_string(),
                                description: String::new(),
                                expression: r#"
                                    http.request.uri.path starts_with "/admin"
                                "#
                                .to_string(),
                                action: proto::WafAction::Challenge as i32,
                                severity: 1,
                                tags: vec!["custom".to_string()],
                                enabled: true,
                                mode: 2,
                                priority: 0,
                            }],
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                ..Default::default()
            })
            .unwrap();
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // Without a clearance the challenge page answers.
        let RequestPluginResult::Respond(resp) =
            run_path_request_from(&plugin, "/admin", "10.1.1.1").await
        else {
            panic!("expected the challenge page");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

        // With a valid clearance for this site the same request passes.
        let secret = resolve_cookie_secret("");
        let manager = CookieManager::new(secret.as_bytes(), 3600);
        let cookie = manager.issue_clearance(
            ClearanceLevel::NonInteractive,
            "example.com",
            "fingerprint",
        );
        assert!(
            run_path_request(
                &plugin,
                "/admin",
                Some(&format!("{CLEARANCE_COOKIE_NAME}={cookie}"))
            )
            .await
                == RequestPluginResult::Continue
        );

        // A clearance earned on another site must not exempt this one: the
        // cookie's site id is checked against the request's site.
        let other = manager.issue_clearance(
            ClearanceLevel::NonInteractive,
            "other.example",
            "fingerprint",
        );
        let RequestPluginResult::Respond(resp) = run_path_request(
            &plugin,
            "/admin",
            Some(&format!("{CLEARANCE_COOKIE_NAME}={other}")),
        )
        .await
        else {
            panic!("expected the cross-site clearance to be rejected");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
    }

    /// The agent instance is a process-wide global, and cargo runs a
    /// binary's tests in parallel: any test reaching the plugin's agent
    /// paths while another has an agent installed records into that
    /// agent's metrics collector. Tests touching the instance therefore
    /// serialize on this lock.
    static AGENT_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    pub(crate) async fn lock_agent() -> tokio::sync::MutexGuard<'static, ()> {
        AGENT_LOCK.lock().await
    }

    /// Install a never-connecting agent for the duration of one test,
    /// holding the agent lock so sibling tests stay off the global.
    pub(crate) async fn install_test_agent() -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            cache_dir: dir.path().to_string_lossy().to_string(),
            ..Default::default()
        };
        install_test_agent_with(config, dir).await
    }

    /// Same, with a caller-supplied config. It should point `cache_dir` at
    /// `dir` so the temporary rules are cleaned up with it.
    pub(crate) async fn install_test_agent_with(
        config: AgentConfig,
        dir: tempfile::TempDir,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let lock = lock_agent().await;
        let rule_cache =
            RuleCache::new(dir.path().to_path_buf(), "test-agent".to_string())
                .unwrap();
        let metrics = Arc::new(MetricsCollector::new());
        let client = Arc::new(ControlPlaneClient::new(
            config.clone(),
            Arc::clone(&rule_cache),
            Arc::clone(&metrics),
        ));
        let agent_id = config.resolved_agent_id();
        let agent = Arc::new(PingWafAgent {
            config,
            agent_id,
            client,
            rule_cache,
            metrics,
        });
        PingWafAgent::set_agent_instance(Some(Arc::clone(&agent)));
        (lock, agent, dir)
    }

    /// Pushes site rules to the test agent: a whitelist allow rule above a
    /// catch-all block rule for `example.com`.
    async fn install_whitelist_agent() -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        ip_access_rules: vec![
                            proto::IpAccessRule {
                                group_key: String::new(),
                                id: "allow-office".to_string(),
                                name: "office egress".to_string(),
                                ip_ranges: vec!["10.1.1.1".to_string()],
                                action: proto::IpAccessAction::IpAccessAllow
                                    as i32,
                                note: String::new(),
                                enabled: true,
                                path: "/admin".to_string(),
                                match_type: proto::PathMatchType::PathMatchPrefix
                                    as i32,
                            },
                            proto::IpAccessRule {
                                group_key: String::new(),
                                id: "block-all".to_string(),
                                name: "block everything else".to_string(),
                                ip_ranges: vec!["0.0.0.0/0".to_string()],
                                action: proto::IpAccessAction::IpAccessBlock
                                    as i32,
                                note: String::new(),
                                enabled: true,
                                path: String::new(),
                                match_type: proto::PathMatchType::PathMatchPrefix
                                    as i32,
                            },
                        ],
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        installed
    }

    /// Installs an agent whose only site is paused and carries a catch-all
    /// block rule, so the pause must win over the restriction.
    async fn install_paused_agent() -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 1, // SITE_STATUS_PAUSED
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        ip_access_rules: vec![proto::IpAccessRule {
                            group_key: String::new(),
                            id: "block-all".to_string(),
                            name: "block everything".to_string(),
                            ip_ranges: vec!["0.0.0.0/0".to_string()],
                            action: proto::IpAccessAction::IpAccessBlock as i32,
                            note: String::new(),
                            enabled: true,
                            path: String::new(),
                            match_type: proto::PathMatchType::PathMatchPrefix
                                as i32,
                        }],
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        installed
    }

    /// The access-log fact backfill: the hot path moves the request facts
    /// into the pending entry and caps the header vector in place; the cold
    /// path copies them. Both must produce the same log fields.
    #[tokio::test]
    async fn test_access_log_facts_backfill_helpers() {
        fn pending() -> PendingAccess {
            PendingAccess {
                site_id: "site-1".to_string(),
                client_ip: String::new(),
                method: String::new(),
                scheme: String::new(),
                protocol: String::new(),
                host: "example.com".to_string(),
                path: String::new(),
                query: String::new(),
                user_agent: "ua".to_string(),
                referer: "ref".to_string(),
                tls_version: String::new(),
                country_code: String::new(),
                asn: 0,
                user_identity: String::new(),
                request_headers: Vec::new(),
                request_body: None,
                request_body_size: 0,
                request_body_truncated: false,
                body_limit: 0,
                body_charge: BodyCharge::new(&PENDING_BODIES),
                response: None,
                waf_triggered: false,
                path_bypasses_challenge: false,
                path_bypasses_rate_limit: false,
                start: Instant::now(),
            }
        }
        let headers: Vec<(String, String)> = (0..100)
            .map(|i| (format!("x-h-{i:03}"), format!("v-{i}")))
            .collect();
        let expected_headers =
            cap_headers(headers.iter().map(|(n, v)| (n.clone(), v.as_str())));
        let request = RequestData {
            method: "GET".to_string(),
            path: "/waf-facts".to_string(),
            query: "probe=1".to_string(),
            headers: headers.clone(),
            host: "bench.example.net".into(),
            body: None,
            client_ip: "203.0.113.9".to_string(),
            country_code: Some("US".to_string()),
            scheme: "https".to_string(),
            protocol: "HTTP/2.0".to_string(),
        };

        register_pending_access("facts-move", pending());
        backfill_pending_facts_owned("facts-move", request.clone());
        {
            let entry = PENDING_ACCESS.get("facts-move").unwrap();
            assert_eq!("GET", entry.method);
            assert_eq!("/waf-facts", entry.path);
            assert_eq!("probe=1", entry.query);
            assert_eq!("203.0.113.9", entry.client_ip);
            assert_eq!("US", entry.country_code);
            assert_eq!("https", entry.scheme);
            assert_eq!("HTTP/2.0", entry.protocol);
            assert_eq!(expected_headers, entry.request_headers);
        }
        PENDING_ACCESS.remove("facts-move");

        register_pending_access("facts-copy", pending());
        backfill_pending_facts("facts-copy", &request);
        {
            let entry = PENDING_ACCESS.get("facts-copy").unwrap();
            assert_eq!("GET", entry.method);
            assert_eq!("/waf-facts", entry.path);
            assert_eq!(expected_headers, entry.request_headers);
        }
        PENDING_ACCESS.remove("facts-copy");
    }

    /// Early-answer paths (paused site, fail-closed edge) emit the access row
    /// before `handle_request` returns; the request facts must still be on it.
    #[tokio::test]
    async fn test_access_log_request_facts_survive_early_paths() {
        let raw = "GET /waf-facts?probe=1 HTTP/1.1\r\nHost: example.com\r\n\
                   User-Agent: e2e-agent/1.0\r\n\
                   Referer: https://ref.example/page\r\n\
                   X-Facts: yes\r\n\r\n";

        {
            let (_guard, agent, _dir) = install_paused_agent().await;
            let plugin = WafPlugin::new(
                &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
            )
            .unwrap();
            let RequestPluginResult::Respond(resp) =
                run_request_raw(&plugin, raw, "203.0.113.11").await
            else {
                panic!("expected the paused site to answer");
            };
            assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
            let entry = agent.client.pop_log().await.unwrap();
            assert_access_request_facts(&entry, "203.0.113.11");
        }

        {
            let dir = tempfile::tempdir().unwrap();
            let config = AgentConfig {
                cache_dir: dir.path().to_string_lossy().to_string(),
                fail_open: false,
                ..Default::default()
            };
            let (_guard, agent, _dir) =
                install_test_agent_with(config, dir).await;
            let plugin = WafPlugin::new(
                &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
            )
            .unwrap();
            let RequestPluginResult::Respond(resp) =
                run_request_raw(&plugin, raw, "203.0.113.12").await
            else {
                panic!("expected the fail-closed edge to refuse");
            };
            assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
            let entry = agent.client.pop_log().await.unwrap();
            assert_access_request_facts(&entry, "203.0.113.12");
        }
    }

    /// A paused site answers with a 503 maintenance page (and a Retry-After
    /// hint) instead of proxying, while still producing an access log row.
    #[tokio::test]
    async fn test_paused_site_answers_maintenance_page() {
        let (_guard, agent, _dir) = install_paused_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "203.0.113.7").await
        else {
            panic!("expected the paused site to answer");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
        let retry_after = resp.headers.as_ref().and_then(|headers| {
            headers
                .iter()
                .find(|(name, _)| name.as_str() == "retry-after")
                .map(|(_, value)| {
                    value.to_str().unwrap_or_default().to_string()
                })
        });
        assert_eq!(Some("3600".to_string()), retry_after);

        // The access row ships immediately with the 503; the pause is not a
        // WAF decision, so no security event is queued.
        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(503, entry.response_status);
        assert_eq!("GET", entry.method);
        // The page the client receives is recorded, headers and body alike.
        assert_eq!(
            Some("text/html; charset=utf-8"),
            entry
                .response_headers
                .get("content-type")
                .map(String::as_str)
        );
        assert_eq!(
            Some("3600"),
            entry
                .response_headers
                .get("retry-after")
                .map(String::as_str)
        );
        let body = entry
            .response_body
            .as_deref()
            .map(String::from_utf8_lossy)
            .unwrap_or_default();
        assert!(body.contains("Temporarily Paused"), "body: {body}");
        assert_eq!(
            entry.response_body_size,
            body.len() as u64,
            "the recorded size is the body that was sent"
        );
        assert!(!entry.response_body_truncated);
        assert!(agent.client.pop_log().await.is_none());
    }

    /// An edge configured to fail closed refuses hosts without synced rules
    /// while its control plane is unreachable and reports each refusal;
    /// fail-open edges (the default) and hosts with synced rules are
    /// unaffected. The test agent never connects, so it stays permanently
    /// "disconnected".
    #[tokio::test]
    async fn test_fail_closed_when_disconnected() {
        // Baseline: the default fail-open agent is also permanently
        // disconnected, and the unknown host still falls through to the
        // base engine.
        {
            let (_guard, _agent, _dir) = install_test_agent().await;
            let plugin = WafPlugin::new(
                &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
            )
            .unwrap();
            assert!(
                run_request(&plugin, "203.0.113.7").await
                    == RequestPluginResult::Continue
            );
        }

        // Flipping to fail-closed turns the same miss into a refusal.
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            cache_dir: dir.path().to_string_lossy().to_string(),
            fail_open: false,
            ..Default::default()
        };
        let (_guard, agent, _dir) = install_test_agent_with(config, dir).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "203.0.113.7").await
        else {
            panic!("expected the fail-closed edge to refuse the request");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
        let retry_after = resp.headers.as_ref().and_then(|headers| {
            headers
                .iter()
                .find(|(name, _)| name.as_str() == "retry-after")
                .map(|(_, value)| {
                    value.to_str().unwrap_or_default().to_string()
                })
        });
        assert_eq!(Some("30".to_string()), retry_after);

        // The refusal ships an access row plus a `fail_closed` security
        // event.
        let access = agent.client.pop_log().await.unwrap();
        assert_eq!(503, access.response_status);
        assert_eq!(String::new(), access.waf_event_type);
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("fail_closed", event.waf_event_type);
        assert_eq!("block", event.waf_action);
        assert_eq!("example.com", event.host);
        assert!(agent.client.pop_log().await.is_none());

        // Hosts the cache knows about keep their synced configuration: once
        // the site is synced the same request flows again.
        agent
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        assert!(
            run_request(&plugin, "203.0.113.7").await
                == RequestPluginResult::Continue
        );

        // Standalone edges have no control plane to lose and never refuse.
        PingWafAgent::set_agent_instance(None);
        assert!(
            run_request(&plugin, "203.0.113.7").await
                == RequestPluginResult::Continue
        );
    }

    #[tokio::test]
    async fn test_fail_closed_registry_overrides_the_local_fallback() {
        // Even with a fail-open local default, a site the registry marks
        // fail-closed is refused while disconnected; the global default
        // covers every other host.
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            cache_dir: dir.path().to_string_lossy().to_string(),
            fail_open: true,
            ..Default::default()
        };
        let (_guard, _agent, _dir) = install_test_agent_with(config, dir).await;
        let agent = PingWafAgent::instance().unwrap();
        agent
            .rule_cache
            .update_from_bundle(&proto::RuleBundle {
                site_id: "site-1".to_string(),
                config_hash: "hash-1".to_string(),
                site_policies: vec![proto::SitePolicy {
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    mode: proto::FailoverMode::FailoverClosed as i32,
                }],
                default_fail_open: Some(true),
                ..Default::default()
            })
            .unwrap();
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // The registered host follows its own policy…
        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "203.0.113.7").await
        else {
            panic!("expected the registry-closed host to be refused");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

        // …and once the registry no longer marks it closed, the global
        // default (fail open) applies again.
        agent
            .rule_cache
            .update_from_bundle(&proto::RuleBundle {
                site_id: "site-1".to_string(),
                config_hash: "hash-2".to_string(),
                site_policies: vec![proto::SitePolicy {
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    mode: proto::FailoverMode::FailoverOpen as i32,
                }],
                default_fail_open: Some(true),
                ..Default::default()
            })
            .unwrap();
        assert!(
            run_request(&plugin, "203.0.113.7").await
                == RequestPluginResult::Continue
        );

        PingWafAgent::set_agent_instance(None);
    }

    /// A blocked request logs the page the client received, so the dashboard
    /// can show what a denial looked like without replaying the request.
    #[tokio::test]
    async fn test_blocked_response_is_logged_with_its_body() {
        let (_guard, agent, _dir) = install_whitelist_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "203.0.113.7").await
        else {
            panic!("expected the catch-all rule to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

        // The security event ships first; the access entry follows with the
        // page the client received.
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("block", event.waf_action);
        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(event.request_id, entry.request_id);
        assert_eq!(403, entry.response_status);
        assert_eq!(
            Some("text/html; charset=utf-8"),
            entry
                .response_headers
                .get("content-type")
                .map(String::as_str)
        );
        let body = entry
            .response_body
            .as_deref()
            .map(String::from_utf8_lossy)
            .unwrap_or_default();
        assert!(
            body.contains("Request Blocked") && body.contains("PingWAF"),
            "body: {body}"
        );
        assert_eq!(entry.response_body_size, body.len() as u64);
        assert!(!entry.response_body_truncated);
    }

    /// Drives a clean request through `handle_request` and hands the
    /// session/ctx back for the response phases.
    async fn run_clean_request(
        plugin: &WafPlugin,
        input_header: &str,
    ) -> (Session, Ctx) {
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some("10.1.1.1".to_string());
        assert!(
            plugin
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx
                )
                .await
                .unwrap()
                == RequestPluginResult::Continue
        );
        (session, ctx)
    }

    /// A chunked upstream response (no content-length) still lands its real
    /// byte count in the access log: the entry is held until the body phase
    /// has counted every chunk. Body content stays out of the log when the
    /// payload is not capturable, even with a generous body limit.
    #[tokio::test]
    async fn test_chunked_response_size_is_counted_without_body_capture() {
        let (_guard, agent, _dir) = install_test_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        let (mut session, mut ctx) = run_clean_request(
            &plugin,
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;

        let mut response = ResponseHeader::build(200, None).unwrap();
        response
            .insert_header("content-type", "application/octet-stream")
            .unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut response)
            .await
            .unwrap();

        let mut body = Some(bytes::Bytes::from_static(b"hello "));
        plugin
            .handle_response_body(&mut session, &mut ctx, &mut body, false)
            .unwrap();
        let mut body = Some(bytes::Bytes::from_static(b"chunked world"));
        plugin
            .handle_response_body(&mut session, &mut ctx, &mut body, true)
            .unwrap();

        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(200, entry.response_status);
        assert_eq!(19, entry.response_body_size);
        assert!(entry.response_body.is_none());
        assert!(!entry.response_body_truncated);
        assert!(agent.client.pop_log().await.is_none());
    }

    /// HEAD (and 204/304) never stream a body: the entry completes at the
    /// header phase with the announced content length.
    #[tokio::test]
    async fn test_head_response_completes_with_announced_size() {
        let (_guard, agent, _dir) = install_test_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        let (mut session, mut ctx) = run_clean_request(
            &plugin,
            "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;

        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("content-type", "text/html").unwrap();
        response.insert_header("content-length", "512").unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut response)
            .await
            .unwrap();

        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(200, entry.response_status);
        assert_eq!(512, entry.response_body_size);
        assert!(entry.response_body.is_none());
        assert!(agent.client.pop_log().await.is_none());
    }

    /// The announced content length fills in when the body streamed nothing
    /// at all — entries swept mid-exchange after the headers, for instance.
    #[tokio::test]
    async fn test_announced_size_fills_in_when_nothing_streamed() {
        let (_guard, agent, _dir) = install_test_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        let (mut session, mut ctx) = run_clean_request(
            &plugin,
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;

        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("content-type", "text/html").unwrap();
        response.insert_header("content-length", "7777").unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut response)
            .await
            .unwrap();

        // Simulate the sweep taking the entry before any body arrived.
        let request_id = ctx.state.request_id.clone().unwrap();
        let (_, mut pending) = PENDING_ACCESS.remove(&request_id).unwrap();
        let mut facts = pending.response.take().unwrap();
        facts.abandoned = true;
        emit_access(&agent, &request_id, pending, facts);

        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(200, entry.response_status);
        assert_eq!(7777, entry.response_body_size);
        assert!(entry.response_body.is_none());
    }

    /// Installs an agent whose only site enforces mTLS, revoking `revoked`
    /// and pinning the organization to `organization`.
    async fn install_mtls_agent(
        require_client_cert: bool,
        organization: &str,
        revoked: &[&str],
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        // The per-domain context cache is keyed on the agent's config hash:
        // give each posture its own so a test that reinstalls the agent does
        // not reuse the previous context.
        let config_hash = format!(
            "hash-mtls-{require_client_cert}-{organization}-{}",
            revoked.join(",")
        );
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: config_hash.clone(),
                        ssl: Some(proto::SslConfig {
                            enabled: true,
                            mtls_enabled: true,
                            mtls_client_ca: "CA".to_string(),
                            mtls_organization: organization.to_string(),
                            mtls_require_client_cert: require_client_cert,
                            mtls_revoked_fingerprints: revoked
                                .iter()
                                .map(|f| f.to_string())
                                .collect(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash,
                updated_at: None,
            })
            .unwrap();
        installed
    }

    /// Builds one request carrying the client certificate facts the TLS layer
    /// would have put on the connection.
    /// Run one request with a custom raw request (line + headers) and client
    /// IP, returning the plugin result. Used by the access-log fact tests.
    async fn run_request_raw(
        plugin: &WafPlugin,
        input_header: &str,
        client_ip: &str,
    ) -> RequestPluginResult {
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some(client_ip.to_string());
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap()
    }

    /// The access-log request facts an early-answer path must still carry.
    fn assert_access_request_facts(
        entry: &pingwaf_agent::client::LogEntry,
        client_ip: &str,
    ) {
        assert_eq!("GET", entry.method);
        assert_eq!("/waf-facts", entry.path);
        assert_eq!("probe=1", entry.query_string);
        assert_eq!(client_ip, entry.client_ip);
        assert_eq!("example.com", entry.host);
        assert_eq!("http", entry.scheme);
        assert_eq!("HTTP/1.1", entry.protocol);
        assert_eq!("e2e-agent/1.0", entry.user_agent);
        assert_eq!("https://ref.example/page", entry.referer);
        assert_eq!(
            Some("yes"),
            entry.request_headers.get("x-facts").map(String::as_str)
        );
    }

    async fn run_request_with_cert(
        plugin: &WafPlugin,
        digest: Option<&str>,
        organization: Option<&str>,
    ) -> RequestPluginResult {
        let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some("203.0.113.7".to_string());
        ctx.conn.tls_peer_cert_digest = digest.map(str::to_string);
        ctx.conn.tls_peer_organization = organization.map(str::to_string);
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap()
    }

    /// A site that requires client certificates answers 403 without one —
    /// and without touching the WAF event stream — while a site that only
    /// trusts them still serves the request.
    #[tokio::test]
    async fn test_mtls_requires_a_client_certificate() {
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        {
            let (_guard, agent, _dir) = install_mtls_agent(true, "", &[]).await;
            let RequestPluginResult::Respond(resp) =
                run_request_with_cert(&plugin, None, None).await
            else {
                panic!("expected the missing certificate to be refused");
            };
            assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
            let entry = agent.client.pop_log().await.unwrap();
            assert_eq!(403, entry.response_status);
            // A denial, not a WAF verdict: nothing is queued as a security
            // event.
            assert!(agent.client.pop_log().await.is_none());
        }

        let (_guard, _agent, _dir) = install_mtls_agent(false, "", &[]).await;
        assert!(
            run_request_with_cert(&plugin, None, None).await
                == RequestPluginResult::Continue
        );
    }

    /// Revoked certificates and certificates issued for another organization
    /// are refused even though their chain verified at the TLS layer.
    #[tokio::test]
    async fn test_mtls_refuses_revoked_and_foreign_certificates() {
        let revoked = "0a1b2c3d";
        let (_guard, _agent, _dir) =
            install_mtls_agent(true, "Acme", &[revoked]).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // The certificate this site trusts passes.
        assert!(
            run_request_with_cert(&plugin, Some("00ff"), Some("Acme")).await
                == RequestPluginResult::Continue
        );

        let RequestPluginResult::Respond(resp) =
            run_request_with_cert(&plugin, Some(revoked), Some("Acme")).await
        else {
            panic!("expected the revoked certificate to be refused");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

        let RequestPluginResult::Respond(resp) =
            run_request_with_cert(&plugin, Some("00ff"), Some("Other")).await
        else {
            panic!("expected the foreign certificate to be refused");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

        let RequestPluginResult::Respond(_) =
            run_request_with_cert(&plugin, Some("00ff"), None).await
        else {
            panic!("expected a certificate without an organization to fail");
        };
    }

    /// Posture of a basic auth test agent.
    struct BasicAuthPosture {
        /// The site-wide gate is on: every request must authenticate.
        site_wide: bool,
        /// One enabled IP rule: the matched network and its action
        /// (3 = allow, 4 = basic auth).
        rule: Option<(&'static str, i32)>,
        hide_credentials: bool,
        /// Scope of the gate itself; empty = the whole site.
        gate_path: &'static str,
    }

    /// Installs an agent whose only site carries `credentials` and the given
    /// basic auth posture.
    async fn install_basic_auth_agent(
        credentials: &[(&str, &str)],
        posture: BasicAuthPosture,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        let ip_rules: Vec<proto::IpAccessRule> = posture
            .rule
            .iter()
            .map(|(network, action)| proto::IpAccessRule {
                group_key: String::new(),
                id: "rule-1".to_string(),
                name: "example".to_string(),
                ip_ranges: vec![(*network).to_string()],
                action: *action,
                note: String::new(),
                enabled: true,
                path: String::new(),
                match_type: proto::PathMatchType::PathMatchPrefix as i32,
            })
            .collect();
        let config_hash = format!(
            "hash-basic-auth-{}-{:?}-{}",
            posture.site_wide, posture.rule, posture.hide_credentials
        );
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: config_hash.clone(),
                        ip_access_rules: ip_rules,
                        basic_auth: Some(proto::BasicAuthConfig {
                            enabled: posture.site_wide,
                            realm: "Restricted".to_string(),
                            credentials: credentials
                                .iter()
                                .map(|(username, password)| {
                                    proto::BasicAuthCredential {
                                        username: (*username).to_string(),
                                        authorization: base64_encode(format!(
                                            "{username}:{password}"
                                        )),
                                    }
                                })
                                .collect(),
                            delay_seconds: 0,
                            hide_credentials: posture.hide_credentials,
                            path: posture.gate_path.to_string(),
                            match_type: proto::PathMatchType::PathMatchPrefix
                                as i32,
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash,
                updated_at: None,
            })
            .unwrap();
        installed
    }

    /// Runs one request carrying an optional `Authorization` header, and
    /// reports whether the header was still there when the plugin finished.
    async fn run_request_with_auth(
        plugin: &WafPlugin,
        client_ip: &str,
        authorization: Option<&str>,
    ) -> (RequestPluginResult, bool) {
        let auth_header = authorization
            .map(|value| format!("Authorization: {value}\r\n"))
            .unwrap_or_default();
        let input_header =
            format!("GET / HTTP/1.1\r\nHost: example.com\r\n{auth_header}\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some(client_ip.to_string());
        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        let kept = session
            .req_header()
            .headers
            .contains_key(http::header::AUTHORIZATION);
        (result, kept)
    }

    /// The site-wide gate answers 401 with a challenge until the client
    /// presents a stored credential, and the attempt lands in the access log
    /// as a response the plugin generated itself.
    #[test]
    fn basic_auth_gate_scopes_to_its_path() {
        let gate = BasicAuthGate::build(&CacheBasicAuthConfig {
            enabled: true,
            realm: "Restricted".to_string(),
            credentials: vec![pingwaf_agent::cache::BasicAuthCredential {
                username: "alice".to_string(),
                authorization: base64_encode("alice:pw"),
            }],
            delay_seconds: 0,
            hide_credentials: false,
            path: "/admin".to_string(),
            match_type: "prefix".to_string(),
        })
        .expect("gate with one credential");
        let scope = gate.path.as_ref().expect("path scope");
        assert!(scope.matches("/admin"));
        assert!(scope.matches("/admin/users"));
        assert!(!scope.matches("/public"));
    }

    #[tokio::test]
    async fn test_basic_auth_gate_challenges_until_credentials_match() {
        let (_guard, agent, _dir) = install_basic_auth_agent(
            &[("alice", "hunter2")],
            BasicAuthPosture {
                site_wide: true,
                rule: None,
                gate_path: "",
                hide_credentials: false,
            },
        )
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let (result, _) =
            run_request_with_auth(&plugin, "203.0.113.7", None).await;
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected the gate to challenge the request");
        };
        assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
        let challenge = resp.headers.as_ref().and_then(|headers| {
            headers
                .iter()
                .find(|(name, _)| name == http::header::WWW_AUTHENTICATE)
                .and_then(|(_, value)| value.to_str().ok())
        });
        assert_eq!(Some("Basic realm=\"Restricted\""), challenge);
        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(401, entry.response_status);
        // A denial, not a WAF verdict: nothing is queued as a security event.
        assert!(agent.client.pop_log().await.is_none());

        let wrong = format!("Basic {}", base64_encode("alice:nope"));
        let (result, _) =
            run_request_with_auth(&plugin, "203.0.113.7", Some(&wrong)).await;
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected the wrong password to be refused");
        };
        assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);

        let right = format!("Basic {}", base64_encode("alice:hunter2"));
        let (result, kept) =
            run_request_with_auth(&plugin, "203.0.113.7", Some(&right)).await;
        assert!(result == RequestPluginResult::Continue);
        // The gate keeps the header unless hiding it was configured.
        assert!(kept);
    }

    /// `hide_credentials` strips the `Authorization` header once the request
    /// is authenticated.
    #[tokio::test]
    async fn test_basic_auth_hide_credentials_strips_the_header() {
        let (_guard, _agent, _dir) = install_basic_auth_agent(
            &[("alice", "hunter2")],
            BasicAuthPosture {
                site_wide: true,
                rule: None,
                gate_path: "",
                hide_credentials: true,
            },
        )
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let right = format!("Basic {}", base64_encode("alice:hunter2"));
        let (result, kept) =
            run_request_with_auth(&plugin, "203.0.113.7", Some(&right)).await;
        assert!(result == RequestPluginResult::Continue);
        assert!(!kept);
    }

    /// An IP rule whose action is `basic_auth` gates only the clients it
    /// matches — the site-wide switch stays off — and lets them continue
    /// once authenticated.
    #[tokio::test]
    async fn test_basic_auth_rule_action_gates_matching_clients() {
        let (_guard, _agent, _dir) = install_basic_auth_agent(
            &[("alice", "hunter2")],
            BasicAuthPosture {
                site_wide: false,
                rule: Some(("10.1.1.0/24", 4)),
                gate_path: "",
                hide_credentials: false,
            },
        )
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // A client the rule does not match passes untouched.
        let (result, _) =
            run_request_with_auth(&plugin, "203.0.113.7", None).await;
        assert!(result == RequestPluginResult::Continue);

        let (result, _) =
            run_request_with_auth(&plugin, "10.1.1.1", None).await;
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected the rule to require authentication");
        };
        assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);

        let right = format!("Basic {}", base64_encode("alice:hunter2"));
        let (result, _) =
            run_request_with_auth(&plugin, "10.1.1.1", Some(&right)).await;
        assert!(result == RequestPluginResult::Continue);
    }

    /// A matched `basic_auth` rule is never downgraded to a bypass just
    /// because the gate's own path scope names another path.
    #[tokio::test]
    async fn a_basic_auth_rule_is_not_bypassed_by_the_gate_scope() {
        let (_guard, _agent, _dir) = install_basic_auth_agent(
            &[("alice", "hunter2")],
            BasicAuthPosture {
                site_wide: false,
                rule: Some(("10.1.1.0/24", 4)),
                hide_credentials: false,
                gate_path: "/admin",
            },
        )
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let (result, _) =
            run_request_with_auth(&plugin, "10.1.1.1", None).await;
        let RequestPluginResult::Respond(resp) = result else {
            panic!("a matched basic_auth rule must require credentials");
        };
        assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
    }

    /// A rule that requires authentication while the site stores no
    /// credential refuses the matched client outright.
    #[tokio::test]
    async fn test_basic_auth_rule_without_credentials_refuses() {
        let (_guard, _agent, _dir) = install_basic_auth_agent(
            &[],
            BasicAuthPosture {
                site_wide: false,
                rule: Some(("10.1.1.0/24", 4)),
                gate_path: "",
                hide_credentials: false,
            },
        )
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let (result, _) =
            run_request_with_auth(&plugin, "10.1.1.1", None).await;
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected a refusal without credentials to verify");
        };
        assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
    }

    /// An `allow` rule exempts its clients from the site-wide gate, so a
    /// monitoring range can keep polling a protected site.
    #[tokio::test]
    async fn test_ip_allow_rule_exempts_the_site_gate() {
        let (_guard, _agent, _dir) = install_basic_auth_agent(
            &[("alice", "hunter2")],
            BasicAuthPosture {
                site_wide: true,
                rule: Some(("10.1.1.0/24", 3)),
                hide_credentials: false,
                gate_path: "",
            },
        )
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let (result, _) =
            run_request_with_auth(&plugin, "10.1.1.1", None).await;
        assert!(result == RequestPluginResult::Continue);

        let (result, _) =
            run_request_with_auth(&plugin, "203.0.113.7", None).await;
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected the gate to challenge an unlisted client");
        };
        assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
    }

    /// A request on `path` from a specific client, for path-scope tests.
    async fn run_path_request_from(
        plugin: &WafPlugin,
        path: &str,
        client_ip: &str,
    ) -> RequestPluginResult {
        let input_header =
            format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some(client_ip.to_string());
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap()
    }

    /// Builds one request against the plugin from `client_ip`.
    async fn run_request(
        plugin: &WafPlugin,
        client_ip: &str,
    ) -> RequestPluginResult {
        let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some(client_ip.to_string());
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap()
    }

    /// An allow rule above a catch-all block rule yields a whitelist: the
    /// listed IP passes, everything else is answered with 403.
    #[tokio::test]
    async fn test_ip_access_rules_whitelist() {
        let (_guard, _agent, _dir) = install_whitelist_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // The allow rule is scoped to /admin: the whitelisted client passes
        // there ...
        assert!(
            run_path_request_from(&plugin, "/admin", "10.1.1.1").await
                == RequestPluginResult::Continue
        );
        // ... but the same client falls through to the catch-all block rule
        // outside that path.
        let RequestPluginResult::Respond(resp) =
            run_path_request_from(&plugin, "/", "10.1.1.1").await
        else {
            panic!("expected the catch-all rule to answer outside /admin");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "203.0.113.7").await
        else {
            panic!("expected the catch-all rule to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    }

    /// A matching block rule is enforced even when the site has no WAF engine
    /// of its own: access restrictions are not gated on the managed rules.
    #[tokio::test]
    async fn test_ip_access_rule_applies_with_waf_disabled() {
        let (_guard, agent, _dir) = install_test_agent().await;
        agent
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: false,
                            ..Default::default()
                        }),
                        ip_access_rules: vec![proto::IpAccessRule {
                            group_key: String::new(),
                            id: "block-crawlers".to_string(),
                            name: "block crawlers".to_string(),
                            ip_ranges: vec!["192.0.2.0/24".to_string()],
                            action: proto::IpAccessAction::IpAccessChallenge
                                as i32,
                            note: String::new(),
                            enabled: true,
                            path: String::new(),
                            match_type: proto::PathMatchType::PathMatchPrefix
                                as i32,
                        }],
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "192.0.2.9").await
        else {
            panic!("expected the challenge rule to answer");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

        assert!(
            run_request(&plugin, "198.51.100.4").await
                == RequestPluginResult::Continue
        );
    }

    /// A geo policy denies a client whose country is on the blocked list, and
    /// the denial carries the country on the emitted security event.
    #[tokio::test]
    async fn test_geo_rule_blocks_listed_country() {
        LazyLock::force(&GEO_DB);
        let country = lookup_country_addr("8.8.8.8".parse().unwrap())
            .expect("embedded db resolves 8.8.8.8");

        let (_guard, agent, _dir) = install_test_agent().await;
        agent
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        geo: Some(proto::GeoConfig {
                            enabled: true,
                            blocked_countries: vec![country.clone()],
                            action: proto::WafAction::Block as i32,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let RequestPluginResult::Respond(resp) =
            run_request(&plugin, "8.8.8.8").await
        else {
            panic!("expected the geo rule to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

        let event = agent.client.pop_log().await.unwrap();
        assert_eq!(country, event.country_code);
        assert_eq!("geo_restriction", event.waf_rule_id);
    }

    #[tokio::test]
    async fn test_access_log_pipeline() {
        let (_guard, agent, _dir) = install_test_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // ── Blocked request: security event + immediate access entry ──
        let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected a block response");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
        assert_eq!(1, agent.metrics.requests_total());
        assert_eq!(1, agent.metrics.blocked_requests_total());

        // First shipped entry is the security event with the real scheme,
        // protocol and status (no more hardcoded https/HTTP/1.1/403 trio).
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("block", event.waf_action);
        assert_eq!(403, event.response_status);
        assert_eq!("http", event.scheme);
        assert_eq!("HTTP/1.1", event.protocol);

        // Second is the access entry, emitted at request time because a
        // Respond result never reaches handle_response.
        let blocked_id = event.request_id.clone();
        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(blocked_id, entry.request_id);
        assert_eq!(403, entry.response_status);
        assert_eq!("GET", entry.method);
        assert_eq!("/api/users", entry.path);
        assert_eq!("example.com", entry.host);
        assert_eq!("http", entry.scheme);
        assert_eq!("HTTP/1.1", entry.protocol);

        // The pending entry was consumed: handle_response must not re-send.
        let mut resp = ResponseHeader::build(200, None).unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        assert!(agent.client.pop_log().await.is_none());

        // ── Passed request: metrics counted, access logged at response ──
        // A distinct client IP: the blocked request above auto-blocked its
        // own client at the edge, and this leg must stay reachable.
        let input_header =
            "GET /api/users?page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some("203.0.113.21".to_string());
        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(result == RequestPluginResult::Continue);
        assert_eq!(2, agent.metrics.requests_total());
        assert_eq!(1, agent.metrics.blocked_requests_total());

        // Nothing ships until the response arrives.
        assert!(agent.client.pop_log().await.is_none());

        let request_id = ctx.state.request_id.clone().unwrap();
        let mut resp = ResponseHeader::build(200, None).unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        // A capturable payload holds the entry back until the body ends.
        assert!(agent.client.pop_log().await.is_none());
        plugin
            .handle_response_body(
                &mut session,
                &mut ctx,
                &mut Some(bytes::Bytes::from_static(b"page one")),
                true,
            )
            .unwrap();
        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(request_id, entry.request_id);
        assert_eq!(200, entry.response_status);
        assert_eq!("page=1", entry.query_string);
        assert_eq!(Some(b"page one".to_vec()), entry.response_body);
        // Consumed exactly once.
        assert!(agent.client.pop_log().await.is_none());
    }

    /// The authenticated identity survives every hop from the plugin to the
    /// control plane.
    ///
    /// Regression: the WAF put it on `AccessLogEntry`, but the agent's
    /// `log_access` built the shipped `LogEntry` with a hardcoded empty
    /// string, so the column was NULL on every deployment — while
    /// `security_events` (a different conversion) carried the account. This
    /// walks the same path the plugin does and asserts on the value the agent
    /// would send.
    #[tokio::test]
    async fn test_access_log_carries_the_authenticated_identity() {
        let (_guard, agent, _dir) = install_test_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let input_header = "GET /whoami HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some("203.0.113.44".to_string());
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();

        // What the OIDC plugin does once it validates a session, in the
        // request phase — before the response phase completes the entry.
        ctx.state.user_identity = Some("user-42".to_string());
        let request_id = ctx.state.request_id.clone().unwrap();
        amend_pending_access_identity(&request_id, "user-42");

        let mut resp = ResponseHeader::build(200, None).unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        plugin
            .handle_response_body(&mut session, &mut ctx, &mut None, true)
            .unwrap();

        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(request_id, entry.request_id);
        assert_eq!(
            "user-42", entry.user_identity,
            "the identity must reach the shipped entry, not be dropped in the \
             agent's conversion"
        );
    }

    /// The client's AS number survives the hop from the pending entry to the
    /// shipped log entry.
    ///
    /// Regression: the protocol field (`LogEntry.asn`) and the Elasticsearch
    /// document both carried an ASN, but `AccessLogEntry` had no field for it
    /// and the agent hardcoded 0, so the control plane's ASN column could
    /// never be populated and the traffic pages had no networks to rank.
    ///
    /// The lookup itself is not asserted here on purpose: the embedded GeoIP
    /// snapshot the edge ships carries country ranges only, so a real address
    /// currently resolves to "unknown" (0). What must not regress is the
    /// pass-through — a resolved number has to reach the wire.
    #[tokio::test]
    async fn test_access_log_carries_the_client_asn() {
        let (_guard, agent, _dir) = install_test_agent().await;
        let mut pending = skip_pending("/whoami", false);
        pending.asn = 15_169; // AS15169, Google LLC
        emit_access(&agent, "req-asn", pending, ResponseFacts::generated(200));

        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!("req-asn", entry.request_id);
        assert_eq!(
            15_169, entry.asn,
            "the ASN must reach the shipped entry, not be dropped in the \
             agent's conversion"
        );
    }

    #[test]
    fn cap_headers_limits_size_and_count() {
        let headers: Vec<(String, String)> = (0..100)
            .map(|i| (format!("x-header-{i:03}"), format!("value-{i}")))
            .collect();
        let capped =
            cap_headers(headers.iter().map(|(n, v)| (n.clone(), v.as_str())));
        assert_eq!(MAX_LOG_HEADERS, capped.len());

        let huge: Vec<(String, String)> =
            vec![("x-big".to_string(), "a".repeat(MAX_LOG_HEADERS_BYTES))];
        let capped =
            cap_headers(huge.iter().map(|(n, v)| (n.clone(), v.as_str())));
        assert!(capped.is_empty());

        let mut big = vec![("x-ok".to_string(), "v".to_string())];
        big.push(("x-big".to_string(), "b".repeat(MAX_LOG_HEADERS_BYTES)));
        let capped =
            cap_headers(big.iter().map(|(n, v)| (n.clone(), v.as_str())));
        assert_eq!(1, capped.len());
    }

    #[test]
    fn cap_headers_keeps_credentials_verbatim() {
        // Cookies and authorization values must survive: incident response
        // replays the captured request, so the log keeps them.
        let headers = [
            ("Authorization".to_string(), "Bearer tok".to_string()),
            ("cookie".to_string(), "sid=secret".to_string()),
            ("Proxy-Authorization".to_string(), "Basic xyz".to_string()),
        ];
        let capped =
            cap_headers(headers.iter().map(|(n, v)| (n.clone(), v.as_str())));
        let value = |name: &str| {
            capped
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .unwrap()
        };
        assert_eq!("Bearer tok", value("Authorization"));
        assert_eq!("sid=secret", value("cookie"));
        assert_eq!("Basic xyz", value("Proxy-Authorization"));
    }

    #[test]
    fn log_body_prefix_keeps_configured_prefix() {
        // A body of exactly the cap arrives complete.
        let mut prefix = LogBodyPrefix::new(1024);
        prefix.absorb(&[b'a'; 1024]);
        let (body, size, truncated) = prefix.finish();
        assert_eq!(1024, body.unwrap().len());
        assert_eq!(1024, size);
        assert!(!truncated);

        // Anything longer is cut to the cap and flagged; the reported size
        // still counts every byte read.
        let mut prefix = LogBodyPrefix::new(1024);
        prefix.absorb(&[b'a'; 1024]);
        prefix.absorb(b"overflow");
        let (body, size, truncated) = prefix.finish();
        assert_eq!(1024, body.unwrap().len());
        assert_eq!(1024 + 8, size);
        assert!(truncated);

        // No body at all.
        let (body, size, truncated) = LogBodyPrefix::new(1024).finish();
        assert!(body.is_none());
        assert_eq!(0, size);
        assert!(!truncated);

        // Capture disabled: nothing kept, size still counted when the bytes
        // were read for another reason.
        let mut prefix = LogBodyPrefix::new(0);
        prefix.absorb(b"ignored");
        let (body, size, truncated) = prefix.finish();
        assert!(body.is_none());
        assert_eq!(7, size);
        assert!(!truncated);
    }

    #[test]
    fn response_capture_skips_bodiless_and_binary_payloads() {
        let build = |status: u16, headers: &[(&str, &str)]| {
            let mut response = ResponseHeader::build(status, None).unwrap();
            for (name, value) in headers {
                response.insert_header(name.to_string(), *value).unwrap();
            }
            response
        };

        // Textual payloads are captured.
        assert!(should_capture_response_body(
            "GET",
            200,
            &build(200, &[("content-type", "text/html; charset=utf-8")])
        ));
        // Unknown payload: best effort.
        assert!(should_capture_response_body("GET", 200, &build(200, &[])));

        // HEAD and bodyless statuses never stream a body.
        assert!(!should_capture_response_body(
            "HEAD",
            200,
            &build(200, &[("content-type", "text/html")])
        ));
        assert!(!should_capture_response_body("GET", 204, &build(204, &[])));
        assert!(!should_capture_response_body("GET", 304, &build(304, &[])));

        // Compressed payloads are not replayable text.
        assert!(!should_capture_response_body(
            "GET",
            200,
            &build(200, &[("content-encoding", "gzip")])
        ));
        // Binary payloads are not worth keeping.
        assert!(!should_capture_response_body(
            "GET",
            200,
            &build(200, &[("content-type", "image/png")])
        ));
        assert!(!should_capture_response_body(
            "GET",
            200,
            &build(200, &[("content-type", "application/octet-stream")])
        ));
        // An explicitly empty body needs no capture.
        assert!(!should_capture_response_body(
            "GET",
            200,
            &build(200, &[("content-length", "0")])
        ));
    }

    #[tokio::test]
    async fn test_access_log_captures_request_detail() {
        let (_guard, agent, _dir) = install_test_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let body = "username=admin&password=secret";
        let input = format!(
            "POST /login HTTP/1.1\r\nHost: example.com\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(result == RequestPluginResult::Continue);

        // The request body is captured when it streams through the
        // request-body filter — the request phase no longer reads it (the
        // headers arrive before any body byte).
        assert!(
            plugin
                .handle_request_body(
                    &mut session,
                    &mut ctx,
                    &mut Some(bytes::Bytes::from(body)),
                    true,
                )
                .unwrap()
                .is_none(),
            "the request was not blocked"
        );

        // The access entry only ships once the response arrives.
        assert!(agent.client.pop_log().await.is_none());
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-type", "text/plain; charset=utf-8")
            .unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        assert!(agent.client.pop_log().await.is_none());
        plugin
            .handle_response_body(
                &mut session,
                &mut ctx,
                &mut Some(bytes::Bytes::from_static(b"welcome back")),
                true,
            )
            .unwrap();
        let entry = agent.client.pop_log().await.unwrap();

        assert_eq!(
            body.as_bytes(),
            entry.request_body.as_deref().unwrap_or(&[])
        );
        assert!(!entry.request_body_truncated);
        assert_eq!(body.len() as u64, entry.request_body_size);
        assert_eq!(
            Some("example.com"),
            entry.request_headers.get("host").map(String::as_str)
        );
        assert_eq!(
            Some("application/x-www-form-urlencoded"),
            entry
                .request_headers
                .get("content-type")
                .map(String::as_str)
        );
        // The response side is captured alongside the request.
        assert_eq!(Some(b"welcome back".to_vec()), entry.response_body);
        assert_eq!(12, entry.response_body_size);
        assert!(!entry.response_body_truncated);
        assert_eq!(
            Some("text/plain; charset=utf-8"),
            entry
                .response_headers
                .iter()
                .find(|(name, _)| *name == "content-type")
                .map(|(_, value)| value.as_str())
        );
    }

    /// Installs an agent whose site runs the WAF engine with the given
    /// custom rules. `advanced_mode` body inspection is on, so POST bodies
    /// are staged and inspected in the request-body filter.
    async fn install_waf_agent(
        mode: proto::WafMode,
        rules: Vec<proto::WafRule>,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: true,
                            mode: mode as i32,
                            advanced_mode: true,
                            // Tests that exercise the fail-open timeout need a
                            // short window; immediate-body tests are unaffected.
                            body_stage_timeout_secs: 1,
                            custom_rules: rules,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        installed
    }

    /// Drives one POST through the request phase and, when it was not
    /// answered there, the full body through the request-body filter. The
    /// second element is the response the body phase answered with, if any.
    async fn run_post_with_body(
        plugin: &WafPlugin,
        target: &str,
        user_agent: &str,
        body: &str,
    ) -> (RequestPluginResult, Option<HttpResponse>, Session, Ctx) {
        let input = format!(
            "POST {target} HTTP/1.1\r\nHost: example.com\r\n\
             User-Agent: {user_agent}\r\n\
             Content-Type: text/plain\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        let mut answered = None;
        if result == RequestPluginResult::Continue {
            answered = plugin
                .handle_request_body(
                    &mut session,
                    &mut ctx,
                    &mut Some(bytes::Bytes::from(body.to_string())),
                    true,
                )
                .unwrap();
        }
        (result, answered, session, ctx)
    }

    /// P0-8 regression: a request inspected in both phases ships exactly one
    /// security event and one request count — the request-phase pass defers
    /// to the body phase, which runs the final verdict on the complete body.
    #[tokio::test]
    async fn test_body_inspection_produces_one_event_and_one_count() {
        let (_guard, agent, _dir) =
            install_waf_agent(proto::WafMode::Monitor, Vec::new()).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "monitor""###).unwrap(),
        )
        .unwrap();

        let (result, answered, _session, _ctx) = run_post_with_body(
            &plugin,
            "/api?id=1'%20OR%201=1%20--",
            "check",
            "payload",
        )
        .await;
        assert!(result == RequestPluginResult::Continue);
        assert!(answered.is_none(), "monitor mode answers nothing");

        assert_eq!(
            1,
            agent.metrics.requests_total(),
            "the request is counted once, not once per phase"
        );
        assert_eq!(
            0,
            agent.metrics.blocked_requests_total(),
            "monitor mode never blocks"
        );
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("waf", event.waf_event_type);
        assert!(agent.client.pop_log().await.is_none());
    }

    /// Without a body-based `allow` rule a header-phase Block verdict stays
    /// final: the request is answered in the request phase and the body is
    /// never exposed to inspection (behaviour preserved by P0-8/P0-9).
    #[tokio::test]
    async fn test_request_phase_block_still_answers_before_body() {
        let (_guard, agent, _dir) =
            install_waf_agent(proto::WafMode::Block, Vec::new()).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let (result, answered, _session, _ctx) = run_post_with_body(
            &plugin,
            "/api?id=1'%20OR%201=1%20--",
            "check",
            "payload",
        )
        .await;
        let RequestPluginResult::Respond(resp) = result else {
            panic!("expected the header-phase block to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
        assert!(answered.is_none(), "the body was never staged");
        assert_eq!(1, agent.metrics.requests_total());
        assert_eq!(1, agent.metrics.blocked_requests_total());
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("block", event.waf_action);
        // The block answered the request: one event and one access row, and
        // no second verdict from a body that was never staged.
        let access = agent.client.pop_log().await.unwrap();
        assert_eq!(403, access.response_status);
        assert!(agent.client.pop_log().await.is_none());
    }

    /// A deferred header block must not be lost when the body stage times
    /// out: the timeout path re-applies the header verdict instead of
    /// forwarding a known-bad request upstream.
    #[tokio::test]
    async fn deferred_block_is_enforced_on_body_timeout() {
        let rules = vec![
            proto::WafRule {
                id: "allow-safe".to_string(),
                name: "allow safe payload".to_string(),
                description: String::new(),
                expression: r#"http.request.body contains "safe""#.to_string(),
                action: proto::WafAction::Allow as i32,
                severity: 3,
                tags: Vec::new(),
                enabled: true,
                mode: proto::WafMode::Monitor as i32,
                priority: 1,
            },
            proto::WafRule {
                id: "block-evil".to_string(),
                name: "block evil client".to_string(),
                description: String::new(),
                expression:
                    r#"http.request.headers["user-agent"] contains "evilbot""#
                        .to_string(),
                action: proto::WafAction::Block as i32,
                severity: 5,
                tags: Vec::new(),
                enabled: true,
                mode: proto::WafMode::Block as i32,
                priority: 2,
            },
        ];
        let (_guard, _agent, _dir) =
            install_waf_agent(proto::WafMode::Block, rules).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let input = "POST /upload HTTP/1.1\r\nHost: example.com\r\n\
                     User-Agent: evilbot/1.0\r\n\
                     Content-Length: 1024\r\n\r\n";
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(result, RequestPluginResult::Continue);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

        let answered = plugin
            .handle_request_body(&mut session, &mut ctx, &mut None, true)
            .unwrap()
            .expect("the deferred block must be enforced on timeout");
        assert_eq!(http::StatusCode::FORBIDDEN, answered.status);
    }

    /// P0-9 regression: a site whose `allow` rule reads `http.request.body`
    /// must not be blocked on headers alone — the header-phase block is
    /// deferred and the body phase flips the verdict to Pass.
    #[tokio::test]
    async fn test_body_allow_rule_defeats_header_block() {
        let rules = vec![
            proto::WafRule {
                id: "allow-safe".to_string(),
                name: "allow safe payload".to_string(),
                description: String::new(),
                expression: r#"http.request.body contains "safe""#.to_string(),
                action: proto::WafAction::Allow as i32,
                severity: 3,
                tags: Vec::new(),
                enabled: true,
                mode: proto::WafMode::Monitor as i32,
                priority: 1,
            },
            proto::WafRule {
                id: "block-evil".to_string(),
                name: "block evil client".to_string(),
                description: String::new(),
                expression:
                    r#"http.request.headers["user-agent"] contains "evilbot""#
                        .to_string(),
                action: proto::WafAction::Block as i32,
                severity: 5,
                tags: Vec::new(),
                enabled: true,
                mode: proto::WafMode::Block as i32,
                priority: 2,
            },
        ];
        let (_guard, agent, _dir) =
            install_waf_agent(proto::WafMode::Block, rules).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // The header block matches, but the body satisfies the allow rule:
        // the request must pass, once counted, without a block event.
        let (result, answered, _session, _ctx) = run_post_with_body(
            &plugin,
            "/upload",
            "evilbot/1.0",
            "safe payload",
        )
        .await;
        assert!(
            result == RequestPluginResult::Continue,
            "the body-based allow must win over the header block"
        );
        assert!(answered.is_none(), "the passed body flows upstream");
        assert_eq!(1, agent.metrics.requests_total());
        assert_eq!(0, agent.metrics.blocked_requests_total());
        assert!(
            agent.client.pop_log().await.is_none(),
            "a passed request ships no security event"
        );

        // Same headers, body without the allow marker: the deferred verdict
        // confirms the block in the body phase.
        let (result, answered, _session, _ctx) = run_post_with_body(
            &plugin,
            "/upload",
            "evilbot/1.0",
            "hostile payload",
        )
        .await;
        assert!(result == RequestPluginResult::Continue);
        let resp =
            answered.expect("expected the body phase to confirm the block");
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
        assert_eq!(2, agent.metrics.requests_total());
        assert_eq!(1, agent.metrics.blocked_requests_total());
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("block", event.waf_action);
        assert_eq!("block-evil", event.waf_rule_id);
    }

    /// Builds one request with an explicit user agent header.
    async fn run_request_with_ua(
        plugin: &WafPlugin,
        client_ip: &str,
        user_agent: &str,
    ) -> RequestPluginResult {
        let input_header = format!(
            "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {user_agent}\r\n\r\n"
        );
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some(client_ip.to_string());
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap()
    }

    /// Installs an agent whose site has bot protection enabled with the given
    /// action and a `Googlebot` whitelist entry, and no WAF engine.
    async fn install_bot_agent(
        action: proto::WafAction,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: false,
                            ..Default::default()
                        }),
                        bot_protection: Some(proto::BotProtectionConfig {
                            enabled: true,
                            action: action as i32,
                            known_bots_whitelist: vec!["Googlebot".to_string()],
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        installed
    }

    #[tokio::test]
    async fn bot_detectors_are_independent_and_respect_clearance() {
        use traffic::Signals;
        let mut policy = BotPolicy::build(&CacheBotProtection {
            enabled: true,
            action: CacheWafAction::Block,
            known_bots_whitelist: Vec::new(),
            verified_bot_ranges: Vec::new(),
            dns_verification_enabled: false,
            methods: pingwaf_agent::cache::BotMethods {
                ua_analysis: Some(false),
                js_detection: true,
                tls_fingerprint: true,
                behavioral_analysis: true,
            },
            automation_exceptions: Vec::new(),
            blocked_tls_fingerprints: vec![hex::encode([17u8; 32])],
        })
        .unwrap();
        let ordinary = Signals::default();
        assert!(matches!(
            policy.classify(None, "Node/1", &ordinary).await,
            BotDecision::Pass
        ));
        let mut html = Signals {
            html: true,
            ..Default::default()
        };
        assert!(
            matches!(policy.classify(None,"browser",&html).await,BotDecision::Deny(d) if d.challenge && d.rule_id=="bot_js")
        );
        html.cleared = true;
        assert!(matches!(
            policy.classify(None, "browser", &html).await,
            BotDecision::Pass
        ));
        html.tls = Some([17; 32]);
        assert!(
            matches!(policy.classify(None,"browser",&html).await,BotDecision::Deny(d) if !d.challenge && d.rule_id=="bot_tls")
        );
        policy.methods.tls_fingerprint = false;
        assert!(matches!(
            policy.classify(None, "browser", &html).await,
            BotDecision::Pass
        ));
        let burst = Signals {
            hits: 80,
            repeats: 80,
            ..Default::default()
        };
        policy.action = BotAction::Log;
        assert!(
            matches!(policy.classify(None,"browser",&burst).await,BotDecision::LogOnly(d) if d.rule_id=="bot_behavior")
        );
        policy.methods.behavioral_analysis = false;
        assert!(matches!(
            policy.classify(None, "browser", &burst).await,
            BotDecision::Pass
        ));
    }

    #[tokio::test]
    async fn bot_ua_classification() {
        let policy = BotPolicy::build(&CacheBotProtection {
            enabled: true,
            action: CacheWafAction::Block,
            known_bots_whitelist: vec!["Googlebot".to_string()],
            verified_bot_ranges: Vec::new(),
            dns_verification_enabled: false,
            methods: Default::default(),
            automation_exceptions: Vec::new(),
            blocked_tls_fingerprints: Vec::new(),
        })
        .unwrap();

        assert!(matches!(
            policy
                .evaluate(
                    None,
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
                )
                .await,
            BotDecision::Pass
        ));
        assert!(matches!(
            policy
                .evaluate(None, "Mozilla/5.0 (compatible; Googlebot/2.1)")
                .await,
            BotDecision::Pass
        ));
        assert!(matches!(
            policy.evaluate(None, "curl/8.4.0").await,
            BotDecision::Deny(_)
        ));
        assert!(matches!(
            policy.evaluate(None, "").await,
            BotDecision::Deny(_)
        ));
        assert!(matches!(
            policy.evaluate(None, "python-requests/2.31.0").await,
            BotDecision::Deny(_)
        ));
        // Matching is case-insensitive without lowercasing the agent.
        assert!(matches!(
            policy
                .evaluate(None, "mOzIlLa/5.0 (compatible; googlEBot/2.1)")
                .await,
            BotDecision::Pass
        ));
        assert!(matches!(
            policy
                .evaluate(None, "MOZILLA/5.0 (X11; Linux) FIREFOX/128.0")
                .await,
            BotDecision::Pass
        ));
    }

    /// `allow` used to fall into the catch-all arm and block every scripted
    /// client; `log` still records without enforcing.
    #[tokio::test]
    async fn bot_action_allow_enforces_nothing() {
        let cfg = |action| CacheBotProtection {
            enabled: true,
            action,
            known_bots_whitelist: Vec::new(),
            verified_bot_ranges: Vec::new(),
            dns_verification_enabled: false,
            methods: Default::default(),
            automation_exceptions: Vec::new(),
            blocked_tls_fingerprints: Vec::new(),
        };
        assert!(BotPolicy::build(&cfg(CacheWafAction::Allow)).is_none());

        let log = BotPolicy::build(&cfg(CacheWafAction::Log)).unwrap();
        assert!(matches!(
            log.evaluate(None, "curl/8.4.0").await,
            BotDecision::LogOnly(_)
        ));
    }

    /// Verified crawler IP ranges pass without any user-agent signal, and a
    /// miss falls through to the user-agent classification. Bare IPs compile
    /// into /32 host ranges; malformed entries are dropped at build time.
    #[tokio::test]
    async fn bot_ip_verification_range_hit_passes() {
        let policy = BotPolicy::build(&CacheBotProtection {
            enabled: true,
            action: CacheWafAction::Block,
            known_bots_whitelist: Vec::new(),
            verified_bot_ranges: vec![
                "203.0.113.0/24".to_string(),
                "2001:db8::/32".to_string(),
                "10.20.30.40".to_string(),
                "not-a-range".to_string(),
            ],
            dns_verification_enabled: false,
            methods: Default::default(),
            automation_exceptions: Vec::new(),
            blocked_tls_fingerprints: Vec::new(),
        })
        .unwrap();
        assert_eq!(policy.verified_ranges.len(), 3);

        // Inside the published range: a scripted client nobody whitelisted.
        assert!(matches!(
            policy
                .evaluate(Some("203.0.113.7".parse().unwrap()), "curl/8.4.0")
                .await,
            BotDecision::Pass
        ));
        // Bare IPs act as host ranges.
        assert!(matches!(
            policy
                .evaluate(Some("10.20.30.40".parse().unwrap()), "")
                .await,
            BotDecision::Pass
        ));
        assert!(matches!(
            policy
                .evaluate(
                    Some("2001:db8:1::5".parse().unwrap()),
                    "python-requests/2.31.0"
                )
                .await,
            BotDecision::Pass
        ));
        // Outside every range: back to the user-agent verdict.
        assert!(matches!(
            policy
                .evaluate(Some("198.51.100.9".parse().unwrap()), "curl/8.4.0")
                .await,
            BotDecision::Deny(_)
        ));
    }

    /// A trusted-crawler range written in the IPv4-mapped form is the IPv4
    /// network it stands for, so a mapped prefix verifies the IPv4 client it
    /// covers (and a mapped peer is matched as its IPv4 form). It used to be
    /// stored as IPv6 and match nothing.
    #[tokio::test]
    async fn bot_ip_verification_mapped_range_matches_ipv4_client() {
        let policy = BotPolicy::build(&CacheBotProtection {
            enabled: true,
            action: CacheWafAction::Block,
            known_bots_whitelist: Vec::new(),
            verified_bot_ranges: vec![
                "::ffff:192.168.1.0/120".to_string(),
                "::ffff:203.0.113.10".to_string(),
                "::/0".to_string(),
                "not-a-range".to_string(),
            ],
            dns_verification_enabled: false,
            methods: Default::default(),
            automation_exceptions: Vec::new(),
            blocked_tls_fingerprints: Vec::new(),
        })
        .unwrap();
        // The malformed entry is still dropped; the mapped ones compile.
        assert_eq!(policy.verified_ranges.len(), 3);

        // Inside the mapped range, both spellings of the client address.
        for ip in ["192.168.1.7", "::ffff:192.168.1.7"] {
            assert!(
                matches!(
                    policy
                        .evaluate(Some(ip.parse().unwrap()), "curl/8.4.0")
                        .await,
                    BotDecision::Pass
                ),
                "{ip}"
            );
        }
        // A single mapped address is the IPv4 host it stands for.
        assert!(matches!(
            policy
                .evaluate(Some("203.0.113.10".parse().unwrap()), "curl/8.4.0")
                .await,
            BotDecision::Pass
        ));
        // `::/0` stays IPv6-only: it covers an IPv6 client, not an IPv4 one.
        assert!(matches!(
            policy
                .evaluate(Some("2001:db8::1".parse().unwrap()), "curl/8.4.0")
                .await,
            BotDecision::Pass
        ));
        for ip in ["192.168.2.1", "203.0.113.11", "8.8.8.8"] {
            assert!(
                matches!(
                    policy
                        .evaluate(Some(ip.parse().unwrap()), "curl/8.4.0")
                        .await,
                    BotDecision::Deny(_)
                ),
                "{ip}"
            );
        }
    }

    #[test]
    fn contains_ignore_case_matches_substrings_only() {
        assert!(contains_ignore_case("curl/8.4.0", "CURL/"));
        assert!(contains_ignore_case("Curl/8.4.0", "curl/"));
        assert!(!contains_ignore_case("curl/8.4.0", "wget/"));
        // Needle longer than haystack, and empty needle, are not matches.
        assert!(!contains_ignore_case("ab", "abc"));
        assert!(!contains_ignore_case("anything", ""));
    }

    /// A block action answers non-browser agents with 403 even with the WAF
    /// engine disabled; whitelisted bots and browsers pass.
    #[tokio::test]
    async fn test_bot_protection_blocks_non_browser() {
        let (_guard, _agent, _dir) =
            install_bot_agent(proto::WafAction::Block).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let RequestPluginResult::Respond(resp) =
            run_request_with_ua(&plugin, "203.0.113.7", "curl/8.4.0").await
        else {
            panic!("expected bot protection to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

        assert!(
            run_request_with_ua(
                &plugin,
                "203.0.113.7",
                "Mozilla/5.0 (compatible; Googlebot/2.1)"
            )
            .await
                == RequestPluginResult::Continue
        );
        assert!(
            run_request_with_ua(
                &plugin,
                "203.0.113.7",
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/127.0"
            )
            .await
                == RequestPluginResult::Continue
        );
    }

    /// The challenge action answers with the JS challenge (503).
    #[tokio::test]
    async fn test_bot_protection_challenge_action() {
        let (_guard, _agent, _dir) =
            install_bot_agent(proto::WafAction::Challenge).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        let RequestPluginResult::Respond(resp) =
            run_request_with_ua(&plugin, "203.0.113.7", "wget/1.21").await
        else {
            panic!("expected bot protection to answer");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
    }

    /// The log action records a security event but lets the request through.
    #[tokio::test]
    async fn test_bot_protection_log_action() {
        let (_guard, agent, _dir) =
            install_bot_agent(proto::WafAction::Log).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        assert!(
            run_request_with_ua(&plugin, "203.0.113.7", "python/3.12").await
                == RequestPluginResult::Continue
        );
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("bot_protection", event.waf_rule_id);
        assert_eq!("monitor", event.waf_action);
    }

    /// Builds one rate limit rule for the tests.
    fn rate_rule(
        id: &str,
        chars: Vec<proto::RateLimitCharacteristics>,
        expression: &str,
        threshold: u32,
        action: proto::WafAction,
        mitigation: u32,
    ) -> proto::RateLimitRule {
        proto::RateLimitRule {
            response_enabled: false,
            counting_mode: 0,
            response_status_codes: Vec::new(),
            id: id.to_string(),
            name: format!("rule-{id}"),
            expression: expression.to_string(),
            exception_expression: String::new(),
            characteristics: chars.into_iter().map(|c| c as i32).collect(),
            characteristic_params: Vec::new(),
            period_seconds: 60,
            threshold,
            action: action as i32,
            mitigation_timeout_seconds: mitigation,
            enabled: true,
            priority: 0,
        }
    }

    /// Installs an agent whose site carries the given rate limit rules and no
    /// WAF engine.
    async fn install_rate_agent(
        rules: Vec<proto::RateLimitRule>,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        install_rate_agent_with_groups(rules, Vec::new()).await
    }

    async fn install_rate_agent_with_groups(
        rules: Vec<proto::RateLimitRule>,
        ip_groups: Vec<proto::IpGroupSnapshot>,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        Arc<PingWafAgent>,
        tempfile::TempDir,
    ) {
        let installed = install_test_agent().await;
        installed
            .1
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: false,
                            ..Default::default()
                        }),
                        rate_limit_rules: rules,
                        ip_groups,
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        installed
    }

    /// Builds one GET request with an explicit path and optional cookie.
    async fn run_rate_request(
        plugin: &WafPlugin,
        client_ip: &str,
        path: &str,
        cookie: Option<&str>,
    ) -> RequestPluginResult {
        let cookie_line = cookie
            .map(|value| format!("Cookie: {value}\r\n"))
            .unwrap_or_default();
        let input_header = format!(
            "GET {path} HTTP/1.1\r\nHost: example.com\r\n{cookie_line}\r\n"
        );
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some(client_ip.to_string());
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap()
    }

    /// Constructs a response-counting rule using the legacy-safe flags.
    fn response_rate_rule(
        id: &str,
        action: proto::WafAction,
    ) -> proto::RateLimitRule {
        let mut rule = rate_rule(
            id,
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            1,
            action,
            300,
        );

        rule.counting_mode = 1;
        rule.response_status_codes = vec![404];
        rule.enabled = false;
        rule.response_enabled = true;
        rule.period_seconds = 86400;

        rule
    }

    /// Runs the request phase and optionally delivers upstream responses
    /// using the same session and request context.
    async fn run_response_rate_request(
        plugin: &WafPlugin,
        client_ip: &str,
        path: &str,
        statuses: &[u16],
    ) -> RequestPluginResult {
        let input_header =
            format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");

        let mock_io = Builder::new().read(input_header.as_bytes()).build();

        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some(client_ip.to_string());

        let result = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();

        if result == RequestPluginResult::Continue {
            for status in statuses {
                let mut response =
                    ResponseHeader::build(*status, None).unwrap();

                plugin
                    .handle_upstream_response(
                        &mut session,
                        &mut ctx,
                        &mut response,
                    )
                    .unwrap();

                // Response counting must never change the triggering
                // upstream response.
                assert_eq!(response.status.as_u16(), *status);
            }
        }

        result
    }

    #[tokio::test]
    async fn response_rate_lifecycle_request_without_response() {
        let (_guard, _agent, _dir) =
            install_rate_agent(vec![response_rate_rule(
                "rl-response-no-origin",
                proto::WafAction::Block,
            )])
            .await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        for _ in 0..5 {
            assert!(
                run_response_rate_request(&plugin, "203.0.113.20", "/", &[],)
                    .await
                    == RequestPluginResult::Continue
            );
        }

        assert_eq!(plugin.rate_counters.len(), 0);
    }

    #[tokio::test]
    async fn response_rate_lifecycle_nonmatching_status() {
        let (_guard, _agent, _dir) =
            install_rate_agent(vec![response_rate_rule(
                "rl-response-status",
                proto::WafAction::Block,
            )])
            .await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        for status in [200, 301, 403, 500, 503] {
            assert!(
                run_response_rate_request(
                    &plugin,
                    "203.0.113.21",
                    "/",
                    &[status],
                )
                .await
                    == RequestPluginResult::Continue
            );
        }

        assert_eq!(plugin.rate_counters.len(), 0);
    }

    #[tokio::test]
    async fn response_rate_lifecycle_threshold_and_block() {
        let (_guard, agent, _dir) =
            install_rate_agent(vec![response_rate_rule(
                "rl-response-block",
                proto::WafAction::Block,
            )])
            .await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // First response reaches the threshold.
        assert!(
            run_response_rate_request(&plugin, "203.0.113.22", "/", &[404],)
                .await
                == RequestPluginResult::Continue
        );

        // Second response exceeds the threshold but is not blocked.
        assert!(
            run_response_rate_request(&plugin, "203.0.113.22", "/", &[404],)
                .await
                == RequestPluginResult::Continue
        );

        // Detection is reported immediately, without another request.
        let event = agent.client.pop_log().await.unwrap();

        assert_eq!("rl-response-block", event.waf_rule_id);
        assert_eq!("monitor", event.waf_action);

        // The next matching request is mitigated.
        let result =
            run_response_rate_request(&plugin, "203.0.113.22", "/", &[]).await;

        let RequestPluginResult::Respond(response) = result else {
            panic!("expected response rate mitigation");
        };

        assert_eq!(429, response.status.as_u16());

        // A different client remains unaffected.
        assert!(
            run_response_rate_request(&plugin, "203.0.113.23", "/", &[200],)
                .await
                == RequestPluginResult::Continue
        );
    }

    #[tokio::test]
    async fn response_rate_lifecycle_duplicate_callback() {
        let (_guard, _agent, _dir) =
            install_rate_agent(vec![response_rate_rule(
                "rl-response-duplicate",
                proto::WafAction::Block,
            )])
            .await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        assert!(
            run_response_rate_request(
                &plugin,
                "203.0.113.24",
                "/",
                &[404, 404, 404],
            )
            .await
                == RequestPluginResult::Continue
        );

        assert_eq!(plugin.rate_counters.len(), 1);

        let count = plugin
            .rate_counters
            .map
            .iter()
            .next()
            .unwrap()
            .value()
            .count;

        assert_eq!(count, 1);

        // Duplicate callbacks must not activate mitigation.
        assert!(
            run_response_rate_request(&plugin, "203.0.113.24", "/", &[],).await
                == RequestPluginResult::Continue
        );
    }

    #[tokio::test]
    async fn response_rate_lifecycle_informational_response() {
        let (_guard, _agent, _dir) =
            install_rate_agent(vec![response_rate_rule(
                "rl-response-informational",
                proto::WafAction::Block,
            )])
            .await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        assert!(
            run_response_rate_request(
                &plugin,
                "203.0.113.25",
                "/",
                &[100, 103, 404],
            )
            .await
                == RequestPluginResult::Continue
        );

        assert_eq!(plugin.rate_counters.len(), 1);

        let count = plugin
            .rate_counters
            .map
            .iter()
            .next()
            .unwrap()
            .value()
            .count;

        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn response_rate_lifecycle_log_only() {
        let (_guard, agent, _dir) =
            install_rate_agent(vec![response_rate_rule(
                "rl-response-log",
                proto::WafAction::Log,
            )])
            .await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        for _ in 0..2 {
            assert!(
                run_response_rate_request(&plugin, "203.0.113.26", "/", &[404],)
                    .await == RequestPluginResult::Continue
            );
        }

        let event = agent.client.pop_log().await.unwrap();

        assert_eq!("rl-response-log", event.waf_rule_id);
        assert_eq!("monitor", event.waf_action);

        // Log action must never prevent requests reaching the origin.
        for _ in 0..3 {
            assert!(
                run_response_rate_request(&plugin, "203.0.113.26", "/", &[200],)
                    .await == RequestPluginResult::Continue
            );
        }
    }

    #[tokio::test]
    async fn response_rate_lifecycle_exception_expression() {
        let mut rule = response_rate_rule(
            "rl-response-exception",
            proto::WafAction::Block,
        );

        rule.exception_expression =
            r#"http.request.uri.path eq "/excluded""#.to_string();

        let (_guard, _agent, _dir) = install_rate_agent(vec![rule]).await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        for _ in 0..5 {
            assert!(
                run_response_rate_request(
                    &plugin,
                    "203.0.113.27",
                    "/excluded",
                    &[404],
                )
                .await
                    == RequestPluginResult::Continue
            );
        }

        assert_eq!(plugin.rate_counters.len(), 0);

        assert!(
            run_response_rate_request(
                &plugin,
                "203.0.113.27",
                "/other",
                &[404],
            )
            .await
                == RequestPluginResult::Continue
        );

        assert_eq!(plugin.rate_counters.len(), 1);
    }

    #[tokio::test]
    async fn response_rate_lifecycle_disabled_rule() {
        let mut rule =
            response_rate_rule("rl-response-disabled", proto::WafAction::Block);

        rule.response_enabled = false;

        let (_guard, _agent, _dir) = install_rate_agent(vec![rule]).await;

        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        for _ in 0..5 {
            assert!(
                run_response_rate_request(&plugin, "203.0.113.28", "/", &[404],)
                    .await == RequestPluginResult::Continue
            );
        }

        assert_eq!(plugin.rate_counters.len(), 0);
    }

    fn fingerprint_fixture() -> CacheRateLimitRule {
        serde_json::from_value(serde_json::json!({
            "id": "rl-fingerprint",
            "name": "Fingerprint test",
            "expression": "",
            "exception_expression": "",
            "characteristics": ["ip"],
            "characteristic_params": [],
            "period_seconds": 60,
            "threshold": 30,
            "action": "block",
            "mitigation_timeout_seconds": 300,
            "enabled": false,
            "priority": 100,
            "counting_mode": 1,
            "response_enabled": true,
            "response_status_codes": [403, 404]
        }))
        .unwrap()
    }

    fn response_fingerprint(rule: &CacheRateLimitRule) -> String {
        CompiledRateRule::build(rule, &HashMap::new())
            .unwrap()
            .response_config_fingerprint
            .unwrap()
    }

    #[test]
    fn response_rate_fingerprint_configuration_changes() {
        let base = fingerprint_fixture();
        let original = response_fingerprint(&base);

        let mut changed = base.clone();
        changed.threshold += 1;
        assert_ne!(original, response_fingerprint(&changed));

        let mut changed = base.clone();
        changed.period_seconds += 1;
        assert_ne!(original, response_fingerprint(&changed));

        let mut changed = base.clone();
        changed.mitigation_timeout_seconds += 1;
        assert_ne!(original, response_fingerprint(&changed));

        let mut changed = base.clone();
        changed.response_status_codes.push(405);
        assert_ne!(original, response_fingerprint(&changed));

        let mut changed = base.clone();
        changed.action = CacheWafAction::Log;
        assert_ne!(original, response_fingerprint(&changed));

        let mut changed = base.clone();
        changed.expression = r#"http.request.uri.path eq "/test""#.to_string();
        assert_ne!(original, response_fingerprint(&changed));

        let mut changed = base.clone();
        changed.exception_expression =
            r#"http.request.uri.path eq "/excluded""#.to_string();
        assert_ne!(original, response_fingerprint(&changed));

        let mut changed = base.clone();
        changed.characteristics.push("path".to_string());
        assert_ne!(original, response_fingerprint(&changed));
    }

    #[test]
    fn response_rate_fingerprint_ignores_cosmetic_changes() {
        let base = fingerprint_fixture();
        let original = response_fingerprint(&base);

        let mut changed = base.clone();
        changed.name = "Renamed rule".to_string();
        changed.priority += 1;

        assert_eq!(original, response_fingerprint(&changed));
    }

    #[test]
    fn response_rate_fingerprint_normalises_statuses() {
        let base = fingerprint_fixture();
        let original = response_fingerprint(&base);

        let mut changed = base.clone();
        changed.response_status_codes = vec![404, 403, 404];

        assert_eq!(original, response_fingerprint(&changed));
    }

    #[test]
    fn response_rate_fingerprint_request_mode_is_unchanged() {
        let mut rule = fingerprint_fixture();

        rule.counting_mode = 0;
        rule.enabled = true;
        rule.response_enabled = false;
        rule.response_status_codes.clear();

        let compiled = CompiledRateRule::build(&rule, &HashMap::new()).unwrap();

        assert!(compiled.response_config_fingerprint.is_none());
    }

    /// Above the GC threshold the expired-counter sweep runs at most once per
    /// interval instead of on every request: an attacker rotating unique keys
    /// must not turn each request into an O(N) walk over the whole map.
    #[test]
    fn rate_counter_gc_is_throttled_above_the_threshold() {
        let policy = RateLimitPolicy {
            rules: vec![CompiledRateRule {
                response_status_codes: None,
                response_config_fingerprint: None,
                id: "rl-gc".to_string(),
                name: "gc".to_string(),
                expression: None,
                exception: None,
                chars: vec![RateChar::Ip],
                period_secs: 60,
                threshold: 1_000_000,
                mitigation_secs: 0,
                action: RateAction::Block,
            }],
            last_gc_sweep: AtomicU64::new(0),
        };
        let counters = RateCounters::default();

        // Fill the map past the GC threshold with already-expired entries.
        let now = unix_now();
        for i in 0..=RATE_COUNTERS_GC_THRESHOLD {
            counters.map.insert(
                RateKey(i as u128),
                RateCounter {
                    window: 0,
                    count: 1,
                    blocked_until: 0,
                    expires_at: now.saturating_sub(1),
                },
            );
        }

        let request = RequestData::new("GET", "/");
        let evaluate = |counters: &RateCounters| {
            policy.evaluate(counters, &request, "example.com", false, None)
        };

        // First evaluation above the threshold wins the CAS and sweeps the
        // expired entries; the one legitimate live counter survives.
        evaluate(&counters);
        assert_eq!(counters.len(), 1);

        // Re-arm the map with expired entries and pin the last sweep to
        // "now": the interval has not elapsed, so repeated evaluations must
        // not sweep — the map stays at threshold+1 entries.
        for i in 0..=RATE_COUNTERS_GC_THRESHOLD {
            counters.map.insert(
                RateKey(i as u128),
                RateCounter {
                    window: 0,
                    count: 1,
                    blocked_until: 0,
                    expires_at: now.saturating_sub(1),
                },
            );
        }
        policy
            .last_gc_sweep
            .store(unix_now(), std::sync::atomic::Ordering::Relaxed);
        for _ in 0..5 {
            evaluate(&counters);
        }
        assert_eq!(counters.len(), RATE_COUNTERS_GC_THRESHOLD + 2);

        // Once the interval has passed (last sweep pinned far in the past),
        // the next evaluation sweeps again.
        policy
            .last_gc_sweep
            .store(0, std::sync::atomic::Ordering::Relaxed);
        evaluate(&counters);
        assert_eq!(counters.len(), 1);
    }

    /// Below the GC threshold expired entries are still purged, just at a
    /// much slower cadence: keys that stop receiving traffic (one-off
    /// scanner combinations) must not accumulate forever.
    #[test]
    fn rate_counters_expire_below_the_threshold() {
        let policy = RateLimitPolicy {
            rules: vec![CompiledRateRule {
                response_status_codes: None,
                response_config_fingerprint: None,
                id: "rl-idle".to_string(),
                name: "idle".to_string(),
                expression: None,
                exception: None,
                chars: vec![RateChar::Ip],
                period_secs: 60,
                threshold: 1_000_000,
                mitigation_secs: 0,
                action: RateAction::Block,
            }],
            last_gc_sweep: AtomicU64::new(0),
        };
        let counters = RateCounters::default();

        let request = RequestData::new("GET", "/");
        let evaluate = |counters: &RateCounters| {
            policy.evaluate(counters, &request, "example.com", false, None)
        };
        let stale = |i: usize| {
            (
                RateKey(i as u128),
                RateCounter {
                    window: 0,
                    count: 1,
                    blocked_until: 0,
                    expires_at: unix_now().saturating_sub(1),
                },
            )
        };

        // First evaluation wins the CAS (last sweep = 0) and purges the
        // seeded expired entries; only the live counter this request
        // creates survives.
        for i in 0..3 {
            let (k, v) = stale(i);
            counters.map.insert(k, v);
        }
        evaluate(&counters);
        assert_eq!(counters.len(), 1);

        // Pin the last sweep to "now": within the idle interval repeated
        // evaluations must not sweep the small map.
        for i in 0..3 {
            let (k, v) = stale(i);
            counters.map.insert(k, v);
        }
        policy
            .last_gc_sweep
            .store(unix_now(), std::sync::atomic::Ordering::Relaxed);
        for _ in 0..5 {
            evaluate(&counters);
        }
        assert_eq!(counters.len(), 4);

        // Once the idle interval has elapsed, the next evaluation purges
        // the expired entries again.
        policy.last_gc_sweep.store(
            unix_now().saturating_sub(RATE_COUNTERS_IDLE_GC_INTERVAL_SECS),
            std::sync::atomic::Ordering::Relaxed,
        );
        evaluate(&counters);
        assert_eq!(counters.len(), 1);
    }

    /// Wildcard sites let scanner-invented hosts cache per-host contexts;
    /// the host-cache sweep must drop entries idle beyond the TTL instead of
    /// letting them accumulate forever.
    #[tokio::test]
    async fn site_contexts_are_ttl_pruned() {
        let (_guard, agent, _dir) = install_test_agent().await;
        // Give the site a wildcard domain: any subdomain resolves, so any
        // Host header a scanner invents caches a full compiled context.
        agent
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "*.example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        waf: Some(proto::WafConfig {
                            enabled: true,
                            mode: 2, // block
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // First resolve caches the scanner host (the sweep gate arms here).
        plugin.resolve_site("scanner.example.com");
        assert!(plugin.site_contexts.contains_key("scanner.example.com"));

        // Age the entry beyond the TTL and re-arm the sweep gate.
        plugin
            .site_contexts
            .get_mut("scanner.example.com")
            .unwrap()
            .last_used = std::sync::atomic::AtomicU64::new(0);
        plugin.context_sweep.reset();

        // The next resolve prunes the idle entry and rebuilds it fresh.
        plugin.resolve_site("scanner.example.com");
        let cached = plugin.site_contexts.get("scanner.example.com").unwrap();
        assert!(
            cached.last_used.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "idle context must be pruned and re-stamped on the next resolve"
        );
    }

    #[test]
    fn rate_rule_build_filters_unenforceable_rules() {
        let build = |rule: proto::RateLimitRule| {
            CompiledRateRule::build(&CacheRateLimitRule {
                response_enabled: false,
                counting_mode: 0,
                response_status_codes: Vec::new(),
                id: rule.id,
                name: rule.name,
                expression: rule.expression,
                exception_expression: rule.exception_expression,
                characteristics: rule
                    .characteristics
                    .iter()
                    .map(|c| {
                        format!(
                            "{:?}",
                            proto::RateLimitCharacteristics::try_from(*c)
                                .unwrap_or(
                                    proto::RateLimitCharacteristics::RateLimitCharIp
                                )
                        )
                    })
                    .collect(),
                characteristic_params: Vec::new(),
                period_seconds: rule.period_seconds,
                threshold: rule.threshold,
                action: CacheWafAction::from(rule.action),
                mitigation_timeout_seconds: rule.mitigation_timeout_seconds,
                enabled: rule.enabled,
                priority: rule.priority,
            }, &HashMap::new())
        };

        // Zero threshold or period would never trip (or trip everything).
        assert!(
            build(rate_rule(
                "a",
                vec![proto::RateLimitCharacteristics::RateLimitCharIp],
                "",
                0,
                proto::WafAction::Block,
                60
            ))
            .is_none()
        );
        // Disabled rules are skipped.
        let mut disabled = rate_rule(
            "b",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            10,
            proto::WafAction::Block,
            0,
        );
        disabled.enabled = false;
        assert!(build(disabled).is_none());
        // Characteristics the edge cannot key on invalidate the whole rule.
        assert!(
            build(rate_rule(
                "c",
                vec![
                    proto::RateLimitCharacteristics::RateLimitCharIp,
                    proto::RateLimitCharacteristics::RateLimitCharJa3,
                ],
                "",
                10,
                proto::WafAction::Block,
                0
            ))
            .is_none()
        );
        // An allow action is an explicit exception and must compile, not be
        // silently dropped.
        let allow = build(rate_rule(
            "d",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            10,
            proto::WafAction::Allow,
            0,
        ))
        .unwrap();
        assert_eq!(RateAction::Allow, allow.action);
        // A parse failure leaves the rule out rather than matching nothing.
        assert!(
            build(rate_rule(
                "e",
                vec![proto::RateLimitCharacteristics::RateLimitCharIp],
                "http.request.uri.path ~~~",
                10,
                proto::WafAction::Block,
                0
            ))
            .is_none()
        );
        // The prost debug name of ip_nat normalises to the plain IP key.
        let nat = build(rate_rule(
            "f",
            vec![proto::RateLimitCharacteristics::RateLimitCharIpNat],
            "",
            10,
            proto::WafAction::Block,
            0,
        ))
        .unwrap();
        assert_eq!(vec![RateChar::Ip], nat.chars);
    }

    #[test]
    fn rate_limit_exception_skips_counting() {
        let rule = CompiledRateRule {
            response_status_codes: None,
            response_config_fingerprint: None,
            id: "except".to_string(),
            name: "except".to_string(),
            expression: None,
            exception: Some(
                parse_expression("http.request.uri.path starts_with \"/api\"")
                    .unwrap(),
            ),
            chars: vec![RateChar::Ip],
            period_secs: 60,
            threshold: 1,
            mitigation_secs: 0,
            action: RateAction::Block,
        };
        let policy = RateLimitPolicy {
            rules: vec![rule],
            last_gc_sweep: AtomicU64::new(0),
        };
        let counters = RateCounters::default();
        let request = RequestData::new("GET", "/api/x");
        let outcome = policy.evaluate(
            &counters,
            &request,
            "example.com",
            false,
            Some("203.0.113.7".parse().unwrap()),
        );
        assert!(outcome.deny.is_none());
        assert!(
            counters.map.is_empty(),
            "an excepted request must not be counted"
        );
    }

    #[test]
    fn rate_rule_build_accepts_parameterized_characteristics() {
        let build = |characteristics: &[&str], params: &[&str]| {
            CompiledRateRule::build(
                &CacheRateLimitRule {
                    response_enabled: false,
                    counting_mode: 0,
                    response_status_codes: Vec::new(),
                    id: "p".to_string(),
                    name: "rule-p".to_string(),
                    expression: String::new(),
                    exception_expression: String::new(),
                    characteristics: characteristics
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    characteristic_params: params
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    period_seconds: 60,
                    threshold: 10,
                    action: CacheWafAction::Block,
                    mitigation_timeout_seconds: 0,
                    enabled: true,
                    priority: 0,
                },
                &HashMap::new(),
            )
        };

        // Header names are matched case-insensitively, so the stored name is
        // lowercased; cookie and query names stay as configured.
        let header = build(&["RateLimitCharHeader"], &["X-Api-Key"]).unwrap();
        assert_eq!(
            vec![RateChar::Header("x-api-key".to_string())],
            header.chars
        );
        let cookie_query = build(
            &["RateLimitCharCookie", "RateLimitCharQuery"],
            &["Session", "lang"],
        )
        .unwrap();
        assert_eq!(
            vec![
                RateChar::Cookie("Session".to_string()),
                RateChar::Query("lang".to_string())
            ],
            cookie_query.chars
        );
        // A parameterized kind without a name cannot key a counter.
        assert!(build(&["RateLimitCharHeader"], &[]).is_none());
        assert!(build(&["RateLimitCharQuery"], &["  "]).is_none());
    }

    #[test]
    fn rate_limit_keys_parameterized_characteristics() {
        let rule = CompiledRateRule {
            response_status_codes: None,
            response_config_fingerprint: None,
            id: "rl-h".to_string(),
            name: "per-key".to_string(),
            expression: None,
            exception: None,
            chars: vec![
                RateChar::Header("X-Api-Key".to_string()),
                RateChar::Cookie("Session".to_string()),
                RateChar::Query("lang".to_string()),
            ],
            period_secs: 60,
            threshold: 1,
            mitigation_secs: 0,
            action: RateAction::Block,
        };
        let request = |headers: Vec<(&str, &str)>, query: &str| RequestData {
            method: "GET".to_string(),
            path: "/".to_string(),
            query: query.to_string(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            host: String::new(),
            body: None,
            client_ip: "1.1.1.1".to_string(),
            country_code: None,
            scheme: "http".to_string(),
            protocol: "HTTP/1.1".to_string(),
        };
        let parts = |request: &RequestData| {
            let mut parts = Vec::new();
            rule.key_parts(request, "s.test", None, |part| {
                parts.push(part.to_string())
            });
            parts
        };
        let key =
            |request: &RequestData| rule.counter_key(request, "s.test", None);

        let full = request(
            vec![("x-api-key", "v1"), ("Cookie", "a=1; Session=abc; b=2")],
            "lang=en&page=2",
        );
        assert_eq!(parts(&full), ["v1", "abc", "en"]);

        // Header matching is case-insensitive; a present-but-empty query
        // value keys as "" rather than the missing bucket.
        let mixed = request(vec![("X-API-KEY", "v1")], "lang=");
        assert_eq!(parts(&mixed), ["v1", "-", ""]);

        // Requests missing every parameterized value share the '-' bucket
        // instead of bypassing the counter.
        let empty = request(Vec::new(), "page=2");
        assert_eq!(parts(&empty), ["-", "-", "-"]);

        // Same values, same counter — however the request spelled them.
        let respelled = request(
            vec![("X-API-KEY", " v1 "), ("cookie", "Session=abc")],
            "page=2&lang=en",
        );
        assert_eq!(key(&full), key(&respelled));
        assert_ne!(key(&full), key(&mixed));
        assert_ne!(key(&mixed), key(&empty));
    }

    /// HTTP/2 clients may split the cookie jar over several `Cookie` fields
    /// (RFC 9113 §8.2.3, exercised by Chromium). Both the cookie map and the
    /// clearance extractor used to read only the first field, so a valid
    /// clearance placed after the split point was invisible and every request
    /// was challenged again (2026-11-24, issue #108).
    #[test]
    fn cookies_are_read_from_every_cookie_field() {
        let headers = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<(String, String)>>()
        };

        let split = headers(&[
            ("cookie", "app_id=12345; preferences=A=1|B=1"),
            ("cookie", "session_id=98765"),
            ("cookie", "__pingwaf_clearance=signed-token"),
        ]);
        let names: Vec<String> = parse_cookies(&split)
            .into_iter()
            .map(|(name, _)| name.to_string())
            .collect();
        assert_eq!(
            names,
            ["app_id", "preferences", "session_id", "__pingwaf_clearance"]
        );
        assert_eq!(clearance_cookie(&split).as_deref(), Some("signed-token"));

        // The layout must not matter: one joined field and a clearance in the
        // first field both resolve to the same value.
        let joined =
            headers(&[("Cookie", "app_id=1; __pingwaf_clearance=t; b=2")]);
        assert_eq!(clearance_cookie(&joined).as_deref(), Some("t"));
        let first = headers(&[
            ("Cookie", "__pingwaf_clearance=t2"),
            ("cookie", "app_id=1"),
        ]);
        assert_eq!(clearance_cookie(&first).as_deref(), Some("t2"));

        // No clearance anywhere stays None instead of matching something else.
        let none = headers(&[("cookie", "app_id=1"), ("cookie", "b=2")]);
        assert_eq!(clearance_cookie(&none), None);
    }

    /// The key is a digest, so what it must not lose is the boundary between
    /// the parts and the rule they belong to.
    #[test]
    fn rate_key_keeps_parts_and_rules_apart() {
        let rule = |id: &str| CompiledRateRule {
            response_status_codes: None,
            response_config_fingerprint: None,
            id: id.to_string(),
            name: "k".to_string(),
            expression: None,
            exception: None,
            chars: vec![RateChar::Host, RateChar::Path],
            period_secs: 60,
            threshold: 1,
            mitigation_secs: 0,
            action: RateAction::Block,
        };
        let a = rule("rule-a");
        let key = |rule: &CompiledRateRule, host: &str, path: &str| {
            rule.counter_key(&RequestData::new("GET", path), host, None)
        };
        assert_eq!(key(&a, "a.test", "/x"), key(&a, "a.test", "/x"));
        assert_ne!(key(&a, "a.test", "/x"), key(&a, "a.tes", "t/x"));
        assert_ne!(
            key(&a, "a.test", "/x"),
            key(&rule("rule-b"), "a.test", "/x")
        );
        assert_eq!(std::mem::size_of::<RateKey>(), 16);
    }

    fn counter(count: u32, blocked_until: u64, expires_at: u64) -> RateCounter {
        RateCounter {
            window: 0,
            count,
            blocked_until,
            expires_at,
        }
    }

    /// A flood of unique keys inside one window cannot grow the table past
    /// the cap: the single hits it consists of are the first to go, and the
    /// counters that matter — bans, and clients on their way to one — stay.
    #[test]
    fn rate_counters_are_capped_and_shed_the_cheapest_first() {
        let counters = RateCounters::default();
        let now = unix_now();
        let live = now + 600;

        counters
            .map
            .insert(RateKey(u128::MAX), counter(1, live, live));
        counters
            .map
            .insert(RateKey(u128::MAX - 1), counter(40, 0, live));
        let mut next = 0u128;
        while counters.len() < RATE_COUNTERS_MAX_ENTRIES {
            counters.map.insert(RateKey(next), counter(1, 0, live));
            next += 1;
        }

        assert!(counters.admit(now), "shedding makes room for a new key");
        assert!(
            counters.len()
                <= RATE_COUNTERS_MAX_ENTRIES - RATE_COUNTERS_SHED_ROOM
        );
        assert!(
            counters.map.contains_key(&RateKey(u128::MAX)),
            "a running ban survives the shed"
        );
        assert!(
            counters.map.contains_key(&RateKey(u128::MAX - 1)),
            "a counter with real state outlives single hits"
        );
    }

    /// A table full of running bans has nothing cheaper than a new key: the
    /// request goes uncounted, and the table is not walked again within the
    /// same second.
    #[test]
    fn rate_counters_full_of_bans_refuse_new_keys() {
        let policy = RateLimitPolicy {
            rules: vec![CompiledRateRule {
                response_status_codes: None,
                response_config_fingerprint: None,
                id: "rl-cap".to_string(),
                name: "cap".to_string(),
                expression: None,
                exception: None,
                chars: vec![RateChar::Ip],
                period_secs: 60,
                threshold: 1,
                mitigation_secs: 600,
                action: RateAction::Block,
            }],
            // The expired-counter sweep is not what this test is about.
            last_gc_sweep: AtomicU64::new(unix_now()),
        };
        let counters = RateCounters::default();
        let live = unix_now() + 600;
        for i in 0..RATE_COUNTERS_MAX_ENTRIES {
            counters
                .map
                .insert(RateKey(i as u128), counter(2, live, live));
        }

        let mut request = RequestData::new("GET", "/");
        request.client_ip = "198.51.100.7".to_string();
        for _ in 0..3 {
            let outcome =
                policy.evaluate(&counters, &request, "s.test", false, None);
            assert!(outcome.deny.is_none(), "an uncounted request passes");
        }
        assert_eq!(counters.len(), RATE_COUNTERS_MAX_ENTRIES);
        assert_eq!(
            counters
                .uncounted
                .load(std::sync::atomic::Ordering::Relaxed),
            3
        );

        // A key that already has a counter is still enforced at the cap.
        let known = policy.rules[0].counter_key(&request, "s.test", None);
        counters.map.remove(&RateKey(0));
        counters.map.insert(known, counter(2, live, live));
        let outcome =
            policy.evaluate(&counters, &request, "s.test", false, None);
        assert!(outcome.deny.is_some(), "the ban of a known key holds");
    }

    #[test]
    fn count_magnitude_steps_once_per_doubling() {
        let magnitudes: Vec<usize> = [0, 1, 2, 3, 4, 7, 8, u32::MAX]
            .into_iter()
            .map(count_magnitude)
            .collect();
        assert_eq!(magnitudes, [0, 1, 2, 2, 3, 3, 4, 32]);
    }

    #[test]
    fn rate_policy_counts_per_key_and_expires() {
        let policy = RateLimitPolicy {
            rules: vec![CompiledRateRule {
                response_status_codes: None,
                response_config_fingerprint: None,
                id: "rl".to_string(),
                name: "per-ip".to_string(),
                expression: None,
                exception: None,
                chars: vec![RateChar::Ip],
                period_secs: 60,
                threshold: 1,
                mitigation_secs: 0,
                action: RateAction::Block,
            }],
            last_gc_sweep: AtomicU64::new(0),
        };
        let counters = RateCounters::default();
        let request = |ip: &str, path: &str| RequestData {
            method: "GET".to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: Vec::new(),
            host: String::new(),
            body: None,
            client_ip: ip.to_string(),
            country_code: None,
            scheme: "http".to_string(),
            protocol: "HTTP/1.1".to_string(),
        };

        assert!(
            policy
                .evaluate(
                    &counters,
                    &request("1.1.1.1", "/"),
                    "s.test",
                    false,
                    "1.1.1.1".parse().ok(),
                )
                .deny
                .is_none()
        );
        let outcome = policy.evaluate(
            &counters,
            &request("1.1.1.1", "/"),
            "s.test",
            false,
            "1.1.1.1".parse().ok(),
        );
        let deny = outcome.deny.expect("second request must trip");
        assert!(!deny.challenge);
        assert!(deny.retry_after > 0 && deny.retry_after <= 60);

        // A different key (IP or path dimension) keeps its own counter.
        assert!(
            policy
                .evaluate(
                    &counters,
                    &request("2.2.2.2", "/"),
                    "s.test",
                    false,
                    "2.2.2.2".parse().ok(),
                )
                .deny
                .is_none()
        );
    }

    #[tokio::test]
    async fn rate_limit_expression_matches_named_ip_group() {
        let rule = rate_rule(
            "rl-ip-group",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            r#"ip.src in ip.src.group("trusted_networks")"#,
            1,
            proto::WafAction::Block,
            60,
        );
        let ip_groups = vec![proto::IpGroupSnapshot {
            group_key: "trusted_networks".to_string(),
            ip_ranges: vec!["203.0.113.0/24".to_string()],
        }];
        let (_guard, _agent, _dir) =
            install_rate_agent_with_groups(vec![rule], ip_groups).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        assert!(
            run_rate_request(&plugin, "203.0.113.9", "/", None).await
                == RequestPluginResult::Continue
        );
        let RequestPluginResult::Respond(response) =
            run_rate_request(&plugin, "203.0.113.9", "/", None).await
        else {
            panic!("trusted group member should be rate limited");
        };
        assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, response.status);

        // An address outside the group must not be counted by this rule.
        for _ in 0..3 {
            assert!(
                run_rate_request(&plugin, "198.51.100.7", "/", None).await
                    == RequestPluginResult::Continue
            );
        }
    }

    #[tokio::test]
    async fn rate_limit_named_ip_group_exception_skips_counting() {
        let mut rule = rate_rule(
            "rl-ip-group-exception",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            1,
            proto::WafAction::Block,
            60,
        );
        rule.exception_expression =
            r#"ip.src in ip.src.group("trusted_networks")"#.to_string();
        let ip_groups = vec![proto::IpGroupSnapshot {
            group_key: "trusted_networks".to_string(),
            ip_ranges: vec!["203.0.113.0/24".to_string()],
        }];
        let (_guard, _agent, _dir) =
            install_rate_agent_with_groups(vec![rule], ip_groups).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // Members of the exception group never consume the rule's counter.
        for _ in 0..3 {
            assert_eq!(
                RequestPluginResult::Continue,
                run_rate_request(&plugin, "203.0.113.9", "/", None).await
            );
        }

        // A non-member is still subject to the rate limit.
        assert_eq!(
            RequestPluginResult::Continue,
            run_rate_request(&plugin, "198.51.100.7", "/", None).await
        );
        let RequestPluginResult::Respond(response) =
            run_rate_request(&plugin, "198.51.100.7", "/", None).await
        else {
            panic!("non-member should be rate limited");
        };
        assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, response.status);
    }

    #[tokio::test]
    async fn rate_limit_not_in_named_ip_group_supports_ipv6() {
        let rule = rate_rule(
            "rl-ip-group-not-in-v6",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            r#"ip.src not in ip.src.group("blocked_ipv6")"#,
            1,
            proto::WafAction::Block,
            60,
        );
        let ip_groups = vec![proto::IpGroupSnapshot {
            group_key: "blocked_ipv6".to_string(),
            ip_ranges: vec!["2001:db8::/32".to_string()],
        }];
        let (_guard, _agent, _dir) =
            install_rate_agent_with_groups(vec![rule], ip_groups).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // IPv6 addresses inside the group are excluded by "not in".
        for _ in 0..3 {
            assert_eq!(
                RequestPluginResult::Continue,
                run_rate_request(&plugin, "2001:db8::1", "/", None).await
            );
        }

        // An IPv6 address outside the group is counted and rate limited.
        assert_eq!(
            RequestPluginResult::Continue,
            run_rate_request(&plugin, "2001:4860:4860::8888", "/", None).await
        );
        let RequestPluginResult::Respond(response) =
            run_rate_request(&plugin, "2001:4860:4860::8888", "/", None).await
        else {
            panic!("IPv6 non-member should be rate limited");
        };
        assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, response.status);
    }

    /// A block action answers the third request over the threshold with 429
    /// while other IPs keep their own counters.
    #[tokio::test]
    async fn test_rate_limit_blocks_over_threshold() {
        let (_guard, _agent, _dir) = install_rate_agent(vec![rate_rule(
            "rl-block",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            2,
            proto::WafAction::Block,
            60,
        )])
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        assert!(
            run_rate_request(&plugin, "203.0.113.9", "/", None).await
                == RequestPluginResult::Continue
        );
        assert!(
            run_rate_request(&plugin, "203.0.113.9", "/", None).await
                == RequestPluginResult::Continue
        );
        let RequestPluginResult::Respond(resp) =
            run_rate_request(&plugin, "203.0.113.9", "/", None).await
        else {
            panic!("expected the rate limit to answer");
        };
        assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, resp.status);

        // Another client IP is unaffected.
        assert!(
            run_rate_request(&plugin, "203.0.113.10", "/", None).await
                == RequestPluginResult::Continue
        );
    }

    /// The path characteristic splits counters and the expression restricts
    /// which requests a rule counts at all.
    #[tokio::test]
    async fn test_rate_limit_path_and_expression() {
        let (_guard, _agent, _dir) = install_rate_agent(vec![rate_rule(
            "rl-api",
            vec![
                proto::RateLimitCharacteristics::RateLimitCharIp,
                proto::RateLimitCharacteristics::RateLimitCharPath,
            ],
            r#"http.request.uri.path starts_with "/api/""#,
            1,
            proto::WafAction::Block,
            0,
        )])
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // First hit counts, second trips, a different path keeps its own
        // counter and requests outside /api/ are never counted.
        assert!(
            run_rate_request(&plugin, "203.0.113.11", "/api/list", None).await
                == RequestPluginResult::Continue
        );
        let RequestPluginResult::Respond(resp) =
            run_rate_request(&plugin, "203.0.113.11", "/api/list", None).await
        else {
            panic!("expected the rate limit to answer");
        };
        assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, resp.status);

        // The tripped client is refused at the edge for the retry window:
        // even an uncounted path is answered without reaching the counters.
        let RequestPluginResult::Respond(resp) =
            run_rate_request(&plugin, "203.0.113.11", "/other", None).await
        else {
            panic!("expected the edge block to answer");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

        // A fresh client proves the path characteristic splits counters
        // (/api/detail keeps counting from zero) and the expression keeps
        // non-/api/ requests out of the rule entirely.
        assert!(
            run_rate_request(&plugin, "203.0.113.15", "/api/list", None).await
                == RequestPluginResult::Continue
        );
        assert!(
            run_rate_request(&plugin, "203.0.113.15", "/api/detail", None)
                .await
                == RequestPluginResult::Continue
        );
        assert!(
            run_rate_request(&plugin, "203.0.113.15", "/other", None).await
                == RequestPluginResult::Continue
        );
        assert!(
            run_rate_request(&plugin, "203.0.113.15", "/other", None).await
                == RequestPluginResult::Continue
        );
    }

    /// The log action ships a security event but lets the request continue.
    #[tokio::test]
    async fn test_rate_limit_log_action_records_event() {
        let (_guard, agent, _dir) = install_rate_agent(vec![rate_rule(
            "rl-log",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            1,
            proto::WafAction::Log,
            0,
        )])
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        assert!(
            run_rate_request(&plugin, "203.0.113.12", "/", None).await
                == RequestPluginResult::Continue
        );
        assert!(
            run_rate_request(&plugin, "203.0.113.12", "/", None).await
                == RequestPluginResult::Continue
        );
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!("rl-log", event.waf_rule_id);
        assert_eq!("monitor", event.waf_action);
    }

    /// The challenge action serves the JS challenge; a client holding a valid
    /// clearance cookie is exempt and keeps passing.
    #[tokio::test]
    async fn test_rate_limit_challenge_and_clearance() {
        let (_guard, _agent, _dir) = install_rate_agent(vec![rate_rule(
            "rl-challenge",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            1,
            proto::WafAction::Challenge,
            60,
        )])
        .await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();

        // The second request trips and receives the challenge page.
        assert!(
            run_rate_request(&plugin, "203.0.113.13", "/", None).await
                == RequestPluginResult::Continue
        );
        let RequestPluginResult::Respond(resp) =
            run_rate_request(&plugin, "203.0.113.13", "/", None).await
        else {
            panic!("expected the challenge to answer");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

        // A solved clearance exempts the client: the rule neither counts nor
        // stops it, even though the counter is already over the threshold.
        let secret = resolve_cookie_secret("");
        let manager = CookieManager::new(secret.as_bytes(), 3600);
        let cookie = manager.issue_clearance(
            ClearanceLevel::NonInteractive,
            "example.com",
            "fingerprint",
        );
        assert!(
            run_rate_request(
                &plugin,
                "203.0.113.13",
                "/",
                Some(&format!("{CLEARANCE_COOKIE_NAME}={cookie}"))
            )
            .await
                == RequestPluginResult::Continue
        );
    }

    fn static_suffixes() -> Vec<String> {
        ["css", "js", "png"].into_iter().map(String::from).collect()
    }

    #[test]
    fn static_path_matches_the_last_segment_extension() {
        let suffixes = static_suffixes();
        assert!(is_static_path("/assets/logo.PNG", &suffixes));
        assert!(is_static_path("/static/app.min.js", &suffixes));
        assert!(is_static_path("/a/b/style.css?ver=7", &suffixes));
        assert!(is_static_path("/a/b/pic.png#frag", &suffixes));
        // Not static: no extension, dotless last segment, unknown or
        // separator-bearing extension.
        assert!(!is_static_path("/", &suffixes));
        assert!(!is_static_path("/api/users", &suffixes));
        assert!(!is_static_path("/a.b/c", &suffixes));
        assert!(!is_static_path("/assets/logo.gif", &suffixes));
        assert!(!is_static_path("/assets/logo.png/x", &suffixes));
        assert!(!is_static_path("/file.", &suffixes));
        // The plain suffix without a dot separator is not a match.
        assert!(!is_static_path("/css", &suffixes));
    }

    #[test]
    fn static_path_needs_a_non_empty_suffix_list() {
        assert!(!is_static_path("/logo.png", &[]));
    }

    fn skip_pending(path: &str, waf_triggered: bool) -> PendingAccess {
        PendingAccess {
            site_id: "site-1".to_string(),
            client_ip: "203.0.113.7".to_string(),
            method: "GET".to_string(),
            scheme: "https".to_string(),
            protocol: "HTTP/2.0".to_string(),
            host: "example.com".to_string(),
            path: path.to_string(),
            query: String::new(),
            user_agent: "test".to_string(),
            referer: String::new(),
            tls_version: String::new(),
            country_code: String::new(),
            asn: 0,
            user_identity: String::new(),
            request_headers: Vec::new(),
            request_body: None,
            request_body_size: 0,
            request_body_truncated: false,
            body_limit: 0,
            body_charge: BodyCharge::new(&PENDING_BODIES),
            response: None,
            waf_triggered,
            path_bypasses_challenge: false,
            path_bypasses_rate_limit: false,
            start: Instant::now(),
        }
    }

    /// A pending entry charged against `budget` instead of the shared pool,
    /// so a test owns the numbers it asserts on.
    fn budgeted_pending(budget: &'static BodyBudget) -> PendingAccess {
        PendingAccess {
            body_limit: 4096,
            body_charge: BodyCharge::new(budget),
            ..skip_pending("/upload", false)
        }
    }

    /// The pool's body budget decides whether a request-body prefix is kept:
    /// one that does not fit leaves the entry in place, logged as truncated,
    /// and the bytes come back when an entry leaves the pool.
    #[test]
    fn request_body_prefix_is_charged_against_the_pool_budget() {
        static BUDGET: BodyBudget = BodyBudget::new(1000);
        PENDING_ACCESS
            .insert("body-budget-a".to_string(), budgeted_pending(&BUDGET));
        PENDING_ACCESS
            .insert("body-budget-b".to_string(), budgeted_pending(&BUDGET));

        amend_pending_access_body(
            "body-budget-a",
            Some(vec![b'a'; 700]),
            700,
            false,
        );
        amend_pending_access_body(
            "body-budget-b",
            Some(vec![b'b'; 700]),
            700,
            false,
        );
        assert_eq!(700, BUDGET.held());
        {
            let kept = PENDING_ACCESS.get("body-budget-a").unwrap();
            assert_eq!(Some(700), kept.request_body.as_ref().map(Vec::len));
            assert!(!kept.request_body_truncated);
        }
        {
            let shed = PENDING_ACCESS.get("body-budget-b").unwrap();
            assert!(shed.request_body.is_none());
            assert!(shed.request_body_truncated);
            assert_eq!(700, shed.request_body_size);
        }

        PENDING_ACCESS.remove("body-budget-a");
        assert_eq!(0, BUDGET.held(), "a removed entry returns its bytes");

        amend_pending_access_body(
            "body-budget-b",
            Some(vec![b'b'; 700]),
            700,
            false,
        );
        assert_eq!(700, BUDGET.held());
        // A second amendment replaces the prefix; it is not charged twice.
        amend_pending_access_body(
            "body-budget-b",
            Some(vec![b'b'; 300]),
            300,
            false,
        );
        assert_eq!(300, BUDGET.held());
        {
            let entry = PENDING_ACCESS.get("body-budget-b").unwrap();
            assert_eq!(Some(300), entry.request_body.as_ref().map(Vec::len));
            assert!(!entry.request_body_truncated);
        }
        PENDING_ACCESS.remove("body-budget-b");
        assert_eq!(0, BUDGET.held());
    }

    /// A held response charges only the bytes it keeps, and stops capturing —
    /// keeping what it has, marked truncated — once the pool is full.
    #[test]
    fn response_body_prefix_is_charged_against_the_pool_budget() {
        static BUDGET: BodyBudget = BodyBudget::new(1000);
        let capturing = || {
            let mut facts = ResponseFacts::generated(200);
            facts.capture_body = true;
            facts
        };

        let mut charge = BodyCharge::new(&BUDGET);
        let mut facts = capturing();
        facts.absorb_held(&[b'x'; 600], 4096, &mut charge);
        facts.absorb_held(&[b'x'; 600], 4096, &mut charge);
        facts.absorb_held(&[b'x'; 100], 4096, &mut charge);
        assert_eq!(Some(600), facts.body.as_ref().map(Vec::len));
        assert_eq!(1300, facts.body_size);
        assert!(facts.truncated());
        assert_eq!(600, BUDGET.held());

        // Nothing was kept for this one, yet its log still says a body was
        // there.
        let mut late_charge = BodyCharge::new(&BUDGET);
        let mut late = capturing();
        late.absorb_held(&[b'x'; 500], 4096, &mut late_charge);
        assert_eq!(Some(0), late.body.as_ref().map(Vec::len));
        assert!(late.truncated());
        assert_eq!(600, BUDGET.held());

        drop(charge);
        assert_eq!(0, BUDGET.held());

        // Only the kept prefix is charged, never the whole chunk; a response
        // whose body is not captured is charged nothing.
        let mut charge = BodyCharge::new(&BUDGET);
        let mut facts = capturing();
        facts.absorb_held(&[b'x'; 5000], 256, &mut charge);
        facts.absorb_held(&[b'x'; 5000], 256, &mut charge);
        assert_eq!(256, BUDGET.held());
        let mut uncaptured = ResponseFacts::generated(200);
        uncaptured.absorb_held(&[b'x'; 500], 4096, &mut charge);
        assert!(uncaptured.body.is_none());
        assert_eq!(256, BUDGET.held());
    }

    #[tokio::test]
    async fn skip_decision_follows_settings_and_verdicts() {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            cache_dir: dir.path().to_string_lossy().to_string(),
            fail_open: true,
            ..Default::default()
        };
        let (_guard, _agent, _dir) = install_test_agent_with(config, dir).await;
        let agent = PingWafAgent::instance().unwrap();

        // No log_settings at all: nothing is skipped (old control plane).
        assert!(!should_skip_access_log(
            &agent,
            &skip_pending("/logo.png", false)
        ));

        // Filter on: static paths without a security event are skipped…
        agent
            .rule_cache
            .update_from_bundle(&proto::RuleBundle {
                site_id: "site-1".to_string(),
                config_hash: "hash-1".to_string(),
                log_settings: Some(proto::LogSettings {
                    skip_static_access_logs: Some(true),
                    static_suffixes: static_suffixes(),
                }),
                ..Default::default()
            })
            .unwrap();
        assert!(should_skip_access_log(
            &agent,
            &skip_pending("/assets/logo.png?ver=1", false)
        ));
        // …but a request that triggered a rule is always logged…
        assert!(!should_skip_access_log(
            &agent,
            &skip_pending("/assets/logo.png", true)
        ));
        // …as are non-static paths…
        assert!(!should_skip_access_log(
            &agent,
            &skip_pending("/api/users", false)
        ));
        // …and an empty suffix list skips nothing.
        agent
            .rule_cache
            .update_from_bundle(&proto::RuleBundle {
                site_id: "site-1".to_string(),
                config_hash: "hash-2".to_string(),
                log_settings: Some(proto::LogSettings {
                    skip_static_access_logs: Some(true),
                    static_suffixes: Vec::new(),
                }),
                ..Default::default()
            })
            .unwrap();
        assert!(!should_skip_access_log(
            &agent,
            &skip_pending("/assets/logo.png", false)
        ));

        // Switch off: nothing is skipped again.
        agent
            .rule_cache
            .update_from_bundle(&proto::RuleBundle {
                site_id: "site-1".to_string(),
                config_hash: "hash-3".to_string(),
                log_settings: Some(proto::LogSettings {
                    skip_static_access_logs: Some(false),
                    static_suffixes: static_suffixes(),
                }),
                ..Default::default()
            })
            .unwrap();
        assert!(!should_skip_access_log(
            &agent,
            &skip_pending("/assets/logo.png", false)
        ));
    }

    fn path_exception(
        id: &str,
        path: &str,
        match_type: &str,
        skip_layers: &[&str],
    ) -> CachePathException {
        CachePathException {
            id: id.to_string(),
            path: path.to_string(),
            match_type: match_type.to_string(),
            skip_layers: skip_layers.iter().map(|l| l.to_string()).collect(),
            enabled: true,
            log_hits: false,
            note: String::new(),
        }
    }

    #[test]
    fn path_exception_match_semantics() {
        let compiled = PathExceptions::build(&[
            path_exception("e1", "/health", "exact", &["waf"]),
            path_exception("e2", "/api", "prefix", &["waf"]),
            path_exception("e3", "/static/*", "wildcard", &["waf"]),
        ])
        .unwrap();

        // Exact: strict equality, no prefix spillover.
        assert_eq!(
            compiled.match_path("/health").unwrap().id,
            "e1",
            "exact matches the path itself"
        );
        assert!(
            compiled.match_path("/health/x").is_none(),
            "exact must not match a subpath"
        );
        assert!(
            compiled.match_path("/healthy").is_none(),
            "exact must not match a shared prefix"
        );

        // Prefix: the path itself or anything below it — never a sibling
        // that merely shares characters.
        assert_eq!(compiled.match_path("/api").unwrap().id, "e2");
        assert_eq!(compiled.match_path("/api/x").unwrap().id, "e2");
        assert!(
            compiled.match_path("/apix").is_none(),
            "/api must not match /apix"
        );
        assert!(compiled.match_path("/api/x/y").is_some());

        // Wildcard: a single trailing `*`, segment prefix of the stripped
        // pattern.
        assert_eq!(compiled.match_path("/static/x").unwrap().id, "e3");
        assert_eq!(compiled.match_path("/static/x/y").unwrap().id, "e3");
        assert!(
            compiled.match_path("/static").is_none(),
            "/static/* must not match the bare segment"
        );

        // Query strings are ignored by construction; unknown match types
        // degrade to prefix, disabled entries are dropped.
        let degraded = PathExceptions::build(&[
            path_exception("d1", "/legacy", "fuzzy", &["waf"]),
            path_exception("d2", "/off", "prefix", &["waf"]),
        ])
        .unwrap();
        let mut off = path_exception("d2", "/off", "prefix", &["waf"]);
        off.enabled = false;
        let with_disabled = PathExceptions::build(&[
            off,
            path_exception("d1", "/legacy", "fuzzy", &["waf"]),
        ])
        .unwrap();
        assert_eq!(degraded.match_path("/legacy").unwrap().id, "d1");
        assert!(with_disabled.match_path("/off").is_none());
        assert_eq!(with_disabled.match_path("/legacy").unwrap().id, "d1");
    }

    #[test]
    fn path_exception_applies_in_every_waf_mode() {
        let mut rules = site_rules(None);
        rules.observation_mode = false;
        rules.path_exceptions =
            vec![path_exception("e1", "/api", "prefix", &["waf"])];
        let block_site = SiteContext::build(&rules);
        assert!(
            resolve_path_bypass(&block_site, "/api/x").is_some(),
            "block mode must honour an operator-configured exception"
        );

        rules.observation_mode = true;
        let monitor_site = SiteContext::build(&rules);
        let bypass = resolve_path_bypass(&monitor_site, "/api/x")
            .expect("monitor mode honours the exception too");
        assert_eq!(bypass.id, "e1");
    }

    #[test]
    fn path_exception_regex_matches_unanchored_and_case_sensitive() {
        let compiled = PathExceptions::build(&[
            path_exception("r1", r"^/api/(v1|v2)/", "regex", &["waf"]),
            path_exception("r2", r"/Admin/", "regex", &["bot"]),
            path_exception("r3", r"(?i)^/docs/", "regex", &["access"]),
            // A pattern the control plane refuses on save: ignored here, and
            // never widened into a prefix match.
            path_exception("bad", r"^/broken(", "regex", &["waf"]),
            path_exception("e1", "/api/v1/pinned", "exact", &["bot"]),
            path_exception("p1", "/other", "prefix", &["bot"]),
        ])
        .unwrap();

        assert_eq!(compiled.match_path("/api/v1/x").unwrap().id, "r1");
        assert_eq!(compiled.match_path("/api/v2/x").unwrap().id, "r1");
        // Existing match types keep their precedence over regex.
        assert_eq!(compiled.match_path("/api/v1/pinned").unwrap().id, "e1");
        assert_eq!(compiled.match_path("/other/x").unwrap().id, "p1");
        // Unanchored: the pattern matches anywhere in the path…
        assert_eq!(compiled.match_path("/x/Admin/y").unwrap().id, "r2");
        // …and case-sensitive unless the pattern opts in.
        assert!(compiled.match_path("/x/admin/y").is_none());
        assert_eq!(compiled.match_path("/DOCS/a").unwrap().id, "r3");
        // The invalid pattern neither matches nor fails the build.
        assert!(compiled.match_path("/broken").is_none());
    }

    #[test]
    fn challenge_layer_suppresses_a_policy_challenge() {
        let denial = Denial {
            rule_id: "ip1".to_string(),
            rule_name: "IP rule".to_string(),
            detail: "client ip matched challenge rule".to_string(),
            challenge: true,
            basic_auth: false,
        };
        let request = probe("");

        let skipped = WafPlugin::deny_request(
            None,
            "site1",
            "req-skip",
            "example.com",
            &request,
            &denial,
            "/x",
            test_mint_fallback(4),
            true,
            "ip_geo",
        );
        assert!(matches!(skipped, RequestPluginResult::Continue));

        // Without the exception the challenge page still goes out, and a
        // block is never suppressed by the challenge layer.
        let served = WafPlugin::deny_request(
            None,
            "site1",
            "req-serve",
            "example.com",
            &request,
            &denial,
            "/x",
            test_mint_fallback(4),
            false,
            "ip_geo",
        );
        assert!(matches!(served, RequestPluginResult::Respond(_)));

        // A block is never waived by the challenge layer, even when the path
        // exception asks to skip challenges.
        let block = Denial {
            challenge: false,
            ..denial
        };
        let blocked = WafPlugin::deny_request(
            None,
            "site1",
            "req-block",
            "example.com",
            &request,
            &block,
            "/x",
            test_mint_fallback(4),
            true,
            "ip_geo",
        );
        assert!(matches!(blocked, RequestPluginResult::Respond(_)));
    }

    /// Reads one response header value, case-insensitively.
    fn response_header(resp: &HttpResponse, name: &str) -> Option<String> {
        resp.headers
            .as_ref()?
            .iter()
            .find(|(n, _)| n.as_str() == name)
            .map(|(_, v)| v.to_str().unwrap_or_default().to_string())
    }

    /// Regression (R2): a challenge minted by a WAF rule / access verdict goes
    /// through the same guarded path as the CC gate.
    ///
    /// It used to be built with the plugin's static `pow_difficulty`, which no
    /// site configures and which no per-IP budget covered — so a rule
    /// challenge ignored the site's difficulty and could be minted without
    /// limit. The mint must now use the site's base difficulty, record that
    /// difficulty for verification, and cost the shared issuance budget.
    #[tokio::test]
    async fn waf_challenge_verdicts_share_the_site_difficulty_and_budget() {
        let (_guard, _agent, _dir) =
            crate::challenge::tests::install_challenge_agent(Some(
                crate::challenge::tests::site_challenge_config(1, 300, 6, 6),
            ))
            .await;
        let denial = Denial {
            rule_id: "ip1".to_string(),
            rule_name: "IP rule".to_string(),
            detail: "client ip matched challenge rule".to_string(),
            challenge: true,
            basic_auth: false,
        };
        let mut request = probe("");
        // A client no other test uses: the guards are process-wide.
        request.client_ip = "198.51.100.21".to_string();
        // A fallback that would mint difficulty 20: the site's 6 must win.
        let fallback = test_mint_fallback(20);

        let first = WafPlugin::deny_request(
            None,
            "site-1",
            "req-waf-mint-1",
            "example.com",
            &request,
            &denial,
            "/x",
            fallback,
            false,
            "ip_geo",
        );
        let RequestPluginResult::Respond(resp) = first else {
            panic!("a challenge denial must answer");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
        let body = String::from_utf8_lossy(&resp.body).to_string();
        assert!(
            body.contains("difficulty: 6"),
            "the site's base difficulty must be used: {body}"
        );
        assert_eq!(
            Some("challenge".to_string()),
            response_header(&resp, "x-pingwaf-mitigated")
        );
        // The page states the difficulty the verifier will demand.
        let pending = crate::challenge::peek_pending("req-waf-mint-1")
            .expect("the WAF mint must register a pending challenge");
        assert_eq!(6, pending.difficulty);

        // The shared budget refuses the next page for the same client: a rule
        // challenge cannot be used to bypass the per-IP limit.
        let second = WafPlugin::deny_request(
            None,
            "site-1",
            "req-waf-mint-2",
            "example.com",
            &request,
            &denial,
            "/x",
            fallback,
            false,
            "ip_geo",
        );
        let RequestPluginResult::Respond(resp) = second else {
            panic!("over the budget the WAF must answer");
        };
        assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, resp.status);
        assert_eq!(
            Some("block".to_string()),
            response_header(&resp, "x-pingwaf-mitigated")
        );
        assert!(
            crate::challenge::peek_pending("req-waf-mint-2").is_none(),
            "a refused page must not leave a pending challenge"
        );
    }

    #[test]
    fn server_timing_lists_every_phase() {
        assert_eq!(
            server_timing_value(3, Some(8), "hit", 12),
            "waf;dur=3, upstream;dur=8, cache;desc=\"hit\", total;dur=12"
        );
        // A generated answer has no upstream; cache is omitted when disabled.
        assert_eq!(
            server_timing_value(0, None, "", 1),
            "waf;dur=0, total;dur=1"
        );
    }

    #[test]
    fn server_timing_is_appended_to_an_origin_header() {
        assert_eq!(
            merge_server_timing(Some("origin;dur=5"), "waf;dur=1, total;dur=2"),
            "waf;dur=1, total;dur=2, origin;dur=5"
        );
        assert_eq!(merge_server_timing(None, "total;dur=1"), "total;dur=1");
        assert_eq!(merge_server_timing(Some(""), "total;dur=1"), "total;dur=1");
    }

    #[test]
    fn generated_response_merges_server_timing_headers() {
        let mut response = block_page("req-1", "blocked");
        insert_server_timing(&mut response, "waf;dur=1, total;dur=2");
        insert_server_timing(&mut response, "waf;dur=3, total;dur=4");

        let value = response
            .headers
            .as_ref()
            .unwrap()
            .iter()
            .find(|(name, _)| name.as_str() == "server-timing")
            .map(|(_, value)| value.to_str().unwrap().to_string())
            .unwrap();
        assert_eq!(value, "waf;dur=3, total;dur=4, waf;dur=1, total;dur=2");
    }

    /// Standalone deployments have no agent, but the challenge plugin still
    /// signs with the process-wide fallback: clearance validation must use the
    /// same key instead of rejecting every cookie.
    #[tokio::test]
    async fn clearance_is_valid_without_an_agent() {
        let _guard = lock_agent().await;
        PingWafAgent::set_agent_instance(None);

        let secret = resolve_cookie_secret("");
        let manager = CookieManager::new(secret.as_bytes(), 3600);
        let cookie = manager.issue_clearance(
            ClearanceLevel::NonInteractive,
            "example.com",
            "fingerprint",
        );
        assert!(clearance_valid(Some(cookie), "example.com"));
    }

    /// A broad rule must not challenge the endpoint that issues the clearance
    /// cookie; otherwise the page can never finish.
    #[tokio::test]
    async fn verify_endpoint_is_not_evaluated_by_rules() {
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        let input = "POST /_pingwaf/challenge/verify HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(matches!(result, RequestPluginResult::Skipped));
    }

    /// The standalone challenge plugin resolves the same site exceptions
    /// itself, so an "all layers" row must suppress its gate even without a
    /// WAF pending-access entry (standalone / pre-0.32.17 agents).
    #[tokio::test]
    async fn path_exception_all_layers_is_visible_to_the_challenge_gate() {
        let (_guard, agent, _dir) = install_test_agent().await;
        agent
            .rule_cache
            .update_from_site_config(&proto::SiteConfig {
                ip_groups: Vec::new(),
                upstream_pq_mode: String::new(),
                server_header: None,
                sites: vec![proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        path_exceptions: vec![proto::PathException {
                            id: "all-api".to_string(),
                            path: "/api".to_string(),
                            match_type: proto::PathMatchType::PathMatchPrefix
                                as i32,
                            skip_layers: vec!["*".to_string()],
                            enabled: true,
                            log_hits: false,
                            note: String::new(),
                        }],
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                }],
                config_hash: "hash-1".to_string(),
                updated_at: None,
            })
            .unwrap();

        assert!(path_exception_skips_challenge("example.com", "/api/x"));
        assert!(!path_exception_skips_challenge("example.com", "/other"));
        assert!(!path_exception_skips_challenge("unknown.example", "/api"));
    }

    #[test]
    fn path_exception_prefers_the_most_specific_prefix() {
        let compiled = PathExceptions::build(&[
            path_exception("wide", "/api", "prefix", &["waf"]),
            path_exception("deep", "/api/admin", "prefix", &["challenge"]),
        ])
        .unwrap();
        assert_eq!(compiled.match_path("/api/admin/x").unwrap().id, "deep");
    }

    #[test]
    fn path_exception_skip_layers_are_selective() {
        // A subset skips only the named layers.
        let compiled = PathExceptions::build(&[path_exception(
            "e1",
            "/api",
            "prefix",
            &["bot", "rate_limit"],
        )])
        .unwrap();
        let bypass = compiled.match_path("/api/x").unwrap();
        assert!(bypass.layers.skips("bot"));
        assert!(bypass.layers.skips("rate_limit"));
        assert!(!bypass.layers.skips("waf"));
        assert!(!bypass.layers.skips("mtls"));
        assert!(!bypass.layers.skips("basic_auth"));
        assert!(
            !bypass.layers.skips_challenge(),
            "challenge is a distinct layer, not implied by bot"
        );

        // `*` collapses to every layer.
        let compiled = PathExceptions::build(&[path_exception(
            "e2",
            "/api",
            "prefix",
            &["*"],
        )])
        .unwrap();
        let bypass = compiled.match_path("/api").unwrap();
        for layer in ["access", "bot", "waf", "rate_limit"] {
            assert!(bypass.layers.skips(layer));
        }
        // Authentication layers require an explicit name; `*` is detection
        // only, so one click cannot remove client certificates or the gate.
        assert!(!bypass.layers.skips("mtls"));
        assert!(!bypass.layers.skips("basic_auth"));
        assert!(bypass.layers.skips_challenge());

        // An empty list is malformed (the API rejects it). Compiling it must
        // not turn a corrupt row into a total bypass.
        let empty = PathExceptions::build(&[path_exception(
            "e4",
            "/api",
            "prefix",
            &[],
        )])
        .unwrap();
        let inert = empty.match_path("/api").unwrap();
        for layer in ["mtls", "access", "basic_auth", "bot", "waf"] {
            assert!(!inert.layers.skips(layer));
        }
        assert!(!inert.layers.skips_challenge());

        // A site with no enabled exceptions compiles to None.
        assert!(PathExceptions::build(&[]).is_none());
        let mut disabled = path_exception("e3", "/api", "prefix", &["waf"]);
        disabled.enabled = false;
        assert!(PathExceptions::build(&[disabled]).is_none());
    }

    #[test]
    fn path_exception_carries_the_log_label() {
        let mut rule = path_exception("e1", "/internal", "exact", &["waf"]);
        rule.log_hits = true;
        rule.note = "internal probe path".to_string();
        let compiled = PathExceptions::build(&[rule]).unwrap();
        let bypass = compiled.match_path("/internal").unwrap();
        assert!(bypass.log_hits);
        // The event label prefers the operator's note, falling back to the
        // path — this is what lands in `rule_name` of the `path_bypass`
        // security event.
        assert_eq!(bypass.name, "internal probe path");

        let compiled = PathExceptions::build(&[path_exception(
            "e2",
            "/anon",
            "exact",
            &["waf"],
        )])
        .unwrap();
        assert_eq!(compiled.match_path("/anon").unwrap().name, "/anon");
    }
}

#[cfg(test)]
mod response_rate_tests {
    use super::*;

    fn pending(
        key: u128,
        threshold: u32,
        mitigation_secs: u64,
    ) -> PendingResponseRate {
        PendingResponseRate {
            key: RateKey(key),
            rule_id: "response-test".to_string(),
            rule_name: "Response test".to_string(),
            action: RateAction::Block,
            status_codes: vec![400, 403, 404, 405],
            period_secs: 60,
            threshold,
            mitigation_secs,
        }
    }

    fn compiled(threshold: u32, mitigation_secs: u64) -> CompiledRateRule {
        CompiledRateRule {
            response_status_codes: Some(vec![400, 403, 404, 405]),
            response_config_fingerprint: Some(
                "response-test-fingerprint".to_string(),
            ),
            id: "response-test".to_string(),
            name: "Response test".to_string(),
            expression: None,
            exception: None,
            chars: vec![RateChar::Ip],
            period_secs: 60,
            threshold,
            mitigation_secs,
            action: RateAction::Block,
        }
    }

    #[test]
    fn response_rate_ignores_non_matching_statuses() {
        let counters = RateCounters::default();
        let rule = pending(1, 3, 300);

        for status in [200, 201, 301, 302, 429, 500, 502, 503, 504] {
            assert!(!counters.count_response(&rule, status, 1000));
        }

        assert_eq!(counters.len(), 0);
    }

    #[test]
    fn response_rate_combines_matching_statuses() {
        let counters = RateCounters::default();
        let rule = pending(1, 3, 300);

        assert!(!counters.count_response(&rule, 400, 1000));
        assert!(!counters.count_response(&rule, 403, 1000));
        assert!(!counters.count_response(&rule, 404, 1000));

        assert_eq!(counters.map.get(&rule.key).unwrap().count, 3);

        assert!(counters.count_response(&rule, 405, 1000));

        assert_eq!(counters.map.get(&rule.key).unwrap().count, 4);
    }

    #[test]
    fn response_rate_triggers_only_above_threshold() {
        let counters = RateCounters::default();
        let rule = pending(1, 3, 300);
        let policy = compiled(3, 300);

        for _ in 0..3 {
            assert!(!counters.count_response(&rule, 404, 1000));
        }

        assert_eq!(counters.response_mitigation(rule.key, &policy, 1000), None);

        assert!(counters.count_response(&rule, 404, 1000));

        assert_eq!(
            counters.response_mitigation(rule.key, &policy, 1000),
            Some(300)
        );
    }

    #[test]
    fn response_rate_inflight_responses_do_not_extend_ban() {
        let counters = RateCounters::default();
        let rule = pending(1, 1, 300);
        let policy = compiled(1, 300);

        assert!(!counters.count_response(&rule, 404, 1000));
        assert!(counters.count_response(&rule, 404, 1000));

        for _ in 0..100 {
            assert!(!counters.count_response(&rule, 404, 1100));
        }

        assert_eq!(
            counters.response_mitigation(rule.key, &policy, 1100),
            Some(200)
        );

        let entry = counters.map.get(&rule.key).unwrap();
        assert_eq!(entry.count, 2);
        assert_eq!(entry.blocked_until, 1300);
    }

    #[test]
    fn response_rate_expired_mitigation_resets_count() {
        let counters = RateCounters::default();
        let rule = pending(1, 1, 10);
        let policy = compiled(1, 10);

        assert!(!counters.count_response(&rule, 404, 1000));
        assert!(counters.count_response(&rule, 404, 1000));

        assert_eq!(
            counters.response_mitigation(rule.key, &policy, 1009),
            Some(1)
        );

        assert_eq!(counters.response_mitigation(rule.key, &policy, 1010), None);

        assert!(!counters.count_response(&rule, 404, 1010));

        assert_eq!(counters.map.get(&rule.key).unwrap().count, 1);
    }

    #[test]
    fn response_rate_zero_timeout_expires_at_window_boundary() {
        let counters = RateCounters::default();
        let rule = pending(1, 1, 0);
        let policy = compiled(1, 0);

        assert!(!counters.count_response(&rule, 404, 1000));
        assert!(counters.count_response(&rule, 404, 1000));

        assert_eq!(
            counters.response_mitigation(rule.key, &policy, 1000),
            Some(20)
        );

        assert_eq!(counters.map.get(&rule.key).unwrap().blocked_until, 1020);

        assert_eq!(counters.response_mitigation(rule.key, &policy, 1020), None);

        assert!(!counters.count_response(&rule, 404, 1020));

        assert_eq!(counters.map.get(&rule.key).unwrap().count, 1);
    }

    #[test]
    fn response_rate_window_rollover_resets_count() {
        let counters = RateCounters::default();
        let rule = pending(1, 3, 300);

        for _ in 0..3 {
            assert!(!counters.count_response(&rule, 404, 1019));
        }

        assert!(!counters.count_response(&rule, 404, 1020));

        assert_eq!(counters.map.get(&rule.key).unwrap().count, 1);
    }

    #[test]
    fn response_rate_keys_are_independent() {
        let counters = RateCounters::default();
        let first = pending(1, 1, 300);
        let second = pending(2, 1, 300);
        let policy = compiled(1, 300);

        assert!(!counters.count_response(&first, 404, 1000));
        assert!(counters.count_response(&first, 404, 1000));

        assert!(!counters.count_response(&second, 404, 1000));

        assert_eq!(
            counters.response_mitigation(first.key, &policy, 1000),
            Some(300)
        );

        assert_eq!(
            counters.response_mitigation(second.key, &policy, 1000),
            None
        );
    }

    #[test]
    fn response_rate_concurrent_increments_are_preserved() {
        let counters = RateCounters::default();
        let rule = pending(1, 10000, 300);

        std::thread::scope(|scope| {
            for _ in 0..8 {
                let counters = &counters;
                let rule = &rule;

                scope.spawn(move || {
                    for _ in 0..100 {
                        assert!(!counters.count_response(rule, 404, 1000));
                    }
                });
            }
        });

        assert_eq!(counters.map.get(&rule.key).unwrap().count, 800);
    }
}
