//! Cached site metadata, host indices, path exceptions and proxy trust.

use super::*;

/// Deployment-wide response Server header policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerHeaderPolicy {
    Custom(String),
    Hidden,
}

pub(super) fn server_header_policy(
    value: Option<&proto::ServerHeaderConfig>,
) -> Option<ServerHeaderPolicy> {
    match value {
        Some(config) if config.mode == "custom" => {
            Some(ServerHeaderPolicy::Custom(config.value.clone()))
        },
        Some(config) if config.mode == "hidden" => {
            Some(ServerHeaderPolicy::Hidden)
        },
        _ => None,
    }
}

/// Top-level cached state that is swapped atomically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedRules {
    /// Site rules keyed by site_id
    ///
    /// The values are shared via `Arc` so the hot-path lookups
    /// (`get_site_rules`) return a pointer instead of deep-cloning every
    /// rule the site carries. Updates build a new map but reuse the
    /// `Arc`s of untouched sites.
    pub sites: HashMap<Arc<str>, Arc<SiteRules>>,
    /// Domain → site_id index for fast lookup
    ///
    /// Keys and values are shared via `Arc<str>` so the copy-on-write
    /// snapshot in the `rcu` updates clones pointers instead of every
    /// domain string on the heap.
    pub domain_index: HashMap<Arc<str>, Arc<str>>,
    /// Domain → disconnected (failover) policy, covering every site the
    /// control plane knows about — including ones whose rule bundle this
    /// agent has not (yet) received. Consulted when a host has no synced
    /// rules, which is exactly when `sites` cannot answer.
    ///
    /// Behind an `Arc` because every bundle replaces the registry
    /// wholesale: an update swaps the pointer instead of re-cloning the
    /// whole map into the new snapshot.
    #[serde(default)]
    pub failover_registry: Arc<HashMap<String, FailoverMode>>,
    /// Control-plane-wide default for hosts absent from
    /// `failover_registry`. `None` when the server never sent it (old
    /// control plane), which makes the agent fall back to its local
    /// `config.fail_open`.
    #[serde(default)]
    pub global_fail_open: Option<bool>,
    /// Deployment-wide cache ceiling; `None` when the server never sent it
    /// (old control plane) — the generator and quota logic then fall back to
    /// their built-in defaults. Behind an `Arc` because bundles replace it
    /// wholesale, like [`Self::failover_registry`].
    #[serde(default)]
    pub global_cache: Option<Arc<GlobalCacheSettings>>,
    /// Deployment-wide default for verifying an origin's TLS certificate.
    /// `None` when the server never sent it (old control plane); the
    /// configuration generator then keeps its historical lenient default
    /// rather than switching every HTTPS origin to strict validation.
    #[serde(default)]
    pub origin_verify_cert: Option<bool>,
    /// Deployment-wide request-body cap in bytes; 0 = unlimited. `None`
    /// when the server never sent it, so the generator keeps the historical
    /// 16 MB cap.
    #[serde(default)]
    pub client_max_body_size: Option<u64>,
    /// Deployment-wide upstream PQ policy (`prefer`/`require`/`off`) that
    /// `inherit` pools follow. Empty when the server never sent it.
    #[serde(default)]
    pub upstream_pq_mode: String,
    /// Deployment-wide response Server header policy; None writes pingwaf.
    #[serde(default)]
    pub server_header: Option<ServerHeaderPolicy>,
    /// Deployment-wide static-asset access-log filtering; `None` when the
    /// server never sent it (old control plane) — nothing is then skipped.
    #[serde(default)]
    pub log_settings: Option<Arc<LogSettings>>,
    /// Tunnel connectors this edge may accept sessions from. Every bundle
    /// carries the complete set (like the failover registry), so the last one
    /// wins wholesale and a deleted tunnel disappears with one push.
    #[serde(default)]
    pub tunnels: Arc<Vec<TunnelConfig>>,
    /// Deployment-wide tunnel limits; `None` on an old control plane, which
    /// leaves the edge on its built-in defaults.
    #[serde(default)]
    pub tunnel_settings: Option<TunnelSettings>,
    /// When the cache was last updated from the server
    pub updated_at: DateTime<Utc>,
    /// Hash of the configuration (for delta sync). An `Arc` so the hot path
    /// reads it without a heap copy.
    pub config_hash: Arc<str>,
}

/// Reuse an already-normalized domain `Arc` as the index key; only allocate
/// when normalization actually changes the string.
pub(super) fn domain_index_key(domain: &Arc<str>) -> Arc<str> {
    if normalize_host(domain) == **domain {
        Arc::clone(domain)
    } else {
        Arc::from(normalize_host(domain))
    }
}

impl Default for CachedRules {
    fn default() -> Self {
        Self {
            sites: HashMap::new(),
            domain_index: HashMap::new(),
            failover_registry: Arc::new(HashMap::new()),
            global_fail_open: None,
            global_cache: None,
            origin_verify_cert: None,
            client_max_body_size: None,
            upstream_pq_mode: String::new(),
            server_header: None,
            tunnels: Arc::new(Vec::new()),
            tunnel_settings: None,
            log_settings: None,
            updated_at: Utc::now(),
            config_hash: Arc::from(""),
        }
    }
}

/// Lifecycle state of a site as the data plane sees it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum SiteStatus {
    #[default]
    Active,
    Paused,
    Pending,
}

impl SiteStatus {
    pub fn from_proto(value: i32) -> Self {
        match value {
            1 => Self::Paused,
            2 => Self::Pending,
            _ => Self::Active,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => site_status::ACTIVE,
            Self::Paused => site_status::PAUSED,
            Self::Pending => site_status::PENDING,
        }
    }
}

/// Rules for a single site/domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteRules {
    /// Interned site identifier: the same `Arc` is also the value stored in
    /// `CachedRules::domain_index`, so a site id exists once per snapshot
    /// instead of once per domain entry.
    pub site_id: Arc<str>,
    /// Interned primary domain. The domain index shares this `Arc` when the
    /// control plane already stored the normalized form.
    pub domain: Arc<str>,
    /// Interned alternate domains, shared with their domain-index keys.
    pub alternate_domains: Vec<Arc<str>>,
    /// Lifecycle status (`active`/`paused`/`pending`); caches written before
    /// the edge consumed it default to `active`.
    #[serde(default)]
    pub status: SiteStatus,
    /// Per-site downstream read/write timeout in seconds; 60 for old caches.
    #[serde(default = "default_downstream_timeout_secs")]
    pub downstream_timeout_secs: u32,
    pub waf_config: Option<WafConfig>,
    /// Enabled named IP groups shared by all site expression consumers.
    #[serde(default)]
    pub ip_groups: Vec<SiteIpGroup>,
    pub rate_limit_rules: Vec<RateLimitRule>,
    pub ip_access_rules: Vec<IpAccessRule>,
    pub geo_config: Option<GeoConfig>,
    pub cache_rules: Vec<CacheRule>,
    pub challenge_config: Option<ChallengeConfig>,
    pub rewrite_rules: Vec<RewriteRule>,
    pub error_pages: Vec<CustomErrorPage>,
    pub ssl_config: Option<SslConfig>,
    pub upstreams: Vec<UpstreamConfig>,
    /// Path routes to origin pools; empty for caches written before pools
    /// existed.
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub bot_protection: Option<BotProtectionConfig>,
    /// Site-wide basic auth gate; `None` when the site has none configured.
    #[serde(default)]
    pub basic_auth: Option<BasicAuthConfig>,
    /// Site-level OIDC authentication; `None` when the site has none.
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    /// Observation mode: detections keep running but nothing is enforced —
    /// WAF, IP/geo rules, bot protection and rate limiting only record.
    #[serde(default)]
    pub observation_mode: bool,
    /// Site-level cache limits; `None` when the site overrides nothing and
    /// every limit follows the global ceiling.
    #[serde(default)]
    pub cache_settings: Option<SiteCacheSettings>,
    /// Forwarded-header client IP resolution; disabled when the site has no
    /// CDN / reverse proxy in front of it.
    #[serde(default)]
    pub proxy_trust: ProxyTrustConfig,
    /// Outbound client-identity header mode. `None` for snapshots written
    /// before the field existed: the legacy env default applies.
    #[serde(default)]
    pub forwarded_headers: Option<ForwardedHeadersMode>,
    /// Response body replacement policy, compiled into the site's
    /// `sub_filter` plugin. `None` when the site replaces nothing — and for
    /// every snapshot written before the policy existed.
    #[serde(default)]
    pub response_replace: Option<ResponseReplaceConfig>,
    /// AI crawler control: the rendered robots.txt / llms.txt bodies and the
    /// family actions. `None` for sites (and snapshots) without it.
    #[serde(default)]
    pub ai_crawl: Option<AiCrawlConfig>,
    /// Operator-curated paths that skip selected protection layers.
    /// Honoured in every WAF mode; absent — and empty for every snapshot
    /// written before the field existed — means the site has no exceptions.
    /// A local mirror: the proto type carries no serde derives, and the cache
    /// snapshot must stay serializable.
    #[serde(default)]
    pub path_exceptions: Vec<PathExceptionConfig>,
}

/// Serializable mirror of the proto `PathException`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PathExceptionConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub path: String,
    /// `prefix` / `exact` / `wildcard` / `regex`; unknown values degrade to
    /// `prefix`.
    #[serde(default)]
    pub match_type: String,
    /// `*` skips every layer; an empty list skips nothing (the control plane
    /// rejects it, and a corrupt row must not become a total bypass).
    #[serde(default)]
    pub skip_layers: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub log_hits: bool,
    #[serde(default)]
    pub note: String,
}

/// AI crawler control for one site.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AiCrawlConfig {
    /// Whether the family actions are enforced.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub default_action: String,
    /// Rendered bodies; empty means the file is not served.
    #[serde(default)]
    pub robots_body: String,
    #[serde(default)]
    pub llms_body: String,
    #[serde(default)]
    pub cache_max_age: u32,
    #[serde(default)]
    pub policies: Vec<AiBotPolicy>,
}

/// One AI crawler family the site distinguishes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AiBotPolicy {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub ua_substrings: Vec<String>,
    #[serde(default)]
    pub category: String,
    /// `allow` / `monitor` / `block`, inheritance already resolved.
    #[serde(default)]
    pub action: String,
}

/// One literal or regex replacement of a [`ResponseReplaceConfig`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResponseReplaceRule {
    /// Text (or regex when `is_regex`) the response body is searched for.
    pub pattern: String,
    /// Text substituted for every match.
    pub replacement: String,
    /// Compile `pattern` as a regular expression.
    #[serde(default)]
    pub is_regex: bool,
}

/// A site's response body replacement policy: what the data plane turns into
/// a `sub_filter` plugin instance for that site.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResponseReplaceConfig {
    /// Regex the request path must match; empty applies to every path.
    #[serde(default)]
    pub path: String,
    /// Status codes the replacement applies to; empty applies to all.
    #[serde(default)]
    pub status_codes: Vec<u32>,
    /// Replacements applied in order; empty is a no-op policy.
    #[serde(default)]
    pub rules: Vec<ResponseReplaceRule>,
}

impl ResponseReplaceConfig {
    /// Whether the policy would generate a plugin that can never fire.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Site-level forwarded-header trust: which header carries the real client
/// IP, whether only the nearest proxy's entry is believed, and which peers
/// are allowed to influence the resolution at all.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyTrustConfig {
    /// Trust forwarded headers at all.
    #[serde(default)]
    pub enabled: bool,
    /// Lower-case header name; empty means `x-forwarded-for`.
    #[serde(default)]
    pub header: String,
    /// Take the last XFF entry (added by the nearest proxy) instead of the
    /// first one, which the client can spoof.
    #[serde(default = "default_true")]
    pub last_hop_only: bool,
    /// CIDR ranges of proxies allowed to influence the resolved client IP.
    /// Empty = trust nothing (the TCP peer is always used).
    #[serde(default)]
    pub trusted_ranges: Vec<String>,
}

impl Default for ProxyTrustConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            header: String::new(),
            last_hop_only: true,
            trusted_ranges: Vec::new(),
        }
    }
}

impl ProxyTrustConfig {
    /// Effective header name; empty resolves to `x-forwarded-for`.
    pub fn effective_header(&self) -> &str {
        if self.header.is_empty() {
            "x-forwarded-for"
        } else {
            &self.header
        }
    }
}

fn default_true() -> bool {
    true
}

pub(super) fn default_match_type() -> String {
    "prefix".to_string()
}

/// Maps the proto enum to the string stored in the cache; an unknown value
/// degrades to `prefix`, matching the control plane's default.
pub(super) fn path_match_type(value: i32) -> String {
    match proto::PathMatchType::try_from(value) {
        Ok(proto::PathMatchType::PathMatchExact) => "exact",
        Ok(proto::PathMatchType::PathMatchWildcard) => "wildcard",
        Ok(proto::PathMatchType::PathMatchRegex) => "regex",
        _ => "prefix",
    }
    .to_string()
}

impl SiteRules {
    /// All domains this site responds to.
    pub fn all_domains(&self) -> impl Iterator<Item = &str> {
        std::iter::once(&*self.domain)
            .chain(self.alternate_domains.iter().map(|s| s.as_ref()))
    }

    /// Whether the control plane has paused the site.
    pub fn is_paused(&self) -> bool {
        self.status == SiteStatus::Paused
    }
}

/// How a host behaves while the control plane is unreachable and it has no
/// synced rule bundle. Local mirror of `proto::FailoverMode`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum FailoverMode {
    /// Follow the control-plane-wide `global_fail_open` default.
    #[default]
    Inherit,
    /// Keep proxying through the base engine.
    Open,
    /// Answer 503.
    Closed,
}

impl From<i32> for FailoverMode {
    fn from(value: i32) -> Self {
        match value {
            1 => FailoverMode::Open,
            2 => FailoverMode::Closed,
            0 => FailoverMode::Inherit,
            // A newer control plane may know modes this agent does not.
            // Failover is an availability switch, so degrade to the next
            // resolution layer instead of guessing a stricter behaviour.
            other => {
                warn!(
                    value = other,
                    "unknown failover mode from the control plane, treating as inherit"
                );
                FailoverMode::Inherit
            },
        }
    }
}

/// Persisted site status values, matching `models::sites::site_status` on the
/// control plane.
pub mod site_status {
    pub const ACTIVE: &str = "active";
    pub const PAUSED: &str = "paused";
    pub const PENDING: &str = "pending";
}

/// Default body-withholding window, matching the data-plane default.
pub(super) fn default_body_stage_timeout() -> u32 {
    30
}

pub(super) fn default_downstream_timeout_secs() -> u32 {
    60
}

pub(super) fn default_site_status() -> SiteStatus {
    SiteStatus::Active
}

/// Maps a `pingwaf.SiteStatusEnum` value onto the persisted string form; the
/// control-plane counterpart is `grpc::config::site_status_proto`, which must
/// stay in sync.
pub fn site_status_str(value: i32) -> String {
    match value {
        1 => site_status::PAUSED,  // SITE_STATUS_PAUSED
        2 => site_status::PENDING, // SITE_STATUS_PENDING
        _ => site_status::ACTIVE,
    }
    .to_string()
}
