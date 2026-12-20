//! Stored cache, rewrite, TLS, routing and origin policies.

use super::*;

// ─── Cache Rules ────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheRule {
    pub id: String,
    pub name: String,
    pub match_expression: String,
    pub edge_ttl_seconds: u32,
    pub browser_ttl_seconds: u32,
    pub disk_quota_mb: u32,
    pub cache_eligible: bool,
    pub cache_key_headers: Vec<String>,
    pub respect_origin_headers: bool,
    pub stale_while_revalidate_seconds: u32,
    pub enabled: bool,
}

/// Deployment-wide cache ceiling, mirrored from the control plane's
/// `cache_settings` row. Absent fields fall back to the built-in defaults
/// the agent used before the ceiling existed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GlobalCacheSettings {
    #[serde(default)]
    pub max_file_size_mb: Option<u32>,
    #[serde(default)]
    pub max_space_mb: Option<u32>,
    #[serde(default)]
    pub master_enabled: Option<bool>,
    #[serde(default)]
    pub default_edge_ttl_seconds: Option<u32>,
}

impl GlobalCacheSettings {
    /// Built-in default: the ceiling the configuration generator hardcoded
    /// before the setting existed.
    pub fn max_file_size_mb(&self) -> u32 {
        self.max_file_size_mb.unwrap_or(16)
    }

    /// `0` = unlimited (no `?max_size=` on the cache directory).
    pub fn max_space_mb(&self) -> u32 {
        self.max_space_mb.unwrap_or(0)
    }

    pub fn master_enabled(&self) -> bool {
        self.master_enabled.unwrap_or(true)
    }

    /// `0` = no fallback TTL for rules without an explicit one.
    pub fn default_edge_ttl_seconds(&self) -> u32 {
        self.default_edge_ttl_seconds.unwrap_or(0)
    }
}

/// Deployment-wide access-log filtering, mirrored from the control plane's
/// `log_retention_settings` row via the `LogSettings` bundle field. Absent
/// (`None` on [`CachedRules::log_settings`]) means the server never sent it
/// (old control plane): logging is never skipped (fail-open).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LogSettings {
    #[serde(default)]
    pub skip_static_access_logs: Option<bool>,
    #[serde(default)]
    pub static_suffixes: Vec<String>,
}

impl LogSettings {
    /// `false` when unset: an absent flag must not start skipping logs.
    pub fn skip_static_access_logs(&self) -> bool {
        self.skip_static_access_logs.unwrap_or(false)
    }
}

/// Site-level cache limits, mirrored from the `sites` cache columns. `None`
/// fields fall back level by level: type limit → site cap → global cap.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SiteCacheSettings {
    #[serde(default)]
    pub max_file_size_mb: Option<u32>,
    #[serde(default)]
    pub type_max_file_size_mb: HashMap<String, u32>,
    #[serde(default)]
    pub type_policy: Option<CacheTypePolicy>,
    /// Image optimization policy; `None` = never configured.
    #[serde(default)]
    pub image_optimization: Option<ImageOptimization>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub response_compression_enabled: bool,
}

/// Per-site image optimization, mirrored from `SiteCacheSettings`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImageOptimization {
    pub enabled: bool,
    /// Output formats (`webp`, `avif`).
    pub formats: Vec<String>,
    pub png_quality: u32,
    pub jpeg_quality: u32,
    pub avif_quality: u32,
    pub webp_quality: u32,
    pub avif_speed: u32,
}

/// One content family of a site's extension-based cache policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct CacheTypeCategory {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub edge_ttl_seconds: u32,
    #[serde(default)]
    pub browser_ttl_seconds: u32,
    #[serde(default)]
    pub extensions: Vec<String>,
}

/// Extension-based cache policy: five fixed content families an
/// administrator tunes per site. Compiled into cache rules behind the
/// site's custom rules in the data plane.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct CacheTypePolicy {
    #[serde(default)]
    pub web_assets: Option<CacheTypeCategory>,
    #[serde(default)]
    pub image: Option<CacheTypeCategory>,
    #[serde(default)]
    pub media: Option<CacheTypeCategory>,
    #[serde(default)]
    pub other: Option<CacheTypeCategory>,
    #[serde(default)]
    pub html: Option<CacheTypeCategory>,
}

impl CacheTypePolicy {
    /// Iterates the present categories in evaluation order.
    pub fn iter(&self) -> impl Iterator<Item = &CacheTypeCategory> {
        [
            self.web_assets.as_ref(),
            self.image.as_ref(),
            self.media.as_ref(),
            self.other.as_ref(),
            self.html.as_ref(),
        ]
        .into_iter()
        .flatten()
    }
}

// ─── Rewrite ────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteRule {
    pub id: String,
    pub name: String,
    pub match_expression: String,
    pub direction: RewriteDirection,
    #[serde(default)]
    pub operations: Vec<RewriteOperation>,
    pub enabled: bool,
    pub priority: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteDirection {
    Request,
    Response,
}

impl From<i32> for RewriteDirection {
    fn from(v: i32) -> Self {
        match v {
            1 => Self::Response,
            _ => Self::Request,
        }
    }
}

/// One declarative rewrite operation mirroring the console's operations JSON:
/// `op_type` is one of set_header | add_header | remove_header | set_path |
/// regex_replace_path | set_query_param | remove_query_param | replace_body;
/// `name`/`value` semantics depend on the type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteOperation {
    #[serde(rename = "type")]
    pub op_type: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
    /// `replace_body` only: `name` is a regular expression and `value` may
    /// reference `$1` / `${name}` capture groups. `None` = literal match.
    #[serde(default)]
    pub is_regex: Option<bool>,
    /// `replace_body` only: `true` (or unset) replaces every match, `false`
    /// only the first occurrence.
    #[serde(default)]
    pub greedy: Option<bool>,
    /// `redirect` only: 301/302/307/308. Unset = 302.
    #[serde(default)]
    pub status_code: Option<u16>,
    /// `redirect` only: append the original query when the target has none.
    #[serde(default)]
    pub preserve_query: Option<bool>,
}

// ─── Error Pages ────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomErrorPage {
    pub id: String,
    pub status_code: u32,
    pub content_type: String,
    pub body_template: String,
    pub name: String,
    pub enabled: bool,
    /// `site` (default) or `unmatched_host`. Caches written before the scope
    /// existed default to `site`, keeping the historic behaviour.
    #[serde(default = "default_error_page_scope")]
    pub scope: String,
}

pub(super) fn default_error_page_scope() -> String {
    "site".to_string()
}

// ─── SSL ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SslConfig {
    pub cert_pem: String,
    pub key_pem: String,
    pub acme_enabled: bool,
    pub acme_email: String,
    pub acme_challenge_type: String,
    pub acme_dns_provider: String,
    pub acme_dns_config: HashMap<String, String>,
    pub min_tls_version: String,
    pub hsts_enabled: bool,
    pub hsts_max_age: u32,
    pub always_use_https: bool,
    /// Whether the site serves HTTPS at all.
    pub enabled: bool,
    pub max_tls_version: String,
    /// The edge issues certificates on the fly instead of using `cert_pem`.
    pub self_signed: bool,
    pub mtls_enabled: bool,
    pub mtls_client_ca: String,
    /// Id of the `site_certificates` row this posture selects, when any.
    pub certificate_id: String,
    /// Lowercase-hex SHA-256 fingerprints of revoked client certificates.
    #[serde(default)]
    pub mtls_revoked_fingerprints: Vec<String>,
    /// Organization every client certificate must carry; empty skips the
    /// check.
    #[serde(default)]
    pub mtls_organization: String,
    /// Whether a client certificate is required. `None` means the cache
    /// predates the flag, when turning mTLS on always required one.
    #[serde(default)]
    pub mtls_require_client_cert: Option<bool>,
    /// Downstream post-quantum policy: `prefer`, `require` or `off`. Empty
    /// (a cache written before the field) is treated as `prefer`.
    #[serde(default)]
    pub pq_mode: String,
    /// Downstream protocol switches. `None` (a cache written by an older
    /// control plane) means both protocols stay on.
    #[serde(default)]
    pub http1_enabled: Option<bool>,
    #[serde(default)]
    pub http2_enabled: Option<bool>,
}

impl SslConfig {
    /// Whether clients must present a certificate.
    ///
    /// A site may instead only *trust* client certificates (optional mTLS),
    /// in which case a request without one still passes; caches written
    /// before the dedicated flag existed only stored `mtls_enabled`, which
    /// always meant enforcement.
    pub fn mtls_requires_cert(&self) -> bool {
        self.mtls_require_client_cert.unwrap_or(self.mtls_enabled)
    }
}

// ─── Upstream ───────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub name: String,
    pub peers: Vec<UpstreamPeer>,
    pub algorithm: String,
    pub health_check: Option<HealthCheckConfig>,
    pub connection_timeout_ms: u32,
    pub read_timeout_ms: u32,
    pub write_timeout_ms: u32,
    /// Origin pool identity; empty for caches written before pools existed.
    #[serde(default)]
    pub pool_id: String,
    /// Complete pingap LB spec (`round_robin` or `hash:<type>[:<key>]`),
    /// superseding `algorithm`.
    #[serde(default)]
    pub algo: String,
    /// Non-empty enables TLS to the origin and sets the SNI.
    #[serde(default)]
    pub sni: String,
    /// `None` means the pool has no opinion: the deployment-wide
    /// `origin_verify_cert` default applies. `Some(true)`/`Some(false)`
    /// pin this pool regardless of that switch.
    #[serde(default)]
    pub verify_cert: Option<bool>,
    /// Address family the data plane may resolve this pool's origin names to:
    /// `auto` (prefer IPv4, keep IPv6 only for a host without an A record),
    /// `ipv4` or `ipv6`. Defaulted so a `sites.json` written before the field
    /// existed still loads, and so does a bundle from a control plane that
    /// does not send it.
    #[serde(default = "default_address_family")]
    pub address_family: String,
    /// Tunnel connector that reaches this pool's origins. Empty keeps them
    /// direct (the edge dials the address itself).
    #[serde(default)]
    pub tunnel_id: String,
    /// Upstream post-quantum policy: `inherit` (default), `prefer`,
    /// `require` or `off`. Empty on caches written before the field.
    #[serde(default)]
    pub pq_mode: String,
    #[serde(default)]
    pub is_default: bool,
}

/// The family an upstream uses when nothing pins one. Same default the column
/// carries, so an upgraded agent and an un-upgraded control plane agree.
pub(super) fn default_address_family() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamPeer {
    pub address: String,
    pub weight: u32,
    pub tls: bool,
}

/// One tunnel as the control plane distributes it to the edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConfig {
    pub tunnel_id: String,
    pub name: String,
    /// Lower-case hex Ed25519 public key the connector's session token must
    /// verify against; empty = unpaired.
    #[serde(default)]
    pub session_public_key: String,
    #[serde(default)]
    pub enabled: bool,
    /// Internal `host:port` origins the connector serves.
    #[serde(default)]
    pub targets: Vec<String>,
}

/// Deployment-wide tunnel limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSettings {
    pub max_streams: u32,
    pub idle_timeout_secs: u32,
    pub heartbeat_secs: u32,
    /// Lifetime of a connector session token (bounded by the edge anyway).
    #[serde(default = "default_session_token_ttl")]
    pub session_token_ttl_secs: u32,
}

pub(super) fn default_session_token_ttl() -> u32 {
    3600
}

/// A path-based route directing matching requests to an origin pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub id: String,
    pub name: String,
    /// prefix | exact | regex
    pub match_type: String,
    /// Raw path; the data plane adds the `=`/`~` marker.
    pub path: String,
    /// Manual location weight; `None` uses pingap's auto weight.
    pub priority: Option<i32>,
    pub enabled: bool,
    pub pool_id: String,
    /// CIDR ranges the client IP must fall into; empty matches every client.
    #[serde(default)]
    pub ip_ranges: Vec<String>,
    /// Strip the matched prefix `path` from the path sent upstream. Snapshots
    /// written before this field existed load with `false` (forward as is).
    #[serde(default)]
    pub strip_prefix: bool,
    /// Fixed path replacing the whole upstream path; empty disables it. Also
    /// defaulted so an old `sites.json` keeps loading.
    #[serde(default)]
    pub rewrite_path: String,
    /// `Host` header sent to the origin; empty keeps the client's Host. Again
    /// defaulted so a snapshot written before the field existed still loads.
    #[serde(default)]
    pub upstream_host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    pub enabled: bool,
    pub path: String,
    pub interval_seconds: u32,
    pub timeout_ms: u32,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
}
