//! Stored WAF, rate limiting, CC, Bot and identity policies.

use super::*;

// ─── WAF ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafConfig {
    #[serde(default)]
    pub crs_mode: String,
    pub enabled: bool,
    pub mode: WafMode,
    pub paranoia_level: u32,
    pub sqli_detection: bool,
    pub xss_detection: bool,
    pub rce_detection: bool,
    pub lfi_detection: bool,
    pub ssrf_detection: bool,
    pub bot_detection: bool,
    pub custom_rules: Vec<WafRule>,
    /// Missing on caches written before the override field existed; an old
    /// agent reading such a cache must default to "no overrides" instead of
    /// failing deserialisation.
    #[serde(default)]
    pub managed_overrides: Vec<RuleOverride>,
    pub ml_enabled: bool,
    pub ml_model_path: String,
    pub ml_threshold: f64,
    pub anomaly_threshold: u32,
    /// Seconds the data plane may withhold a body while inspecting it.
    /// Caches written before this field existed default to 30.
    #[serde(default = "default_body_stage_timeout")]
    pub body_stage_timeout_secs: u32,
    #[serde(default)]
    pub auto_ban: Option<proto::WafAutoBan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_defense: Option<proto::HttpDefense>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub random_path_cc: Option<proto::RandomPathPolicy>,
    #[serde(default)]
    pub llm_gateway_enabled: bool,
    #[serde(default)]
    pub rule_exceptions: Vec<proto::WafRuleException>,
    /// Site-level WAF grading. Defaults keep old on-disk caches (written
    /// before these fields existed) enforcing everything.
    #[serde(default)]
    pub advanced_mode: bool,
    #[serde(default)]
    pub monitor_categories: Vec<String>,
    #[serde(default)]
    pub monitor_stacks: Vec<String>,
    #[serde(default)]
    pub monitor_managed_rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    Off,
    Monitor,
    Block,
}

impl From<i32> for WafMode {
    fn from(v: i32) -> Self {
        match v {
            1 => Self::Monitor,
            2 => Self::Block,
            0 => Self::Off,
            // A newer control plane may know modes this agent does not.
            // Silently treating the site as off would disable its WAF for
            // the whole upgrade window; enforcing (block) matches the
            // fail-close convention used by `WafAction`.
            unknown => {
                warn!(value = unknown, "unknown waf mode; enforcing as block");
                Self::Block
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRule {
    pub id: Arc<str>,
    pub name: Arc<str>,
    pub description: String,
    pub expression: String,
    pub action: WafAction,
    pub severity: u32,
    pub tags: Vec<String>,
    pub enabled: bool,
    pub mode: WafMode,
    pub priority: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafAction {
    Block,
    Log,
    Challenge,
    JsChallenge,
    Allow,
    /// Only meaningful where the protocol allows it (the geo policy and the
    /// IP access rules); a WAF engine verdict never carries it.
    BasicAuth,
}

impl From<i32> for WafAction {
    fn from(v: i32) -> Self {
        match v {
            1 => Self::Log,
            2 => Self::Challenge,
            3 => Self::JsChallenge,
            4 => Self::Allow,
            5 => Self::BasicAuth,
            // 0 is the enum's own block value. Anything else comes from a
            // control plane newer than this data plane: warn instead of
            // enforcing an action we do not understand as a block.
            unknown => {
                if unknown != 0 {
                    warn!(
                        value = unknown,
                        "unknown waf action; enforcing as block"
                    );
                }
                Self::Block
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleOverride {
    pub rule_id: String,
    pub tag: String,
    pub action: WafAction,
    pub enabled: bool,
}

// ─── Rate Limiting ──────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SiteIpGroup {
    pub group_key: String,
    #[serde(default)]
    pub ip_ranges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitRule {
    /// Zero = request counting; one = response counting.
    #[serde(default)]
    pub counting_mode: i32,
    /// Upstream HTTP status codes counted in response mode.
    #[serde(default)]
    pub response_status_codes: Vec<u32>,
    /// Separate enable flag keeps response rules disabled
    /// when a legacy agent reads the persisted JSON snapshot.
    #[serde(default)]
    pub response_enabled: bool,
    pub id: String,
    pub name: String,
    pub expression: String,
    /// Requests matching this filter are excluded from the rule entirely.
    #[serde(default)]
    pub exception_expression: String,
    pub characteristics: Vec<String>,
    /// Parameter names for `RateLimitCharHeader/Cookie/Query` characteristics,
    /// parallel to `characteristics`. Older caches without this field load as
    /// empty.
    #[serde(default)]
    pub characteristic_params: Vec<String>,
    pub period_seconds: u32,
    pub threshold: u32,
    pub action: WafAction,
    pub mitigation_timeout_seconds: u32,
    pub enabled: bool,
    pub priority: u32,
}

impl RateLimitRule {
    /// Effective enabled state for the supported counting mode.
    pub fn is_enabled(&self) -> bool {
        match self.counting_mode {
            0 => self.enabled,
            1 => self.response_enabled,
            _ => false,
        }
    }
}

// ─── IP Access ──────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpAccessRule {
    pub id: String,
    pub name: String,
    pub ip_ranges: Vec<String>,
    pub action: IpAccessAction,
    pub note: String,
    pub enabled: bool,
    /// Empty = the whole site; otherwise only matching request paths.
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_match_type")]
    pub match_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpAccessAction {
    Block,
    Challenge,
    JsChallenge,
    Allow,
    /// The matching client must pass the site's basic auth gate.
    BasicAuth,
}

impl From<i32> for IpAccessAction {
    fn from(v: i32) -> Self {
        match v {
            1 => Self::Challenge,
            2 => Self::JsChallenge,
            3 => Self::Allow,
            4 => Self::BasicAuth,
            // 0 is the enum's own block value. Anything else comes from a
            // control plane newer than this data plane: warn instead of
            // enforcing an action we do not understand as a block.
            unknown => {
                if unknown != 0 {
                    warn!(
                        value = unknown,
                        "unknown ip access action; enforcing as block"
                    );
                }
                Self::Block
            },
        }
    }
}

// ─── Geo ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoConfig {
    pub enabled: bool,
    pub blocked_countries: Vec<String>,
    pub allowed_countries: Vec<String>,
    pub blocked_asns: Vec<String>,
    pub block_unknown: bool,
    pub action: WafAction,
    /// Empty = the whole site.
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_match_type")]
    pub match_type: String,
}

// ─── Challenge ──────────────────────────────────────────────

/// Difficulty a site runs with when the control plane states none: the value
/// every deployment used before difficulty became configurable.
pub const DEFAULT_CHALLENGE_BASE_DIFFICULTY: u32 = 20;
/// Ceiling adaptive difficulty may reach when none is configured.
pub const DEFAULT_CHALLENGE_MAX_DIFFICULTY: u32 = 24;
/// Challenge pages issued per host+IP per minute when none is configured.
pub const DEFAULT_CHALLENGE_ISSUE_LIMIT_PER_MINUTE: u32 = 120;
/// Solution submissions accepted per host+IP per minute when none is
/// configured.
pub const DEFAULT_CHALLENGE_VERIFY_LIMIT_PER_MINUTE: u32 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeConfig {
    pub enabled: bool,
    pub under_attack_mode: bool,
    #[serde(default)]
    pub adaptive_cc: Option<proto::AdaptiveCcConfig>,
    #[serde(default)]
    pub url_cc: Option<proto::UrlCcPolicy>,
    pub default_level: ChallengeLevel,
    pub clearance_duration_seconds: u32,
    pub exempt_paths: Vec<String>,
    pub request_threshold: u32,
    pub browser_integrity_check: bool,
    pub tls_fingerprint_check: bool,
    /// Proof-of-work difficulty a normal visitor solves (leading zero bits).
    /// Zero in the stored JSON means "unset" — an older snapshot written
    /// before the field existed — and is read as
    /// [`DEFAULT_CHALLENGE_BASE_DIFFICULTY`].
    #[serde(default)]
    pub base_difficulty: u32,
    /// Ceiling adaptive difficulty may raise the work to.
    #[serde(default)]
    pub max_difficulty: u32,
    /// Challenge pages issued per host+IP per 60-second window.
    #[serde(default)]
    pub issue_limit_per_minute: u32,
    /// Solution submissions accepted per host+IP per 60-second window.
    #[serde(default)]
    pub verify_limit_per_minute: u32,
}

/// A proto3 scalar of `0` means "unset"; fall back to the documented default.
pub(super) fn or_default(value: u32, default: u32) -> u32 {
    if value == 0 {
        default
    } else {
        value
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeLevel {
    None,
    NonInteractive,
    Managed,
    Interactive,
}

impl From<i32> for ChallengeLevel {
    fn from(v: i32) -> Self {
        match v {
            1 => Self::NonInteractive,
            2 => Self::Managed,
            3 => Self::Interactive,
            0 => Self::None,
            // A newer control plane may know levels this agent does not.
            // Degrading to `None` would silently stop challenging; the
            // strongest level keeps the protection fail-close.
            unknown => {
                warn!(
                    value = unknown,
                    "unknown challenge level; enforcing as interactive"
                );
                Self::Interactive
            },
        }
    }
}

// ─── Bot Protection ─────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotProtectionConfig {
    pub enabled: bool,
    pub action: WafAction,
    pub known_bots_whitelist: Vec<String>,
    /// Expanded CIDR ranges of the configured verified-bot IP group; a
    /// client IP inside any of them counts as a verified bot.
    pub verified_bot_ranges: Vec<String>,
    #[serde(default)]
    pub methods: BotMethods,
    #[serde(default)]
    pub automation_exceptions: Vec<proto::AutomationException>,
    #[serde(default)]
    pub blocked_tls_fingerprints: Vec<String>,
    /// Verify known crawler user agents by DNS reverse + forward lookups.
    pub dns_verification_enabled: bool,
}

/// Missing methods in a pre-upgrade snapshot mean the legacy UA-only policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BotMethods {
    pub ua_analysis: Option<bool>,
    pub js_detection: bool,
    pub tls_fingerprint: bool,
    pub behavioral_analysis: bool,
}

// ─── Basic Auth ─────────────────────────────────────────────

/// Site-wide HTTP basic authentication, enforced by the WAF plugin before the
/// cache plugin can answer from a stored response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicAuthConfig {
    pub enabled: bool,
    /// Realm advertised in `WWW-Authenticate`.
    pub realm: String,
    pub credentials: Vec<BasicAuthCredential>,
    /// Seconds a failed attempt is delayed before the 401 goes out.
    pub delay_seconds: u32,
    /// Strip the `Authorization` header once the request is authenticated.
    pub hide_credentials: bool,
    /// Empty = the whole site.
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_match_type")]
    pub match_type: String,
}

/// One accepted credential, pre-encoded by the control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicAuthCredential {
    pub username: String,
    /// Base64 of `username:password`, the payload a client sends in the
    /// `Authorization: Basic …` header.
    pub authorization: String,
}

// ─── OIDC ───────────────────────────────────────────────────

/// Site-level OIDC (OpenID Connect) authentication, enforced before the
/// request reaches the origin. Mirrors `proto::OidcConfig` field-for-field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OidcConfig {
    /// Whether OIDC authentication is enforced.
    #[serde(default)]
    pub enabled: bool,
    /// Issuer URL; the well-known discovery document is read from
    /// `<issuer>/.well-known/openid-configuration`.
    #[serde(default)]
    pub issuer: String,
    /// OAuth2 client ID registered at the identity provider.
    #[serde(default)]
    pub client_id: String,
    /// OAuth2 client secret.
    #[serde(default)]
    pub client_secret: String,
    /// Secret used to encrypt the session cookie (e.g. base64 of 32 bytes).
    #[serde(default)]
    pub cookie_secret: String,
    /// Path the provider redirects back to after login.
    #[serde(default)]
    pub redirect_path: String,
    /// Path that clears the session and redirects to the provider's logout.
    #[serde(default)]
    pub logout_path: String,
    /// Absolute callback URL registered at the identity provider.
    #[serde(default)]
    pub redirect_url: String,
    /// Requested scopes, in addition to the defaults.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Name of the session cookie.
    #[serde(default)]
    pub cookie_name: String,
    /// Session lifetime in seconds.
    #[serde(default)]
    pub session_ttl_seconds: u32,
    /// Claims copied from the ID token into request headers.
    #[serde(default)]
    pub claims_to_headers: Vec<OidcHeaderClaim>,
    /// What a signed-in visitor must satisfy: `allow_all` (default),
    /// `require_any`, `require_all`. Authenticating proves who someone is;
    /// this is the half that says whether they may enter.
    #[serde(default)]
    pub access_mode: String,
    /// How a visitor signs in: `oidc` (default), `local` or `both`.
    /// `access_mode` decides who may enter once signed in; this decides how
    /// they sign in at all. Empty on a config written before the field
    /// existed, which the plugin reads as `oidc`.
    #[serde(default)]
    pub auth_mode: String,
    /// Empty = the whole site. Non-matching paths bypass login entirely.
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_match_type")]
    pub match_type: String,
    /// Rules [`Self::access_mode`] applies. Empty with an enforcing mode
    /// denies everyone, which is why the control plane refuses to ship it.
    #[serde(default)]
    pub access_rules: Vec<OidcAccessRule>,
}

/// One claim-to-header mapping for [`OidcConfig`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OidcHeaderClaim {
    /// Claim name in the ID token.
    pub claim: String,
    /// Header the claim value is copied into.
    pub header: String,
}

/// One access rule for [`OidcConfig`]: how a claim of the validated ID token
/// is held against `value`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OidcAccessRule {
    /// Claim name in the ID token, e.g. `groups`.
    pub claim: String,
    /// `eq` / `ne` / `contains` / `in` / `exists`.
    pub operator: String,
    /// What to compare against; unused by `exists`.
    #[serde(default)]
    pub value: String,
}
