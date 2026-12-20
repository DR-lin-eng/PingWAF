//! Inspection profiles and wire request data.
use super::*;
use serde::{Deserialize, Serialize};

/// Operating mode for the engine.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    /// Engine is disabled — every request returns `Pass` immediately.
    Off,
    /// Detect and log but never block. Verdicts are downgraded from
    /// `Block`/`Challenge` to `Monitor`.
    Monitor,
    /// Full enforcement.
    #[default]
    Block,
}

/// Static configuration used to build a [`WafEngine`].
#[derive(Debug, Clone)]
pub struct WafEngineConfig {
    pub mode: WafMode,
    /// Detection level. Normal keeps the low-false-positive defaults;
    /// Strict enables the escape-decoding pass, structural EL/SSTI
    /// detection, Strict-only needles and rules, tightened sub-score gates
    /// and paranoia-level-3 rules.
    pub level: WafLevel,
    /// Backend stacks deployed behind this engine. `GENERIC` patterns and
    /// rules are always active; language-scoped ones (Java deserialization,
    /// PHP unserialize, …) load only when their stack is listed. Defaults to
    /// every stack so unconfigured deployments keep full coverage.
    pub stacks: StackSet,
    /// Aggregate-score block threshold (default 40).
    pub threshold: u32,
    /// 1 (loose) … 4 (paranoid).
    pub paranoia_level: u8,
    /// Maximum URL-decoding passes (default 3).
    pub max_decode_layers: usize,
    /// User-supplied rules; combined with managed defaults when
    /// `enable_managed_rules` is true.
    pub rules: Vec<CompiledRule>,
    pub enable_managed_rules: bool,
    /// When `true`, a Stage-1 critical hit short-circuits to an immediate
    /// Block verdict without running the rule engine.
    pub fast_path_block_on_critical: bool,
    /// Attack categories downgraded to monitor-only. Hits in these
    /// categories are still detected and scored into the aggregate (for
    /// logging / Monitor verdicts) but can never block. Empty = enforce
    /// everything.
    pub monitor_categories: CategorySet,
    /// Backend stacks downgraded to monitor-only, same semantics as
    /// `monitor_categories`. `GENERIC`-only patterns are never downgraded.
    pub monitor_stacks: StackSet,
    /// Individual managed rules (by id, e.g. `PINGWAF-1010`) downgraded to
    /// monitor-only. Same semantics as the category/stack sets but scoped to
    /// one rule; score-gate rules downgrade too (their Block verdict becomes
    /// Monitor while the hit still feeds the total score). Empty = enforce
    /// everything.
    pub monitor_managed_rules: std::collections::HashSet<String>,
    /// Built-in managed rules switched `off` by a site-level
    /// `RuleOverride` (`enabled = false`; the control plane also emits one for
    /// a built-in rule whose `mode` is `off`). Disabled rules are removed
    /// before compilation: they are never evaluated, never scored and never
    /// logged. `RuleOverride` cannot express `monitor` — that downgrade stays
    /// on `monitor_managed_rules`. Empty = keep every managed rule.
    pub disabled_managed_rules: std::collections::HashSet<String>,
    /// Custom rule ids downgraded to monitor-only: a hit feeds the anomaly
    /// score and the event log but the rule's own action never enforces.
    /// This carries the per-rule monitor switch from the control plane —
    /// unlike managed rules, a custom rule's id never starts with
    /// `PINGWAF-`, so membership here is the only downgrade source.
    pub monitor_custom_rules: std::collections::HashSet<String>,
    /// Request predicates that skip evaluation of one Stage-2 rule.
    pub rule_exceptions: HashMap<String, Vec<Expression>>,
    /// Soft wall-clock ceiling for one inspection.
    ///
    /// Deep detection stops if it is exceeded and the verdict carries
    /// `request=deadline`; the data plane treats that like a truncation
    /// (event, and a rejection under the truncation policy). It is a safety
    /// valve on top of the per-request caps, not the primary bound: a
    /// wall-clock limit makes verdicts depend on scheduler load, so on a busy
    /// host it can skip Stage-1 detection for a request that would otherwise
    /// block. The default ([`DEFAULT_INSPECTION_DEADLINE`]) is 20 ms — short
    /// enough not to fire on a healthy request, and the request that trips it
    /// is reported, never read as a clean pass. `Duration::ZERO` disables it.
    pub inspection_deadline: Duration,
}

/// Default soft deadline for one inspection.
///
/// The deadline is a safety valve on top of the per-request caps: a request
/// the engine did not finish must not read as a clean pass. It is short enough
/// to stay invisible on a healthy request and long enough not to fire on a
/// loaded host during Stage-1 detection. `Duration::ZERO` disables it.
pub const DEFAULT_INSPECTION_DEADLINE: Duration = Duration::from_millis(20);

impl Default for WafEngineConfig {
    fn default() -> Self {
        Self {
            mode: WafMode::Block,
            level: WafLevel::Normal,
            stacks: StackSet::ALL,
            threshold: 40,
            paranoia_level: 2,
            max_decode_layers: 3,
            rules: Vec::new(),
            enable_managed_rules: true,
            fast_path_block_on_critical: true,
            monitor_categories: CategorySet::EMPTY,
            monitor_stacks: StackSet::EMPTY,
            monitor_managed_rules: std::collections::HashSet::new(),
            disabled_managed_rules: std::collections::HashSet::new(),
            monitor_custom_rules: std::collections::HashSet::new(),
            rule_exceptions: HashMap::new(),
            inspection_deadline: DEFAULT_INSPECTION_DEADLINE,
        }
    }
}

/// Input data for a single inspection.
#[derive(Debug, Clone)]
pub struct RequestData {
    /// Selected once from the site's switch and the original request target.
    pub llm_route: Option<crate::llm::Route>,
    pub method: String,
    pub path: String,
    /// Raw query string (without the leading `?`).
    pub query: String,
    /// Header pairs in wire order; names will be lower-cased internally.
    pub headers: Vec<(String, String)>,
    /// Effective request host, resolved by the site router (URI authority
    /// first, then the `Host` header). HTTP/2 keeps the authority in the URI
    /// rather than in the header list, so the WAF must receive this separately.
    pub host: String,
    pub body: Option<bytes::Bytes>,
    pub client_ip: String,
    /// Optional GeoIP country code (ISO-3166 alpha-2).
    pub country_code: Option<String>,
    /// `"http"` or `"https"`.
    pub scheme: String,
    /// Wire protocol, e.g. `"HTTP/1.1"` or `"HTTP/2.0"`.
    pub protocol: String,
}

impl RequestData {
    /// The edge never stages gateway bodies. Keep the same contract for
    /// direct engine callers that already hold the request bytes.
    pub(super) fn inspection_body(&self) -> Option<&[u8]> {
        if self.llm_route.is_some() {
            None
        } else {
            self.body.as_deref()
        }
    }

    /// Model providers also accept credentials in the query string.
    pub fn log_query(&self) -> String {
        if self.llm_route.is_some() {
            String::new()
        } else {
            self.query.clone()
        }
    }

    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            llm_route: None,
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers: Vec::new(),
            host: String::new(),
            body: None,
            client_ip: String::new(),
            country_code: None,
            scheme: "http".into(),
            protocol: "HTTP/1.1".into(),
        }
    }
}
