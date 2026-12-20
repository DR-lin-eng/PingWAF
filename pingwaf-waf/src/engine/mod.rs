//! Main WAF detection engine.
//!
//! The engine is the single entry point used by the proxy / agent crates:
//!
//! ```ignore
//! let engine = WafEngine::new(&WafEngineConfig::default());
//! let verdict = engine.inspect(&request_data);
//! match verdict.action {
//!     WafAction::Block => return forbidden(),
//!     WafAction::Challenge => return challenge_page(),
//!     _ => forward_to_origin(),
//! }
//! ```
//!
//! Internally the engine runs the multi-stage pipeline documented on
//! [`WafEngine::inspect`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use pingwaf_profiler::{record_method, track_memory, Method, Module};

use crate::normalize::ValueSource;
use crate::normalize::{normalize_request_with_host, NormalizedRequest};
use crate::rules::expression::{
    evaluate, evaluate_with_uploads, evaluate_without_body, EvalContext,
    Expression,
};
use crate::rules::managed::{default_managed_rules, managed_rule_category};
use crate::rules::signatures::{
    ci_backtick_interleaved, ci_chr_chain, crlf_header_injection_shaped,
    detect_deser_shape, detect_expr_injection, detect_js_call, detect_sqli,
    detect_xss, path_tautology_segment, pt_double_exec_extension,
    pt_remote_backslash_include, sqli_into_file_statement_shaped,
    sqli_tautology_statement_shaped, sqli_union_statement_shaped,
    ssrf_protocol_smuggling, tautology_sits_in_prose, xss_markup_shaped,
    xss_script_tag_shaped, xss_script_uri_html_shaped, AttackCategory,
    SignatureEngine, SignatureHit,
};
use crate::rules::{CompiledRule, RuleAction};
use crate::score::{AnomalyScorer, ScoreBreakdown, ScoreClass};
use crate::{CategorySet, StackSet, WafAction, WafLevel, WafVerdict};

mod budget;
mod config;
mod scan;
mod verdict;

use budget::{estimated_scan_bytes, ScanBudgetGuard};
pub use config::{
    RequestData, WafEngineConfig, WafMode, DEFAULT_INSPECTION_DEADLINE,
};
use verdict::surfaces_marker;

/// Appends an inspection-gap marker to the verdict note, without repeating
/// one that is already present.
fn append_inspection_note(note: &mut Option<String>, marker: &str) {
    match note {
        Some(existing) if existing.contains(marker) => {},
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(marker);
        },
        None => *note = Some(marker.to_string()),
    }
}

/// The part of the request a hit was found in, as reported to the event log
/// (D17). Coarser than [`ValueSource`]: a cookie is a header on the wire and
/// an event reader asks "where did it land?", not which parser split it, so
/// `QueryParam` and `Cookie` collapse into `Query`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Surface {
    Query,
    Header,
    Body,
    Path,
}

impl Surface {
    /// Stable wire name used in `waf_details` (`surface=` / `surfaces=`).
    pub fn as_str(self) -> &'static str {
        match self {
            Surface::Query => "query",
            Surface::Header => "header",
            Surface::Body => "body",
            Surface::Path => "path",
        }
    }

    fn of(source: ValueSource) -> Self {
        match source {
            ValueSource::QueryParam | ValueSource::Cookie => Surface::Query,
            ValueSource::Header => Surface::Header,
            ValueSource::Body => Surface::Body,
            ValueSource::Path => Surface::Path,
        }
    }
}

/// Deferred Stage-1 hit record. Scoring happens inline while the value is
/// hot, but the human-readable strings are only materialized when the verdict
/// turns out to be something other than a clean pass — the overwhelmingly
/// common case pays zero formatting cost.
enum HitRec<'a> {
    /// Aho-Corasick signature hit; metadata resolved through the engine's
    /// pattern table at string-build time.
    Sig {
        pattern: u32,
        severity: u8,
        source: &'static str,
        name: &'a str,
        /// Downgraded to monitor-only by the per-site monitor sets.
        monitored: bool,
    },
    /// libinjection-style detector hit. The severity is applied to the
    /// scorer inline; the record only carries what string-building needs.
    Lib {
        kind: &'static str,
        fingerprint: String,
        source: &'static str,
        name: &'a str,
        monitored: bool,
    },
    /// Structural expression-injection hit (Strict level only).
    Expr {
        container: &'static str,
        source: &'static str,
        name: &'a str,
        monitored: bool,
    },
}

/// A Stage-2 rule match, recorded by reference and stringified only when the
/// verdict needs details.
struct RuleRec<'a> {
    id: &'a str,
    name: &'a str,
    action: RuleAction,
    severity: u8,
    monitored: bool,
}

/// Multi-stage WAF detection engine. Clone is intentionally not derived —
/// share an `Arc<WafEngine>` instead so the Aho-Corasick automaton stays put.
/// Immutable per-profile WAF material shared by every site with the same
/// detection level and stack set. The Aho-Corasick automaton and the compiled
/// managed rules are identical across those sites; only custom rules and
/// overrides differ.
type ManagedRules = Arc<[Arc<CompiledRule>]>;
type RulesCache = Mutex<HashMap<WafLevel, ManagedRules>>;
type BaseCache = Mutex<HashMap<(WafLevel, StackSet), Arc<WafBase>>>;

struct WafBase {
    signatures: Arc<SignatureEngine>,
    managed_rules: ManagedRules,
}

fn managed_rules(level: WafLevel) -> ManagedRules {
    static RULES: OnceLock<RulesCache> = OnceLock::new();
    let cache = RULES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(rules) = cache.get(&level) {
        return Arc::clone(rules);
    }
    let rules: Arc<[Arc<CompiledRule>]> = default_managed_rules(level)
        .into_iter()
        .map(Arc::new)
        .collect::<Vec<_>>()
        .into();
    cache.insert(level, Arc::clone(&rules));
    rules
}

impl WafBase {
    fn new(level: WafLevel, stacks: StackSet, shared_rules: bool) -> Self {
        let managed_rules = if shared_rules {
            managed_rules(level)
        } else {
            default_managed_rules(level)
                .into_iter()
                .map(Arc::new)
                .collect::<Vec<_>>()
                .into()
        };
        Self {
            signatures: Arc::new(SignatureEngine::for_profile(level, stacks)),
            managed_rules,
        }
    }
}

fn waf_base(level: WafLevel, stacks: StackSet) -> Arc<WafBase> {
    static BASES: OnceLock<BaseCache> = OnceLock::new();
    let registry = BASES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut registry = registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(base) = registry.get(&(level, stacks)) {
        return Arc::clone(base);
    }
    let base = Arc::new(WafBase::new(level, stacks, true));
    registry.insert((level, stacks), Arc::clone(&base));
    base
}

pub struct WafEngine {
    signatures: Arc<SignatureEngine>,
    rules: Vec<Arc<CompiledRule>>,
    scorer: AnomalyScorer,
    mode: WafMode,
    level: WafLevel,
    stacks: StackSet,
    max_decode_layers: usize,
    fast_path_block_on_critical: bool,
    monitor_categories: CategorySet,
    monitor_stacks: StackSet,
    monitor_managed_rules: std::collections::HashSet<String>,
    monitor_custom_rules: std::collections::HashSet<String>,
    rule_exceptions: HashMap<String, Vec<Expression>>,
    inspection_deadline: Duration,
    /// Categories covered by a managed rule on the per-rule monitor switch.
    ///
    /// The stage-1 critical fast path cannot tell which managed rule a
    /// signature hit will feed, so it uses this set: a monitored rule may
    /// suppress the fast path for the category it belongs to, and only that
    /// category. The previous shape disabled the fast path for every family
    /// as soon as any managed rule was monitored, which silently downgraded
    /// command injection / path traversal / SSRF / deserialization to
    /// monitor-only (2026-11-13 audit, P1).
    fast_path_monitored: CategorySet,
}

impl std::fmt::Debug for WafEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WafEngine")
            .field("mode", &self.mode)
            .field("level", &self.level)
            .field("stacks", &self.stacks.bits())
            .field("rule_count", &self.rules.len())
            .field("signature_count", &self.signatures.pattern_count())
            .field("scorer", &self.scorer)
            .finish()
    }
}

impl Default for WafEngine {
    fn default() -> Self {
        Self::new(&WafEngineConfig::default())
    }
}

/// The rules behind one verdict: every recorded hit, plus the id of the rule
/// that actually forced a block or challenge when that differs from the
/// detection signature (L3-006).
struct RuleHits {
    matched: Vec<String>,
    enforced: Option<String>,
}

impl WafEngine {
    pub fn new(config: &WafEngineConfig) -> Self {
        Self::build(config, true)
    }

    /// Build a legacy, non-shared engine. Used only by the scale benchmark;
    /// production callers must use [`WafEngine::new`] so sites with the same
    /// profile share the automaton and managed rules.
    #[doc(hidden)]
    pub fn new_unshared(config: &WafEngineConfig) -> Self {
        Self::build(config, false)
    }

    fn build(config: &WafEngineConfig, shared: bool) -> Self {
        let base = if shared {
            waf_base(config.level, config.stacks)
        } else {
            Arc::new(WafBase::new(config.level, config.stacks, false))
        };
        let mut rules =
            Vec::with_capacity(base.managed_rules.len() + config.rules.len());
        if config.enable_managed_rules {
            rules.extend(
                base.managed_rules
                    .iter()
                    .filter(|r| {
                        !config.disabled_managed_rules.contains(r.id.as_ref())
                    })
                    .cloned(),
            );
        }
        // Site-level `RuleOverride` off: the rule is not compiled, not
        // evaluated and never produces an event or score. Removal happens
        // before any request ever sees the engine, so `rule_monitored` does
        // not need an off branch. Custom rules cannot match the
        // `PINGWAF-` guard and are left untouched.
        rules.extend(config.rules.iter().cloned().map(Arc::new));

        let mut fast_path_monitored = CategorySet::EMPTY;
        for rule in &rules {
            if !config.monitor_managed_rules.contains(rule.id.as_ref()) {
                continue;
            }
            if let Some(category) = managed_rule_category(rule) {
                fast_path_monitored = fast_path_monitored
                    .union(CategorySet::from_category(category));
            }
        }

        Self {
            signatures: Arc::clone(&base.signatures),
            rules,
            scorer: AnomalyScorer::new(config.threshold, config.paranoia_level),
            mode: config.mode,
            level: config.level,
            stacks: config.stacks,
            max_decode_layers: config.max_decode_layers.clamp(1, 5),
            fast_path_block_on_critical: config.fast_path_block_on_critical,
            monitor_categories: config.monitor_categories,
            monitor_stacks: config.monitor_stacks,
            monitor_managed_rules: config.monitor_managed_rules.clone(),
            monitor_custom_rules: config.monitor_custom_rules.clone(),
            rule_exceptions: config.rule_exceptions.clone(),
            inspection_deadline: config.inspection_deadline,
            fast_path_monitored,
        }
    }

    /// `true` when a Stage-1 hit in `category` / `stack` is downgraded to
    /// monitor-only by the per-site monitor sets. `GENERIC`-only stacks are
    /// never stack-downgraded — a language-agnostic payload cannot be
    /// attributed to a disabled backend.
    fn hit_monitored(&self, category: AttackCategory, stack: StackSet) -> bool {
        if self.monitor_categories.contains_category(category) {
            return true;
        }
        let scoped = stack.except_generic();
        !scoped.is_empty() && self.monitor_stacks.intersects(scoped)
    }

    /// Records a Stage-1 critical hit unless its category is suppressed by
    /// the per-rule monitor switch.
    ///
    /// `critical_hit` gates the critical fast path. A monitored managed rule
    /// may only suppress the category it belongs to: monitoring one noisy
    /// SQLi rule must not disable the fast path for command injection.
    fn note_critical_hit(
        &self,
        category: AttackCategory,
        monitored: bool,
        critical_hit: &mut bool,
    ) {
        if monitored || self.fast_path_monitored.contains_category(category) {
            return;
        }
        *critical_hit = true;
    }

    /// `true` when a Stage-2 rule is downgraded to monitor-only. Managed
    /// rules downgrade through the category/stack/per-rule sets; custom
    /// rules only through the explicit per-rule monitor set (the control
    /// plane's per-rule monitor switch), never implicitly.
    fn rule_monitored(&self, rule: &CompiledRule) -> bool {
        if !rule.id.starts_with("PINGWAF-") {
            return self.monitor_custom_rules.contains(rule.id.as_ref());
        }
        if self.monitor_managed_rules.contains(rule.id.as_ref()) {
            return true;
        }
        match managed_rule_category(rule) {
            Some(category) => {
                self.monitor_categories.contains_category(category)
                    || (rule.stacks.except_generic().bits() != 0
                        && self.monitor_stacks.intersects(rule.stacks))
            },
            None => false,
        }
    }

    /// Paranoia level actually used for rule gating. The Strict level implies
    /// at least PL3, so the size/empty-UA rules activate without the operator
    /// having to touch the knob.
    fn effective_paranoia(&self) -> u8 {
        if self.level.is_strict() {
            self.scorer.paranoia_level.max(3)
        } else {
            self.scorer.paranoia_level
        }
    }

    /// Hot-reload the user rule set. Managed defaults are preserved.
    pub fn update_rules(&mut self, user_rules: Vec<CompiledRule>) {
        let managed: Vec<Arc<CompiledRule>> = self
            .rules
            .drain(..)
            .filter(|r| r.id.starts_with("PINGWAF-"))
            .collect();
        self.rules = managed;
        self.rules.extend(user_rules.into_iter().map(Arc::new));
    }

    /// Replace the entire rule set, including managed defaults.
    pub fn replace_all_rules(&mut self, rules: Vec<CompiledRule>) {
        self.rules = rules.into_iter().map(Arc::new).collect();
    }

    pub fn set_mode(&mut self, mode: WafMode) {
        self.mode = mode;
    }

    pub fn mode(&self) -> WafMode {
        self.mode
    }

    pub fn set_threshold(&mut self, threshold: u32) {
        self.scorer.threshold = threshold.max(1);
    }

    pub fn set_paranoia_level(&mut self, level: u8) {
        self.scorer.paranoia_level = level.clamp(1, 4);
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Configured name of the rule with `id`, for event attribution.
    ///
    /// Linear over the engine's rule set; only called when a verdict produces
    /// a security event, never on the clean-pass path. This replaces the
    /// per-site `id -> name` map the plugin used to keep: the engine already
    /// holds every rule (including the managed ones), so the map was a second
    /// copy of the same strings for each site.
    pub fn rule_name(&self, id: &str) -> Option<&str> {
        // Managed rules are excluded on purpose: the plugin's old per-site
        // map only covered custom rules, and the event's `rule_name` for a
        // managed-rule hit is empty by contract. Keep that behaviour so the
        // access/security event payload does not change.
        self.rules
            .iter()
            .find(|rule| {
                rule.id.as_ref() == id && !rule.id.starts_with("PINGWAF-")
            })
            .map(|rule| rule.name.as_ref())
    }

    /// Main inspection entry point.
    ///
    /// Pipeline:
    /// 1. Normalize the request (URL multi-decode, HTML entity decode, path
    ///    collapse, query/cookie split; escape-sequence decoding at Strict).
    /// 2. Stage 1 — Aho-Corasick signature scan + libinjection SQLi/XSS over
    ///    every decoded value. Each hit feeds the anomaly scorer. Referer /
    ///    User-Agent hits in the reflected families (SQLi / XSS / RCE) are
    ///    demoted to weak signals; the Strict level promotes the
    ///    high-confidence injection families to critical and adds structural
    ///    expression-injection detection.
    /// 3. If `fast_path_block_on_critical` and a critical hit landed,
    ///    short-circuit to a Block verdict without running Stage 2.
    /// 4. Stage 2 — evaluate compiled rules against an [`EvalContext`] that
    ///    already exposes the Stage-1 sub-scores. Allow actions short-circuit
    ///    the rest of the rule set.
    /// 5. Combine the aggregate score with the engine threshold and mode to
    ///    pick the final action. Hit strings are only materialized when the
    ///    verdict is something other than a clean pass, so the happy path
    ///    pays zero formatting cost.
    ///
    /// Under `WafMode::Monitor` a `Block`/`Challenge` verdict is downgraded to
    /// `Monitor` — that behaviour is the whole point of the mode. The verdict
    /// keeps the *original* action visible in `details`
    /// (`downgraded=true would_enforce=block cause=site-mode-monitor`) so the
    /// event log distinguishes "a block rule was suppressed" from "a rule
    /// configured to log fired".
    pub fn inspect(&self, request: &RequestData) -> WafVerdict {
        self.inspect_with_crs(request, None)
    }

    /// The same normalization and scan budget apply to the optional CRS.
    /// A local Allow wins, and the caller can only lower the site's mode.
    pub fn inspect_with_crs(
        &self,
        request: &RequestData,
        crs: Option<(&crate::crs::Crs, bool)>,
    ) -> WafVerdict {
        self.inspect_budgeted(request, crs, false)
    }

    /// When a file rule alone opts a site into staging, preserve its normal
    /// header and query inspection. Only the extension predicate receives
    /// body metadata. Other body rules and signatures stay inactive.
    pub fn inspect_upload_metadata(&self, request: &RequestData) -> WafVerdict {
        self.inspect_budgeted(request, None, true)
    }

    fn inspect_budgeted(
        &self,
        request: &RequestData,
        crs: Option<(&crate::crs::Crs, bool)>,
        metadata_only: bool,
    ) -> WafVerdict {
        if self.mode == WafMode::Off {
            return WafVerdict::pass();
        }

        // Reserve before normalization: this is the point where decoded and
        // JSON structures are built, and where a concurrent fan-out can
        // otherwise exceed the per-request caps by orders of magnitude.
        //
        // An exhausted budget must never fail closed: one burst of cheap
        // requests would otherwise switch the whole deployment to "block
        // everything". Skip the body instead, keep scanning the headers/URL,
        // and mark the verdict so the gap is visible.
        match ScanBudgetGuard::try_acquire(estimated_scan_bytes(request)) {
            Some(_scan_budget) => {
                self.inspect_reserved(request, crs, metadata_only)
            },
            None => self.inspect_without_body(request, crs),
        }
    }

    /// Inspects `request` with the body removed, after the scan budget was
    /// found exhausted. Header/URL/query rules still apply; the skipped body
    /// is recorded in the verdict instead of turning into a global Block.
    fn inspect_without_body(
        &self,
        request: &RequestData,
        crs: Option<(&crate::crs::Crs, bool)>,
    ) -> WafVerdict {
        let mut stripped = request.clone();
        stripped.body = None;
        let mut verdict = self.inspect_reserved(&stripped, crs, false);
        verdict
            .matched_rules
            .push("scan_budget_body_skipped".to_string());
        if !verdict.details.is_empty() {
            verdict.details.push_str("; ");
        }
        verdict
            .details
            .push_str("body skipped: concurrent scan budget exhausted");
        verdict
    }

    /// Inspects `request` with the scan budget already reserved by [`inspect`].
    fn inspect_reserved(
        &self,
        request: &RequestData,
        crs: Option<(&crate::crs::Crs, bool)>,
        metadata_only: bool,
    ) -> WafVerdict {
        if self.mode == WafMode::Off {
            return WafVerdict::pass();
        }

        let normalize_started = Instant::now();
        let inspection_body = request.inspection_body();
        let normalized = normalize_request_with_host(
            &request.method,
            &request.path,
            &request.query,
            &request.headers,
            inspection_body.filter(|_| !metadata_only),
            self.max_decode_layers,
            self.level.is_strict(),
            (!request.host.is_empty()).then_some(request.host.as_str()),
        );
        record_method(
            Method::WafNormalize,
            normalize_started.elapsed().as_nanos() as u64,
        );
        // Kept for the verdict: a body that was only partly inspected must
        // not read as a clean pass in the event stream. Normalization
        // truncations (query/form/value/body caps) are folded into the same
        // note so the data plane can reject a padded request in strict mode.
        let mut inspection_note = normalized.body_inspection.detail();
        if let Some(note) = normalized.truncation.detail() {
            match inspection_note.as_mut() {
                Some(existing) => {
                    existing.push_str("; ");
                    existing.push_str(&note);
                },
                None => inspection_note = Some(note),
            }
        }
        // The decoded values are the biggest structure the inspection builds;
        // report what they hold for as long as this inspection owns them.
        let decoded_bytes: usize = normalized
            .decoded_values
            .iter()
            .map(|value| value.decoded.len())
            .sum();
        let _normalized_memory =
            track_memory(Module::WafNormalize, decoded_bytes as u64);
        let paranoia = self.effective_paranoia();

        let stage1_started = Instant::now();
        let scan::Scan {
            mut breakdown,
            recs,
            mut surfaces,
            critical_hit,
            deadline_hit,
        } = self.scan(&normalized);

        // ----- Build evaluation context (snapshot of Stage-1 scores) -----
        let parsed_ip = IpAddr::from_str(&request.client_ip).ok();
        let ssl = request.scheme.eq_ignore_ascii_case("https");
        let ctx = EvalContext {
            method: &normalized.method,
            path: &normalized.path,
            full_uri: &normalized.full_uri,
            host: normalized.host(),
            user_agent: normalized.user_agent(),
            body: normalized.body_str(),
            headers: normalized.headers,
            cookies: &normalized.cookies,
            client_ip: &request.client_ip,
            parsed_ip,
            country_code: request.country_code.as_deref(),
            ssl,
            waf_score: breakdown.total,
            waf_score_sqli: breakdown.sqli_score,
            waf_score_xss: breakdown.xss_score,
            waf_score_rce: breakdown.rce_score,
        };
        // Managed rules evaluate against the blocking-only snapshot: hits
        // downgraded to monitor-only can never push a family or aggregate
        // gate. The full snapshot stays available to custom rules (explicit
        // operator configuration) and the Allow pre-pass (allowlists must
        // not be blinded by monitor config).
        let block_ctx = EvalContext {
            waf_score: breakdown.block_total,
            waf_score_sqli: breakdown.block_sqli_score,
            waf_score_xss: breakdown.block_xss_score,
            waf_score_rce: breakdown.block_rce_score,
            ..ctx
        };

        // Body predicates are unknown in gateway mode, including negated
        // predicates in allow rules and per-rule exceptions.
        let headers_only = request.llm_route.is_some();
        let matches = if headers_only {
            evaluate_without_body
        } else {
            evaluate
        };

        // ----- Allow pre-pass -----
        // Allow rules are allowlist entries: they must win over both the
        // Stage-1 fast path and every other rule, otherwise an operator
        // could not exempt a health-check endpoint or an internal network.
        for rule in &self.rules {
            if !rule.enabled || rule.action != RuleAction::Allow {
                continue;
            }
            if rule.paranoia_level > paranoia
                || !self.stacks.contains(rule.stacks)
            {
                continue;
            }
            if !matches(&rule.expression, &ctx) {
                continue;
            }
            let mut matched = self.matched_from(&recs, &[]);
            matched.push(rule.id.to_string());
            return WafVerdict {
                action: WafAction::Pass,
                score: breakdown.total_u8(),
                matched_rules: matched,
                enforced_rule_id: None,
                details: format!(
                    "allow-rule matched: {} [{}]{}",
                    rule.id,
                    rule.name,
                    surfaces_marker(&surfaces)
                        .map_or_else(String::new, |marker| format!(
                            " {marker}"
                        )),
                ),
                breakdown,
            };
        }

        record_method(
            Method::WafSignature,
            stage1_started.elapsed().as_nanos() as u64,
        );

        if deadline_hit {
            append_inspection_note(&mut inspection_note, "request=deadline");
        }

        // ----- Fast-path Block on critical Stage-1 hit -----
        // `critical_hit` is only set for a hit that is neither
        // category/stack-monitored nor covered by a managed rule on the
        // per-rule monitor switch (see `note_critical_hit`), so a monitored
        // rule suppresses its own category without disabling the shortcut
        // for every other family.
        if self.fast_path_block_on_critical && critical_hit {
            let mut details = self.details_from(&recs, &[]);
            if let Some(note) = inspection_note.as_deref() {
                details.push(note.to_string());
            }
            return self.finalize_verdict(
                &mut breakdown,
                RuleHits {
                    matched: self.matched_from(&recs, &[]),
                    enforced: None,
                },
                details,
                Some(WafAction::Block),
                "stage1-critical",
                &surfaces,
            );
        }

        // ----- Stage 2: rule engine (non-Allow rules) -----
        let stage2_started = Instant::now();
        let mut rule_recs: Vec<RuleRec> = Vec::new();
        let uploads = std::cell::OnceCell::new();
        if metadata_only {
            if let Some(body) = inspection_body.and_then(|b| {
                crate::normalize::body::decode_body(&request.headers, b)
            }) {
                if let Some(note) = body.inspection.detail() {
                    append_inspection_note(&mut inspection_note, &note);
                }
                uploads.get_or_init(|| {
                    crate::normalize::uploads::extensions(
                        ctx.header("content-type").unwrap_or_default(),
                        &body.text,
                    )
                });
            }
        }
        let mut forced_action: Option<WafAction> = None;
        // The rule that actually forces the verdict (L3-006): the first
        // enforcing (non-monitored) Block/Challenge rule that matched. Kept
        // apart from `matched_rules`, which is detection-ordered and often
        // starts with a detection signature.
        let mut enforced_block: Option<String> = None;
        let mut enforced_challenge: Option<String> = None;
        for rule in &self.rules {
            if !rule.enabled || rule.action == RuleAction::Allow {
                continue;
            }
            if rule.paranoia_level > paranoia
                || !self.stacks.contains(rule.stacks)
            {
                continue;
            }
            let is_managed = rule.id.starts_with("PINGWAF-");
            // Managed rules see the blocking-only score snapshot; custom
            // rules see the full aggregate.
            let rule_ctx = if is_managed { &block_ctx } else { &ctx };
            let matched = if headers_only {
                evaluate_without_body(&rule.expression, rule_ctx)
            } else {
                evaluate_with_uploads(&rule.expression, rule_ctx, &uploads)
            };
            if !matched
                || (rule.action == RuleAction::Block
                    && self.rule_exceptions.get(rule.id.as_ref()).is_some_and(
                        |scopes| {
                            scopes.iter().any(|scope| matches(scope, rule_ctx))
                        },
                    ))
            {
                continue;
            }
            if uploads.get().is_some_and(|files| !files.is_empty())
                && rule.expression.uses_upload_extension()
            {
                surfaces.push(Surface::Body);
            }
            let rule_monitored = self.rule_monitored(rule);
            rule_recs.push(RuleRec {
                id: &rule.id,
                name: &rule.name,
                action: rule.action,
                severity: rule.severity,
                monitored: rule_monitored,
            });
            match rule.action {
                RuleAction::Allow => {
                    unreachable!("allow rules handled in pre-pass")
                },
                RuleAction::Log => {
                    // The action is "record only": the hit stays visible in
                    // the aggregate score and event stream, but it must not
                    // push the blocking subset over the threshold. A single
                    // log rule used to be able to turn several stacked
                    // warnings into a 403.
                    self.scorer.add_severity_hit_ex(
                        &mut breakdown,
                        rule.severity,
                        true,
                    );
                },
                RuleAction::Block => {
                    self.scorer.add_severity_hit_ex(
                        &mut breakdown,
                        rule.severity,
                        rule_monitored,
                    );
                    if !rule_monitored {
                        forced_action = Some(WafAction::Block);
                        if enforced_block.is_none() {
                            enforced_block = Some(rule.id.to_string());
                        }
                    }
                },
                RuleAction::Challenge | RuleAction::JsChallenge => {
                    self.scorer.add_severity_hit_ex(
                        &mut breakdown,
                        rule.severity,
                        rule_monitored,
                    );
                    if !rule_monitored
                        && forced_action != Some(WafAction::Block)
                    {
                        forced_action = Some(WafAction::Challenge);
                        if enforced_challenge.is_none() {
                            enforced_challenge = Some(rule.id.to_string());
                        }
                    }
                },
            }
        }

        record_method(
            Method::WafExpression,
            stage2_started.elapsed().as_nanos() as u64,
        );

        let with_crs = |verdict: WafVerdict| {
            let Some((rules, enforce)) = crs else {
                return verdict;
            };
            let body =
                if request.headers.iter().any(|(name, _)| {
                    name.eq_ignore_ascii_case("content-encoding")
                }) {
                    normalized.body_text.as_deref().map(str::as_bytes)
                } else {
                    inspection_body
                };
            rules.apply(
                request,
                body,
                enforce && self.mode == WafMode::Block,
                verdict,
            )
        };
        // ----- Final scoring -----
        breakdown.overall_class = self.scorer.classify(breakdown.block_total);
        let action = if let Some(a) = forced_action {
            a
        } else if self.scorer.should_block(breakdown.block_total) {
            WafAction::Block
        } else if breakdown.total > 0 {
            // Below threshold but something fired — surface it as Monitor so
            // the caller still logs the event. Monitor-only hits keep their
            // aggregate score, so a downgrade surfaces here exactly as an
            // ordinary sub-threshold detection does.
            WafAction::Monitor
        } else {
            WafAction::Pass
        };

        // A clean pass never materializes hit strings — zero formatting
        // cost on the happy path. `Pass` can only be reached when nothing
        // fired anywhere (any hit or Log rule would have raised the score).
        if action == WafAction::Pass {
            debug_assert!(recs.is_empty() && rule_recs.is_empty());
            let mut verdict = WafVerdict::pass();
            // A clean verdict must still carry the fact that the body was
            // only partly inspected; otherwise a blind spot is indistinguish-
            // able from a genuinely clean request.
            if let Some(note) = inspection_note.as_deref() {
                verdict.details = note.to_string();
            }
            return with_crs(verdict);
        }

        let reason = match breakdown.overall_class {
            ScoreClass::Clean => "clean",
            ScoreClass::LikelyClean => "likely-clean",
            ScoreClass::LikelyAttack => "likely-attack",
            ScoreClass::Attack => "attack",
        };
        let enforced = match forced_action {
            Some(WafAction::Block) => enforced_block,
            Some(WafAction::Challenge) => enforced_challenge,
            _ => None,
        };
        let mut details = self.details_from(&recs, &rule_recs);
        if let Some(note) = inspection_note.as_deref() {
            details.push(note.to_string());
        }
        with_crs(self.finalize_verdict(
            &mut breakdown,
            RuleHits {
                matched: self.matched_from(&recs, &rule_recs),
                enforced,
            },
            details,
            Some(action),
            reason,
            &surfaces,
        ))
    }

    /// Expose the normalized view of a request — handy for tests and for
    /// upstream code that wants to log what the WAF actually saw.
    pub fn normalize<'a>(
        &self,
        request: &'a RequestData,
    ) -> NormalizedRequest<'a> {
        normalize_request_with_host(
            &request.method,
            &request.path,
            &request.query,
            &request.headers,
            request.inspection_body(),
            self.max_decode_layers,
            self.level.is_strict(),
            (!request.host.is_empty()).then_some(request.host.as_str()),
        )
    }
}

#[cfg(test)]
mod tests;
