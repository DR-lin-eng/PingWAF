//! Standalone plugin configuration and conversion of agent rule bundles.

use super::*;

/// How a body whose staging budget ran out is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyStagePolicy {
    /// Inspect the prefix, forward the rest, emit an event (default).
    Balanced,
    /// Reject instead of forwarding an uninspected tail.
    Strict,
    /// Do not withhold bytes at all; the body is marked uninspected.
    Throughput,
}

impl BodyStagePolicy {
    pub(super) fn parse(value: &str) -> Self {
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
pub(super) enum EncodedBodyPolicy {
    /// Scan the wire bytes and mark the body uninspected (default).
    InspectWire,
    /// Reject with 415.
    Reject,
}

impl EncodedBodyPolicy {
    pub(super) fn parse(value: &str) -> Self {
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
pub(super) enum TruncatedBodyPolicy {
    /// Forward it and emit `body_scan_truncated` / `body_scan_deadline`.
    Monitor,
    /// Reject with `413` instead of forwarding a partly-scanned request.
    Reject,
}

impl TruncatedBodyPolicy {
    pub(super) fn parse(value: &str) -> Self {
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
pub(super) fn parse_monitor_managed_rules(names: &[String]) -> HashSet<String> {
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
pub(super) fn site_ip_group_map(
    site_rules: &CacheSiteRules,
) -> HashMap<String, Vec<String>> {
    site_rules
        .ip_groups
        .iter()
        .map(|group| (group.group_key.clone(), group.ip_ranges.clone()))
        .collect()
}

/// Build a [`WafEngine`] from control-plane site WAF config.
pub(super) fn build_site_engine(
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

        let plugin_step = match crate::get_step_conf_in(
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
