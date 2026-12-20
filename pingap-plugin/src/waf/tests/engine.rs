use super::*;

#[test]
fn site_engine_advanced_mode_enables_strict_rules() {
    // The freemarker EL probe only fires at the strict level, so a block
    // on it proves the site switch reached the engine level knob.
    let query = r#"tpl=${"freemarker.template.utility.Execute"?new()("id")}"#;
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
        expression: format!(r#"http.request.uri.query contains "{needle}""#),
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
    let mut rule = custom_rule("trusted-only", CacheWafMode::Block, "unused");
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
    let mut allow = custom_rule("legacy-allow", CacheWafMode::Off, "allowmark");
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
    assert_eq!(EncodedBodyPolicy::parse(""), EncodedBodyPolicy::InspectWire);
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
    assert_eq!(TruncatedBodyPolicy::parse(""), TruncatedBodyPolicy::Monitor);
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
    assert_eq!(EncodedBodyPolicy::parse(""), EncodedBodyPolicy::InspectWire);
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
        WafPlugin::engine_event_type(&verdict(vec!["site-rule-uuid".into()])),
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
    assert_eq!(sqli.action, WafAction::Monitor, "details: {}", sqli.details);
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
