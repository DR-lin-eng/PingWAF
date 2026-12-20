use super::*;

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
    let mut off = waf_settings_row(Uuid::nil(), true, Vec::new(), Vec::new());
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
    let advanced = waf_settings_row(Uuid::nil(), true, Vec::new(), Vec::new());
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
    let mut row = waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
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
    let mut row = waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
    row.mode = mode::MONITOR.into();
    let config = waf_config_to_proto(&rules, &[], &[], Some(&row));
    assert_eq!(config.mode, WAF_MODE_MONITOR);

    // A site without custom rules but with an explicit block mode runs
    // the engine in block — the mode no longer silently rides on the
    // rules (the legacy "no rules means off" trap).
    let mut row = waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
    row.mode = mode::BLOCK.into();
    let config = waf_config_to_proto(&[], &[], &[], Some(&row));
    assert!(config.enabled);
    assert_eq!(config.mode, WAF_MODE_BLOCK);

    // Paranoia level is site-configured, not severity-derived: a
    // severity-5 rule no longer raises the sensitivity.
    let mut row = waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());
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
    let mut row = waf_settings_row(Uuid::nil(), false, Vec::new(), Vec::new());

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
