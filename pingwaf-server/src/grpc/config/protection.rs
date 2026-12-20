//! WAF, CC, Bot, IP and geographical policies delivered to agents.

use super::*;

/// Turns a stored WAF rule into its protocol representation.
///
/// A seeded row mirroring a managed rule carries its stable `PINGWAF-*` id as
/// the proto id (instead of the row's UUID) so that overrides and telemetry
/// name the same rule the engine evaluates. Custom rules keep their UUID.
pub fn rule_to_proto(row: &rule::Model) -> WafRule {
    WafRule {
        id: row
            .managed_rule_id
            .clone()
            .unwrap_or_else(|| row.id.to_string()),
        name: row.name.clone(),
        description: row.description.clone().unwrap_or_default(),
        expression: row.expression.clone(),
        action: action::to_proto(&row.action),
        severity: row.severity.max(0) as u32,
        tags: row.tags.clone(),
        enabled: row.enabled,
        mode: mode::to_proto(&row.mode),
        priority: row.priority.max(0) as u32,
    }
}

pub(super) fn rate_limit_to_proto(
    row: &rate_limit_rules::Model,
) -> RateLimitRule {
    let counting_mode = match row.counting_mode.as_str() {
        "request" => 0,
        "response" => 1,
        _ => -1,
    };

    let mut response_status_codes: Vec<u32> =
        serde_json::from_value(row.response_status_codes.clone())
            .unwrap_or_default();

    response_status_codes.sort_unstable();
    response_status_codes.dedup();

    let valid_response_rule = counting_mode == 1
        && !response_status_codes.is_empty()
        && response_status_codes
            .iter()
            .all(|code| (200..=599).contains(code))
        && matches!(
            row.action.as_str(),
            "log" | "challenge" | "js_challenge" | "block"
        )
        && row.period_seconds > 0
        && row.threshold > 0
        && row.mitigation_timeout_seconds >= 0;

    if counting_mode == 0 {
        response_status_codes.clear();
    }

    RateLimitRule {
        counting_mode,
        response_status_codes,
        response_enabled: row.enabled && valid_response_rule,
        id: row.id.to_string(),
        name: row.name.clone(),
        expression: row.expression.clone(),
        exception_expression: row.exception_expression.clone(),
        characteristics: row
            .characteristics
            .iter()
            .map(|value| characteristic::to_proto(value))
            .collect(),
        characteristic_params: row
            .characteristics
            .iter()
            .map(|value| characteristic::to_param(value))
            .collect(),
        period_seconds: row.period_seconds.max(0) as u32,
        threshold: row.threshold.max(0) as u32,
        action: action::to_proto(&row.action),
        mitigation_timeout_seconds: row.mitigation_timeout_seconds.max(0)
            as u32,
        // Legacy agents must never enforce response-mode
        // rules as ordinary request-based rate limits.
        enabled: row.enabled && counting_mode == 0,
        priority: row.priority.max(0) as u32,
    }
}

/// Builds the site's WAF configuration from the enabled rules, merged with
/// the site's `waf_settings` posture row when present. A missing row keeps
/// the historical behavior: the mode is derived from the rules and the
/// paranoia level stays at the default.
///
/// The engine switch is explicit (`waf_settings.waf_enabled`, default on);
/// the evaluation mode and paranoia level come from the posture row's
/// explicit columns. The rule-derived mode is only the legacy fallback for
/// sites whose posture row has not been created yet — and that fallback
/// **floors at monitor**, never `off` (see [`waf_config_to_proto`]).
pub(super) fn waf_config_to_proto(
    rules: &[WafRule],
    managed: &[WafRule],
    _groups: &[rule_groups::Model],
    settings: Option<&waf_settings::Model>,
) -> WafConfig {
    // Detection switches see both populations: a managed-linked seed row
    // (e.g. the scanner rule, tag `bot`) no longer travels as a custom rule,
    // but its tags must keep enabling the family switch on the engine.
    let active: Vec<&WafRule> = rules
        .iter()
        .chain(managed.iter())
        .filter(|r| r.enabled)
        .collect();

    // A posture row is the only source of `off`: without one, a site lands on
    // `monitor` at worst. The old derivation fell through to `off` when no
    // enabled rule carried an explicit mode, which made an unconfigured site
    // *weaker than monitor* — the engine returned `Pass` before evaluating
    // anything, so not even the always-loaded managed ruleset produced an
    // event. `off` is an operator decision (the `mode` column or
    // `waf_enabled`), never something to infer from an empty rule list.
    // `block` still wins when a rule asks for it.
    let derived_mode = if active.iter().any(|r| r.mode == WAF_MODE_BLOCK) {
        WAF_MODE_BLOCK
    } else {
        WAF_MODE_MONITOR
    };
    let mode = settings
        .map(|s| mode::to_proto(&s.mode))
        .unwrap_or(derived_mode);

    let has_tag = |needle: &str| {
        active.iter().any(|rule| {
            rule.tags
                .iter()
                .any(|tag| tag.to_ascii_lowercase().contains(needle))
        })
    };

    let (
        waf_enabled,
        advanced_mode,
        paranoia_level,
        monitor_categories,
        monitor_stacks,
        monitor_managed_rules,
        body_stage_timeout_secs,
    ) = settings
        .map(|s| {
            (
                s.waf_enabled,
                s.advanced_mode,
                s.paranoia_level,
                s.monitor_categories.clone(),
                s.monitor_stacks.clone(),
                s.monitor_managed_rules.clone(),
                // A row written before the column existed (or edited
                // out of band) can carry 0 or exceed the ceiling; clamp it
                // here as well so the data plane never receives a window
                // outside 1-30, whatever the row says.
                clamp_body_stage_timeout_secs(s.body_stage_timeout_secs),
            )
        })
        .unwrap_or_else(|| {
            (
                true,
                false,
                2,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                DEFAULT_BODY_STAGE_TIMEOUT_SECS,
            )
        });

    // A managed-linked seed row can carry the restore-path `monitor` mode.
    // Its rule no longer travels as a custom rule, so forward that per-rule
    // downgrade through `monitor_managed_rules`; otherwise the always-loaded
    // managed rule would enforce block and the restore would silently
    // promote the site.
    let mut monitor_managed_rules = monitor_managed_rules;
    for rule in managed {
        if rule.enabled
            && rule.mode == WAF_MODE_MONITOR
            && !monitor_managed_rules.contains(&rule.id)
        {
            monitor_managed_rules.push(rule.id.clone());
        }
    }

    // The engine switch is explicit; rules only feed the mode fallback and
    // the per-category switches below.
    let enabled = waf_enabled;

    WafConfig {
        llm_gateway_enabled: settings.is_some_and(|row| {
            crate::api::waf_settings::llm_gateway_enabled(&row.auto_ban)
        }),
        random_path_cc: settings.and_then(|row| {
            crate::api::waf_settings::read_random_path(&row.auto_ban)
        }),
        http_defense: settings
            .and_then(|row| {
                crate::api::waf_settings::read_http_defense(&row.auto_ban)
            })
            .filter(|value| *value != pingwaf_proto::HttpDefense::default()),
        auto_ban: Some(
            settings
                .map(|row| {
                    crate::api::waf_settings::read_auto_ban(&row.auto_ban)
                })
                .unwrap_or(pingwaf_proto::WafAutoBan::RECOMMENDED),
        ),
        rule_exceptions: Vec::new(),
        enabled,
        mode,
        // Detection sensitivity is a site-level setting; it is deliberately
        // decoupled from rule severity.
        paranoia_level: paranoia_level.clamp(1, 4) as u32,
        sqli_detection: has_tag("sqli") || has_tag("sql-injection"),
        xss_detection: has_tag("xss"),
        rce_detection: has_tag("rce") || has_tag("command-injection"),
        lfi_detection: has_tag("lfi") || has_tag("file-inclusion"),
        ssrf_detection: has_tag("ssrf"),
        bot_detection: has_tag("bot"),
        crs_mode: String::new(),
        custom_rules: rules.to_vec(),
        // Built-in managed rules travel as overrides, not `custom_rules`: the
        // data plane always loads the managed set, so a built-in rule switched
        // to `off` (or disabled) must be carried as an explicit override or it
        // would keep being evaluated and logged on the agent. `managed` holds
        // exactly the rows whose `managed_rule_id` maps them onto a managed
        // rule, with the proto id set to the stable `PINGWAF-*` id by
        // `rule_to_proto`; custom rules keep their `custom_rules` path and are
        // filtered engine-side.
        managed_overrides: managed
            .iter()
            .filter(|r| !r.enabled || r.mode == WAF_MODE_OFF)
            .map(|r| RuleOverride {
                rule_id: r.id.clone(),
                // `enabled = false` is the minimal "off" expression; the
                // override carries no monitor downgrade (that stays on
                // `monitor_managed_rules`).
                ..Default::default()
            })
            .collect(),
        ml_enabled: false,
        ml_model_path: String::new(),
        ml_threshold: 0.0,
        anomaly_threshold: 0,
        advanced_mode,
        monitor_categories,
        monitor_stacks,
        monitor_managed_rules,
        // The body-withholding window is a site-level WAF setting, not a
        // downstream connection timeout: it bounds how long a body may be
        // held while it is being inspected, which the listener cannot vary
        // per host.
        body_stage_timeout_secs: body_stage_timeout_secs
            .clamp(1, MAX_BODY_STAGE_TIMEOUT_SECS)
            as u32,
    }
}

/// Converts a stored IP access rule into its protocol representation.
///
/// Group-backed rules expand to the referenced group's live ranges while
/// keeping the rule's own action and note; rules with neither a resolvable
/// group nor their own ranges are skipped (they would match nothing).
pub(super) fn ip_access_rule_to_proto(
    row: &ip_access_rules::Model,
    groups: &HashMap<Uuid, ip_groups::Model>,
    compact: bool,
) -> Option<IpAccessRule> {
    let mut ip_ranges = row.ip_ranges.clone();
    let mut group_key = String::new();
    if let Some(group) = row.group_id.and_then(|gid| groups.get(&gid)) {
        if compact {
            // The ranges travel once in `SiteConfig.ip_groups`.
            group_key = group.group_key.clone();
            ip_ranges = Vec::new();
        } else {
            ip_ranges = group.ip_ranges.clone();
        }
    } else if ip_ranges.is_empty() {
        return None;
    }
    Some(IpAccessRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        ip_ranges,
        action: ip_action::to_proto(&row.action),
        note: row.note.clone().unwrap_or_default(),
        enabled: row.enabled,
        path: row.path.clone(),
        match_type: path_match_type(&row.match_type),
        group_key,
    })
}

/// Converts an IP group row into the same `IpAccessRule` proto message so that
/// agents can apply group-level allow/block lists alongside per-site rules.
pub(super) fn ip_group_to_proto(
    row: &ip_groups::Model,
    compact: bool,
) -> IpAccessRule {
    IpAccessRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        ip_ranges: if compact {
            Vec::new()
        } else {
            row.ip_ranges.clone()
        },
        action: ip_action::to_proto(&row.action),
        note: row.description.clone().unwrap_or_default(),
        enabled: row.enabled,
        // Group rules are fleet-wide and have no per-site path scope.
        path: String::new(),
        match_type: PathMatchType::PathMatchPrefix as i32,
        group_key: if compact {
            row.group_key.clone()
        } else {
            String::new()
        },
    }
}

/// Converts stored geo rules into the protocol representation.
pub(super) fn geo_to_proto(row: Option<&geo_rules::Model>) -> GeoConfig {
    match row {
        Some(g) => GeoConfig {
            enabled: g.enabled,
            blocked_countries: if g.mode == "block_list" {
                g.countries.clone()
            } else {
                Vec::new()
            },
            allowed_countries: if g.mode == "allow_list" {
                g.countries.clone()
            } else {
                Vec::new()
            },
            blocked_asns: g.blocked_asns.clone(),
            block_unknown: g.block_unknown,
            action: action::to_proto(&g.action),
            path: g.path.clone(),
            match_type: path_match_type(&g.match_type),
        },
        None => GeoConfig {
            enabled: false,
            blocked_countries: Vec::new(),
            allowed_countries: Vec::new(),
            blocked_asns: Vec::new(),
            block_unknown: false,
            action: action::to_proto(action::BLOCK),
            path: String::new(),
            match_type: PathMatchType::PathMatchPrefix as i32,
        },
    }
}

/// Converts stored challenge settings into the protocol representation.
pub(super) fn challenge_to_proto(
    row: Option<&challenge_settings::Model>,
) -> ChallengeConfig {
    match row {
        Some(c) => ChallengeConfig {
            enabled: c.enabled,
            under_attack_mode: c.under_attack_mode,
            url_cc: crate::api::url_cc::policy(c)
                .map(pingwaf_proto::UrlCcPolicy::for_transport),
            adaptive_cc: c.adaptive_enabled.then_some(
                pingwaf_proto::control_plane::AdaptiveCcConfig {
                    enforce_extra_signals: c.adaptive_enforce_extra_signals,
                    min_rps: c.adaptive_min_rps.clamp(1, 10_000_000) as u32,
                    latency_ms: c.adaptive_latency_ms.clamp(20, 60_000) as u32,
                    error_percent: c.adaptive_error_percent.clamp(1, 100)
                        as u32,
                },
            ),
            default_level: challenge_level::to_proto(&c.default_level),
            clearance_duration_seconds: c.clearance_duration_secs.max(0) as u32,
            exempt_paths: c.exempt_paths.clone(),
            request_threshold: c.rate_threshold.max(0) as u32,
            browser_integrity_check: c.browser_integrity_check,
            tls_fingerprint_check: c.tls_fingerprint_check,
            base_difficulty: c.base_difficulty.max(0) as u32,
            max_difficulty: c.max_difficulty.max(0) as u32,
            issue_limit_per_minute: c.issue_limit_per_min.max(0) as u32,
            verify_limit_per_minute: c.verify_limit_per_min.max(0) as u32,
        },
        None => ChallengeConfig {
            enabled: false,
            under_attack_mode: false,
            adaptive_cc: None,
            url_cc: None,
            default_level: 0,
            clearance_duration_seconds: 0,
            exempt_paths: Vec::new(),
            request_threshold: 0,
            browser_integrity_check: false,
            tls_fingerprint_check: false,
            // A site that never saved challenge settings keeps the defaults
            // every other site runs with; the agent treats 0 as "unset", but
            // stating them keeps the bundle readable.
            base_difficulty: 0,
            max_difficulty: 0,
            issue_limit_per_minute: 0,
            verify_limit_per_minute: 0,
        },
    }
}

pub(super) async fn load_bot_protection(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<bot_protection::Model>, sea_orm::DbErr> {
    bot_protection::Entity::find()
        .filter(bot_protection::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

/// Expands the IP group referenced by the bot protection row into the CIDR
/// ranges the agent should treat as verified bot networks. Only enabled rows
/// with IP verification turned on produce ranges.
pub(super) async fn load_verified_bot_ranges(
    db: &DatabaseConnection,
    row: Option<&bot_protection::Model>,
) -> Result<Vec<String>, sea_orm::DbErr> {
    let Some(gid) = row
        .filter(|row| row.ip_verification_enabled)
        .and_then(|row| row.verified_ip_group_id)
    else {
        return Ok(Vec::new());
    };
    let Some(row) = row else {
        return Ok(Vec::new());
    };
    let ranges = crate::api::ip_groups::available_to_site(row.site_id)
        .filter(ip_groups::Column::Id.eq(gid))
        .one(db)
        .await?
        .map(|group| group.ip_ranges)
        .unwrap_or_default();
    Ok(ranges)
}

/// Converts stored bot protection settings into the protocol representation.
///
/// The whitelist is stored as a JSON array of strings; malformed entries are
/// skipped so a bad edit in the control plane can never break agent config.
pub(super) fn bot_protection_to_proto(
    row: Option<&bot_protection::Model>,
    verified_bot_ranges: Vec<String>,
) -> BotProtectionConfig {
    let Some(row) = row else {
        return BotProtectionConfig {
            enabled: false,
            action: 0,
            known_bots_whitelist: Vec::new(),
            ip_verification_enabled: false,
            dns_verification_enabled: false,
            verified_bot_ranges,
            ..Default::default()
        };
    };

    let known_bots_whitelist = row
        .known_bots_whitelist
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();

    BotProtectionConfig {
        enabled: row.enabled && row.ua_analysis,
        detectors_enabled: Some(row.enabled),
        ua_analysis: Some(row.ua_analysis),
        js_detection: row.js_detection,
        tls_fingerprint: row.tls_fingerprint,
        behavioral_analysis: row.behavioral_analysis,
        blocked_tls_fingerprints: row.blocked_tls_fingerprints.clone(),
        automation_exceptions: crate::api::bot::validated_exceptions(
            row.automation_exceptions.clone(),
        )
        .unwrap_or_default(),
        action: action::to_proto(&row.action),
        known_bots_whitelist,
        ip_verification_enabled: row.ip_verification_enabled,
        dns_verification_enabled: row.dns_verification_enabled,
        verified_bot_ranges,
    }
}
