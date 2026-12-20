use super::*;

#[test]
fn forwarded_headers_proto_maps_three_modes() {
    assert_eq!(forwarded_headers_proto("append"), 1);
    assert_eq!(forwarded_headers_proto("replace"), 2);
    assert_eq!(forwarded_headers_proto("off"), 3);
    // Rows that predate the column keep the agent's legacy default.
    assert_eq!(forwarded_headers_proto(""), 0);
    assert_eq!(forwarded_headers_proto("unknown"), 0);
}

/// The per-site compression switch must travel in the site cache
/// settings, including when it is the only non-default field: otherwise
/// the bundle would omit the settings and the edge would never see it.
#[test]
fn response_compression_reaches_the_site_cache_settings() {
    let timestamp = Utc::now();
    let mut site = crate::models::site::Model {
        id: Uuid::nil(),
        user_id: Uuid::nil(),
        name: "site".to_string(),
        domain: "example.com".to_string(),
        alternate_domains: Vec::new(),
        target_tags: Vec::new(),
        status: "active".to_string(),
        plan: "free".to_string(),
        cache_quota_mb: 1024,
        cache_max_file_size_mb: None,
        cache_type_limits_mb: None,
        cache_type_policy: None,
        image_optimization: None,
        response_compression_enabled: false,
        trust_proxy_headers: false,
        trusted_header: crate::models::trusted_header::DEFAULT.to_string(),
        trust_last_hop: true,
        failover_policy: "inherit".to_string(),
        trusted_proxy_ranges: Vec::new(),
        forwarded_headers: "append".to_string(),
        trusted_proxy_group_ids: Vec::new(),
        origin_verify_cert: None,
        downstream_timeout_secs: 60,
        response_replace: None,
        created_at: timestamp,
        updated_at: timestamp,
    };
    // Every cache field at its default: the bundle stays absent, so an
    // older agent sees exactly what it saw before the field existed.
    assert!(site_cache_settings_to_proto(&site).is_none());

    site.response_compression_enabled = true;
    let proto = site_cache_settings_to_proto(&site).expect("settings");
    assert!(proto.response_compression_enabled);
}

#[test]
fn the_image_policy_reaches_the_bundle() {
    // Never configured: the field is absent, an old agent is unaffected.
    assert!(image_optimization_to_proto(None).is_none());
    // Unparsable (a hand-edited row): dropped, not fatal.
    assert!(image_optimization_to_proto(Some(
        &serde_json::json!({"enabled": "yes"})
    ))
    .is_none());
    // Configured: every knob travels.
    let value = serde_json::json!({
        "enabled": true,
        "formats": ["avif", "webp"],
        "png_quality": 91,
        "jpeg_quality": 82,
        "avif_quality": 73,
        "avif_speed": 5
    });
    let proto = image_optimization_to_proto(Some(&value)).expect("policy");
    assert!(proto.enabled);
    assert_eq!(proto.formats, vec!["avif".to_string(), "webp".to_string()]);
    assert_eq!(proto.png_quality, 91);
    assert_eq!(proto.jpeg_quality, 82);
    assert_eq!(proto.avif_quality, 73);
    assert_eq!(proto.avif_speed, 5);
    // A disabled policy is still sent: "configured off" differs from
    // "never configured" only in the console, and the data plane ignores
    // it either way.
    let off = image_optimization_to_proto(Some(&serde_json::json!({
        "enabled": false
    })))
    .expect("disabled policy");
    assert!(!off.enabled);
}

#[test]
fn timestamps_roundtrip() {
    let value = Utc::now();
    let ts = to_timestamp(value).expect("timestamp");
    let back = from_timestamp(Some(&ts));
    assert_eq!(back.timestamp(), value.timestamp());
    assert!(from_timestamp(None) <= Utc::now());
}

#[test]
fn status_mappings_match_the_proto() {
    assert_eq!(site_status_proto(site_status::ACTIVE), 0);
    assert_eq!(site_status_proto(site_status::PAUSED), 1);
    assert_eq!(site_status_proto(site_status::PENDING), 2);
    assert_eq!(acme_challenge_proto(Some(acme_challenge::DNS_01)), 1);
    assert_eq!(acme_challenge_proto(Some(acme_challenge::HTTP_01)), 0);
    assert_eq!(acme_challenge_proto(None), 0);
}

/// Issue #133: a 109k-CIDR global group, duplicated per site and again in
/// the site's IP access rules, pushed the bundle past tonic's 4 MiB
/// default and the agent could never sync. The limits and the compact
/// bundle both have to keep this below `MAX_GRPC_MESSAGE_SIZE`.
#[test]
fn a_large_ip_group_exceeds_the_old_grpc_limit() {
    let ranges: Vec<String> = (0..109_205)
        .map(|i| format!("10.{}.{}.0/24", (i / 65_536) % 256, (i / 256) % 256))
        .collect();
    let bundle = RuleBundle {
        ip_groups: vec![IpGroupSnapshot {
            group_key: "shield".to_string(),
            ip_ranges: ranges.clone(),
        }],
        ip_access_rules: vec![IpAccessRule {
            id: "shield".to_string(),
            name: "IP Shield Blacklist".to_string(),
            ip_ranges: ranges,
            ..Default::default()
        }],
        ..Default::default()
    };
    let config = SiteConfig {
        sites: (0..3)
            .map(|i| Site {
                id: format!("site-{i}"),
                name: format!("site-{i}"),
                domain: format!("s{i}.example.com"),
                rules: Some(bundle.clone()),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let encoded = config.encoded_len();
    assert!(
        encoded > 4 * 1024 * 1024,
        "the regression needs a bundle over the old 4 MiB default, got {encoded}"
    );
    assert!(encoded < pingwaf_proto::MAX_GRPC_MESSAGE_SIZE);
}

/// Compact bundles reference the group by key and send its ranges once
/// in `SiteConfig.ip_groups`; the legacy form embeds them per site.
#[test]
fn compact_ip_groups_carry_the_key_not_the_ranges() {
    let group =
        ip_group_model(Uuid::new_v4(), &["10.0.0.0/8", "192.168.0.0/16"]);
    let legacy = ip_group_to_proto(&group, false);
    assert_eq!(legacy.ip_ranges, group.ip_ranges);
    assert!(legacy.group_key.is_empty());

    let compact = ip_group_to_proto(&group, true);
    assert!(compact.ip_ranges.is_empty());
    assert_eq!(compact.group_key, group.group_key);
}

/// The compact form sends a 109k-CIDR group once for the whole bundle
/// instead of once per site (and again in each site's access rules).
#[test]
fn a_compact_bundle_keeps_one_copy_of_a_large_group() {
    let ranges: Vec<String> = (0..109_205)
        .map(|i| format!("10.{}.{}.0/24", (i / 65_536) % 256, (i / 256) % 256))
        .collect();
    let sites: Vec<Site> = (0..3)
        .map(|i| Site {
            id: format!("site-{i}"),
            name: format!("site-{i}"),
            domain: format!("s{i}.example.com"),
            rules: Some(RuleBundle {
                ip_group_keys: vec!["shield".to_string()],
                ip_access_rules: vec![IpAccessRule {
                    id: "shield".to_string(),
                    name: "IP Shield Blacklist".to_string(),
                    group_key: "shield".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
        .collect();
    let config = SiteConfig {
        sites,
        ip_groups: vec![IpGroupSnapshot {
            group_key: "shield".to_string(),
            ip_ranges: ranges,
        }],
        ..Default::default()
    };
    let encoded = config.encoded_len();
    assert!(
        encoded < 2 * 1024 * 1024,
        "compact bundle must carry the group once, got {encoded}"
    );
}

#[test]
fn fingerprints_are_stable_and_order_sensitive() {
    let bundle = RuleBundle {
        site_id: Uuid::nil().to_string(),
        ..Default::default()
    };
    assert_eq!(fingerprint(&bundle), fingerprint(&bundle));
    assert_eq!(fingerprint(&bundle).len(), 16);

    let mut other = bundle.clone();
    other.site_id = Uuid::new_v4().to_string();
    assert_ne!(fingerprint(&bundle), fingerprint(&other));
}

#[test]
fn failover_fields_change_the_fingerprint() {
    let bundle = RuleBundle {
        site_id: Uuid::nil().to_string(),
        ..Default::default()
    };

    // A site switching its policy must re-push its bundle.
    let mut per_site = bundle.clone();
    per_site.site_policies = vec![SitePolicy {
        domain: "shop.example.com".to_string(),
        alternate_domains: vec!["m.shop.example.com".to_string()],
        mode: failover_mode_of("closed") as i32,
    }];
    assert_ne!(fingerprint(&bundle), fingerprint(&per_site));
    // INHERIT degrades to the same encoding as the field's absence, so a
    // no-op edit does not manufacture a spurious hash change.
    let mut inherit = bundle.clone();
    inherit.site_policies = vec![SitePolicy {
        domain: "shop.example.com".to_string(),
        alternate_domains: Vec::new(),
        mode: failover_mode_of("inherit") as i32,
    }];
    assert_ne!(fingerprint(&bundle), fingerprint(&inherit));

    // The global default is `optional`: set is encoded, unset is not.
    let mut default_open = bundle.clone();
    default_open.default_fail_open = Some(false);
    assert_ne!(fingerprint(&bundle), fingerprint(&default_open));
}

#[test]
fn unknown_failover_policies_degrade_to_inherit() {
    assert_eq!(failover_mode_of("open"), FailoverMode::FailoverOpen);
    assert_eq!(failover_mode_of("closed"), FailoverMode::FailoverClosed);
    for policy in ["inherit", "", "bogus"] {
        assert_eq!(failover_mode_of(policy), FailoverMode::FailoverInherit);
    }
}

#[test]
fn json_objects_become_string_maps() {
    let value = serde_json::json!({ "token": "abc", "retries": 3 });
    let map = json_to_string_map(&Some(value));
    assert_eq!(map.get("token").map(String::as_str), Some("abc"));
    assert_eq!(map.get("retries").map(String::as_str), Some("3"));
    assert!(json_to_string_map(&None).is_empty());
}

fn bot_row(enabled: bool, ua_analysis: bool) -> bot_protection::Model {
    bot_protection::Model {
        id: Uuid::new_v4(),
        site_id: Uuid::nil(),
        enabled,
        ua_analysis,
        js_detection: true,
        automation_exceptions: serde_json::json!([]),
        blocked_tls_fingerprints: Vec::new(),
        tls_fingerprint: false,
        behavioral_analysis: false,
        action: "challenge".to_string(),
        known_bots_whitelist: serde_json::json!(["Googlebot", 1, "bingbot"]),
        verified_ip_group_id: None,
        ip_verification_enabled: false,
        dns_verification_enabled: false,
        updated_at: Utc::now(),
    }
}

#[test]
fn bot_protection_proto_skips_malformed_whitelist_entries() {
    let row = bot_row(true, true);
    let proto = bot_protection_to_proto(Some(&row), Vec::new());
    assert!(proto.enabled);
    assert_eq!(proto.action, action::to_proto("challenge"));
    assert_eq!(
        proto.known_bots_whitelist,
        vec!["Googlebot".to_string(), "bingbot".to_string()]
    );

    // Other detectors stay enabled independently of UA analysis.
    let row = bot_row(true, false);
    let proto = bot_protection_to_proto(Some(&row), Vec::new());
    assert!(!proto.enabled, "legacy agents must not run UA checks");
    assert_eq!(proto.detectors_enabled, Some(true));
    assert!(proto.js_detection);
    assert_eq!(proto.ua_analysis, Some(false));

    // No row yet: disabled defaults.
    let proto = bot_protection_to_proto(None, Vec::new());
    assert!(!proto.enabled);
    assert!(proto.known_bots_whitelist.is_empty());
}

#[test]
fn bot_protection_proto_carries_verification_flags() {
    let mut row = bot_row(true, true);
    row.ip_verification_enabled = true;
    row.dns_verification_enabled = true;
    let proto =
        bot_protection_to_proto(Some(&row), vec!["192.168.0.0/16".to_string()]);
    assert!(proto.ip_verification_enabled);
    assert!(proto.dns_verification_enabled);
    assert_eq!(
        proto.verified_bot_ranges,
        vec!["192.168.0.0/16".to_string()]
    );
}
