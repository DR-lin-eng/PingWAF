use super::*;

#[test]
fn unknown_waf_mode_enforces_fail_close() {
    assert_eq!(WafMode::from(0), WafMode::Off);
    assert_eq!(WafMode::from(1), WafMode::Monitor);
    assert_eq!(WafMode::from(2), WafMode::Block);
    // An unknown enum value from a newer control plane must not switch
    // the site's WAF off for the upgrade window.
    assert_eq!(WafMode::from(7), WafMode::Block);
}

#[test]
fn unknown_challenge_level_enforces_fail_close() {
    assert_eq!(ChallengeLevel::from(0), ChallengeLevel::None);
    assert_eq!(ChallengeLevel::from(3), ChallengeLevel::Interactive);
    // Degrading to None would silently stop challenging; the strongest
    // level keeps the protection.
    assert_eq!(ChallengeLevel::from(9), ChallengeLevel::Interactive);
}

#[test]
fn new_format_roundtrips() {
    let cached = CachedRules {
        server_header: None,
        upstream_pq_mode: String::new(),
        tunnels: Arc::new(Vec::new()),
        tunnel_settings: None,
        sites: [(
            "site-1".into(),
            Arc::new(SiteRules {
                site_id: "site-1".into(),
                domain: "example.com".into(),
                alternate_domains: Vec::new(),
                status: SiteStatus::Paused,
                downstream_timeout_secs: 60,
                waf_config: None,
                ip_groups: Vec::new(),
                rate_limit_rules: Vec::new(),
                ip_access_rules: Vec::new(),
                geo_config: None,
                cache_rules: Vec::new(),
                challenge_config: None,
                rewrite_rules: Vec::new(),
                error_pages: Vec::new(),
                basic_auth: None,
                oidc: None,
                observation_mode: false,
                proxy_trust: ProxyTrustConfig::default(),
                forwarded_headers: None,
                cache_settings: None,
                ssl_config: None,
                path_exceptions: Vec::new(),
                upstreams: vec![UpstreamConfig {
                    tunnel_id: String::new(),
                    name: "default".to_string(),
                    peers: Vec::new(),
                    algorithm: "LbRoundRobin".to_string(),
                    health_check: None,
                    connection_timeout_ms: 0,
                    read_timeout_ms: 0,
                    write_timeout_ms: 0,
                    pool_id: "pool-1".to_string(),
                    algo: "hash:header:x-user".to_string(),
                    sni: "origin.example.com".to_string(),
                    verify_cert: Some(false),
                    pq_mode: String::new(),
                    address_family: "auto".to_string(),
                    is_default: true,
                }],
                routes: vec![RouteConfig {
                    id: "route-1".to_string(),
                    name: "api".to_string(),
                    match_type: "exact".to_string(),
                    path: "/api".to_string(),
                    priority: Some(10),
                    enabled: true,
                    pool_id: "pool-1".to_string(),
                    ip_ranges: vec!["10.0.0.0/8".to_string()],
                    strip_prefix: true,
                    rewrite_path: "/v2".to_string(),
                    upstream_host: "origin.example.com".to_string(),
                }],
                bot_protection: None,
                response_replace: Some(ResponseReplaceConfig {
                    path: "^/api/.*".to_string(),
                    status_codes: vec![200],
                    rules: vec![ResponseReplaceRule {
                        pattern: "Google".to_string(),
                        replacement: "PingWAF".to_string(),
                        is_regex: false,
                    }],
                }),
                ai_crawl: None,
            }),
        )]
        .into_iter()
        .collect(),
        domain_index: HashMap::new(),
        failover_registry: Arc::new(HashMap::from([(
            "example.com".to_string(),
            FailoverMode::Closed,
        )])),
        global_fail_open: Some(true),
        global_cache: None,
        origin_verify_cert: Some(false),
        client_max_body_size: None,
        log_settings: None,
        updated_at: Utc::now(),
        config_hash: "abc".into(),
    };
    let json = serde_json::to_string(&cached).expect("serialize");
    let back: CachedRules = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(
        back.failover_registry.get("example.com"),
        Some(&FailoverMode::Closed)
    );
    assert_eq!(back.global_fail_open, Some(true));
    assert_eq!(back.origin_verify_cert, Some(false));
    let site = back.sites.get("site-1").expect("site present");
    assert_eq!(site.routes.len(), 1);
    assert_eq!(site.routes[0].path, "/api");
    assert_eq!(site.routes[0].ip_ranges, vec!["10.0.0.0/8"]);
    assert!(site.is_paused());
    assert_eq!(site.status, SiteStatus::Paused);
    assert_eq!(site.upstreams[0].algo, "hash:header:x-user");
    assert_eq!(site.upstreams[0].sni, "origin.example.com");
}

#[test]
fn old_cache_defaults_new_fields() {
    // A cache persisted before `status`/`ip_ranges`/mTLS extras existed.
    let old = serde_json::json!({
        "sites": {
            "site-1": {
                "site_id": "site-1",
                "domain": "example.com",
                "alternate_domains": [],
                "rate_limit_rules": [],
                "ip_access_rules": [],
                "cache_rules": [],
                "rewrite_rules": [],
                "error_pages": [],
                "upstreams": [],
                "routes": [{
                    "id": "route-1",
                    "name": "api",
                    "match_type": "prefix",
                    "path": "/api",
                    "priority": null,
                    "enabled": true,
                    "pool_id": "pool-1"
                }],
                "ssl_config": {
                    "cert_pem": "",
                    "key_pem": "",
                    "acme_enabled": false,
                    "acme_email": "",
                    "acme_challenge_type": "AcmeHttp01",
                    "acme_dns_provider": "",
                    "acme_dns_config": {},
                    "min_tls_version": "",
                    "hsts_enabled": false,
                    "hsts_max_age": 0,
                    "always_use_https": false,
                    "enabled": true,
                    "max_tls_version": "",
                    "self_signed": false,
                    "mtls_enabled": true,
                    "mtls_client_ca": "PEM",
                    "certificate_id": ""
                }
            }
        },
        "domain_index": {"example.com": "site-1"},
        "updated_at": "2026-01-01T00:00:00Z",
        "config_hash": "abc"
    });
    let cached: CachedRules =
        serde_json::from_str(&old.to_string()).expect("old format loads");
    let site = cached.sites.get("site-1").expect("site present");
    assert_eq!(site.status, SiteStatus::Active);
    assert!(!site.is_paused());
    assert!(site.routes[0].ip_ranges.is_empty());
    let ssl = site.ssl_config.as_ref().expect("ssl config");
    assert!(ssl.mtls_revoked_fingerprints.is_empty());
    assert!(ssl.mtls_organization.is_empty());
    assert!(ssl.mtls_requires_cert());
    // The cache ceiling fields default when a pre-ceiling cache loads.
    assert!(cached.global_cache.is_none());
    assert!(site.cache_settings.is_none());
}

#[test]
fn global_space_clamps_site_quotas() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    const DOMAIN: &str = "clamp-test.example.com";

    let site = |quota_mb: u32| {
        Arc::new(SiteRules {
            site_id: "site-1".into(),
            domain: DOMAIN.into(),
            alternate_domains: Vec::new(),
            status: SiteStatus::Active,
            downstream_timeout_secs: 60,
            waf_config: None,
            ip_groups: Vec::new(),
            rate_limit_rules: Vec::new(),
            ip_access_rules: Vec::new(),
            geo_config: None,
            cache_rules: vec![CacheRule {
                id: "r1".to_string(),
                name: "static".to_string(),
                match_expression: String::new(),
                edge_ttl_seconds: 300,
                browser_ttl_seconds: 60,
                disk_quota_mb: quota_mb,
                cache_eligible: true,
                cache_key_headers: Vec::new(),
                respect_origin_headers: true,
                stale_while_revalidate_seconds: 0,
                enabled: true,
            }],
            challenge_config: None,
            rewrite_rules: Vec::new(),
            error_pages: Vec::new(),
            ssl_config: None,
            path_exceptions: Vec::new(),
            upstreams: Vec::new(),
            routes: Vec::new(),
            bot_protection: None,
            basic_auth: None,
            oidc: None,
            observation_mode: false,
            proxy_trust: ProxyTrustConfig::default(),
            forwarded_headers: None,
            cache_settings: None,
            response_replace: None,
            ai_crawl: None,
        })
    };
    let store = |global_space_mb: Option<u32>, quota_mb: u32| {
        cache.inner.store(Arc::new(CachedRules {
            server_header: None,
            upstream_pq_mode: String::new(),
            tunnels: Arc::new(Vec::new()),
            tunnel_settings: None,
            sites: [(DOMAIN.into(), site(quota_mb))].into_iter().collect(),
            domain_index: HashMap::new(),
            failover_registry: Arc::new(HashMap::new()),
            global_fail_open: None,
            global_cache: global_space_mb.map(|max_space_mb| {
                Arc::new(GlobalCacheSettings {
                    max_space_mb: Some(max_space_mb),
                    ..Default::default()
                })
            }),
            origin_verify_cert: None,
            client_max_body_size: None,
            log_settings: None,
            updated_at: Utc::now(),
            config_hash: Arc::from(""),
        }));
    };

    // No budget: the site quota passes through untouched.
    store(None, 2048);
    cache.apply_cache_quotas();
    assert_eq!(quota::configured_quota_mb(DOMAIN), Some(2048));

    // A budget caps an explicit site quota.
    store(Some(1024), 2048);
    cache.apply_cache_quotas();
    assert_eq!(quota::configured_quota_mb(DOMAIN), Some(1024));

    // An unlimited site is capped at the budget.
    store(Some(1024), 0);
    cache.apply_cache_quotas();
    assert_eq!(quota::configured_quota_mb(DOMAIN), Some(1024));

    // No budget at all leaves unlimited as unlimited — parking 0 clears
    // the parked ceiling entirely (`configured_quota_mb` answers None).
    store(None, 0);
    cache.apply_cache_quotas();
    assert_eq!(quota::configured_quota_mb(DOMAIN), None);
}

/// Compact bundles carry the group ranges once in `SiteConfig.ip_groups`
/// and reference them by key from the site and its access rules.
#[test]
fn compact_bundle_resolves_top_level_ip_groups() {
    let mut groups = HashMap::new();
    groups.insert("shield".to_string(), vec!["10.0.0.0/8".to_string()]);
    let bundle = proto::RuleBundle {
        ip_group_keys: vec!["shield".to_string()],
        ip_access_rules: vec![proto::IpAccessRule {
            id: "rule".to_string(),
            name: "rule".to_string(),
            group_key: "shield".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let rules = RuleCache::convert_bundle(&bundle, &groups);
    assert_eq!(rules.ip_groups.len(), 1);
    assert_eq!(rules.ip_groups[0].group_key, "shield");
    assert_eq!(rules.ip_groups[0].ip_ranges, vec!["10.0.0.0/8".to_string()]);
    assert_eq!(
        rules.ip_access_rules[0].ip_ranges,
        vec!["10.0.0.0/8".to_string()]
    );
}

/// Legacy bundles keep their per-site ranges and are unaffected by the
/// (empty) top-level map.
#[test]
fn legacy_bundle_keeps_per_site_ip_groups() {
    let bundle = proto::RuleBundle {
        ip_groups: vec![proto::IpGroupSnapshot {
            group_key: "old".to_string(),
            ip_ranges: vec!["10.1.0.0/16".to_string()],
        }],
        ..Default::default()
    };
    let rules = RuleCache::convert_bundle(&bundle, &HashMap::new());
    assert_eq!(
        rules.ip_groups[0].ip_ranges,
        vec!["10.1.0.0/16".to_string()]
    );
}

#[test]
fn proto_conversion_carries_status_and_new_fields() {
    let site = proto::Site {
        id: "site-1".to_string(),
        name: "Example".to_string(),
        domain: "example.com".to_string(),
        alternate_domains: Vec::new(),
        status: 1, // SITE_STATUS_PAUSED
        rules: Some(proto::RuleBundle {
            ssl: Some(proto::SslConfig {
                mtls_enabled: true,
                mtls_revoked_fingerprints: vec!["AB".to_string()],
                mtls_organization: "acme".to_string(),
                mtls_require_client_cert: true,
                ..Default::default()
            }),
            routes: vec![proto::RouteConfig {
                ip_ranges: vec!["10.0.0.0/8".to_string()],
                ..Default::default()
            }],
            ..Default::default()
        }),
        trust_proxy_headers: false,
        trusted_header: String::new(),
        trust_last_hop: false,
        trusted_proxy_ranges: Vec::new(),
        downstream_timeout_secs: 60,
        forwarded_headers: 0,
    };
    assert_eq!(SiteStatus::from_proto(site.status), SiteStatus::Paused);
    let rules = RuleCache::convert_bundle(
        site.rules.as_ref().expect("bundle"),
        &HashMap::new(),
    );
    let ssl = rules.ssl_config.as_ref().expect("ssl config");
    assert_eq!(ssl.mtls_revoked_fingerprints, vec!["ab".to_string()]);
    assert_eq!(ssl.mtls_organization, "acme");
    assert!(ssl.mtls_requires_cert());
    assert_eq!(rules.routes[0].ip_ranges, vec!["10.0.0.0/8"]);
    assert_eq!(site_status_str(0), site_status::ACTIVE);
    assert_eq!(site_status_str(2), site_status::PENDING);
    assert_eq!(site_status_str(7), site_status::ACTIVE);
}

#[test]
fn optional_mtls_does_not_require_a_client_certificate() {
    let site = proto::Site {
        id: "site-1".to_string(),
        name: "Example".to_string(),
        domain: "example.com".to_string(),
        alternate_domains: Vec::new(),
        status: 0,
        rules: Some(proto::RuleBundle {
            ssl: Some(proto::SslConfig {
                mtls_enabled: true,
                mtls_client_ca: "PEM".to_string(),
                mtls_require_client_cert: false,
                ..Default::default()
            }),
            ..Default::default()
        }),
        trust_proxy_headers: false,
        trusted_header: String::new(),
        trust_last_hop: false,
        trusted_proxy_ranges: Vec::new(),
        downstream_timeout_secs: 60,
        forwarded_headers: 0,
    };
    let rules = RuleCache::convert_bundle(
        site.rules.as_ref().expect("bundle"),
        &HashMap::new(),
    );
    let ssl = rules.ssl_config.as_ref().expect("ssl config");
    assert!(ssl.mtls_enabled);
    assert!(!ssl.mtls_requires_cert());
}

#[test]
fn proto_algo_supersedes_legacy_algorithm() {
    let mut u = proto::UpstreamConfig {
        algorithm: 1, // LB_CONSISTENT_HASH
        ..Default::default()
    };
    let converted = RuleCache::convert_upstream_config(&u);
    assert_eq!(converted.algo, "lbconsistenthash");

    u.algo = "hash:cookie:session".to_string();
    let converted = RuleCache::convert_upstream_config(&u);
    assert_eq!(converted.algo, "hash:cookie:session");
}

/// The address family survives the wire, and both an older control plane
/// (empty field) and a cache written before the field existed land on
/// `auto` rather than on an unparsable empty string.
#[test]
fn proto_address_family_defaults_to_auto() {
    let mut u = proto::UpstreamConfig::default();
    assert_eq!(
        "auto",
        RuleCache::convert_upstream_config(&u).address_family
    );

    u.address_family = "ipv6".to_string();
    assert_eq!(
        "ipv6",
        RuleCache::convert_upstream_config(&u).address_family
    );
}

/// A pool cached before `address_family` existed must still load, and
/// must come back as `auto` - the family that fixed the IPv6 503.
#[test]
fn cached_upstream_without_address_family_is_auto() {
    let json = r#"{
        "name": "default",
        "peers": [],
        "algorithm": "LbRoundRobin",
        "health_check": null,
        "connection_timeout_ms": 0,
        "read_timeout_ms": 0,
        "write_timeout_ms": 0
    }"#;
    let upstream: UpstreamConfig =
        serde_json::from_str(json).expect("an old cache entry must load");
    assert_eq!("auto", upstream.address_family);
}
