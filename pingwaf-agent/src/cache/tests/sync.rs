use super::*;

#[test]
fn full_sync_interns_site_and_domain_identifiers() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "site".to_string(),
                domain: "example.com".to_string(),
                alternate_domains: vec!["alt.example.com".to_string()],
                status: 0,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash".to_string(),
                    ..Default::default()
                }),
                trust_proxy_headers: false,
                trusted_header: String::new(),
                trust_last_hop: false,
                trusted_proxy_ranges: Vec::new(),
                downstream_timeout_secs: 0,
                forwarded_headers: 0,
            }],
            config_hash: "hash".to_string(),
            ..Default::default()
        })
        .unwrap();

    let rules = cache.inner.load();
    let site = rules.sites.get("site-1").expect("site");
    let key = rules.sites.keys().next().expect("site key");
    assert!(Arc::ptr_eq(key, &site.site_id));
    let index = rules.domain_index.get("example.com").expect("domain index");
    assert!(Arc::ptr_eq(index, &site.site_id));
    let (domain_key, _) = rules
        .domain_index
        .iter()
        .find(|(domain, id)| {
            domain.as_ref() == "example.com" && id.as_ref() == "site-1"
        })
        .expect("domain entry");
    assert!(Arc::ptr_eq(domain_key, &site.domain));
    assert_eq!(site.status, SiteStatus::Active);
}

#[test]
fn the_registration_site_config_carries_the_tunnel_policy() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    // The agent's first contact is `GetSiteConfig`, not a per-site bundle:
    // if that path dropped `tunnels`, a fresh edge would refuse every
    // connector with `Unauthenticated` and never recover on its own.
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "site-1".to_string(),
                domain: "a.example.com".to_string(),
                status: 0,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    tunnels: vec![proto::TunnelConfig {
                        tunnel_id: "tunnel-1".to_string(),
                        name: "branch".to_string(),
                        session_public_key: "ab".repeat(32),
                        enabled: true,
                        targets: vec!["10.0.0.5:8080".to_string()],
                    }],
                    tunnel_settings: Some(proto::TunnelSettings {
                        max_streams: 64,
                        idle_timeout_secs: 60,
                        heartbeat_secs: 15,
                        session_token_ttl_secs: 600,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();

    let cached = cache.all_sites();
    assert_eq!(cached.tunnels.len(), 1);
    assert_eq!(cached.tunnels[0].tunnel_id, "tunnel-1");
    assert!(cached.tunnels[0].enabled);
    assert_eq!(cached.tunnels[0].targets, vec!["10.0.0.5:8080".to_string()]);
    let settings = cached.tunnel_settings.expect("settings");
    assert_eq!(settings.max_streams, 64);
    assert_eq!(settings.heartbeat_secs, 15);
}

#[test]
fn update_from_site_config_removes_deleted_sites() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    let site = |id: &str, domain: &str| proto::Site {
        id: id.to_string(),
        name: id.to_string(),
        domain: domain.to_string(),
        alternate_domains: Vec::new(),
        status: 0,
        rules: Some(proto::RuleBundle {
            site_id: id.to_string(),
            config_hash: "hash".to_string(),
            ..Default::default()
        }),
        trust_proxy_headers: false,
        trusted_header: String::new(),
        trust_last_hop: false,
        trusted_proxy_ranges: Vec::new(),
        // Old control planes omit the field; prost decodes it as 0 and
        // the agent must resolve that to 60 rather than 0/1.
        downstream_timeout_secs: 0,
        forwarded_headers: 0,
    };
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            sites: vec![
                site("site-1", "a.example.com"),
                site("site-2", "b.example.com"),
            ],
            ..Default::default()
        })
        .unwrap();
    assert!(cache.get_site_rules_by_id("site-2").is_some());
    cache.block_ip("site-2", "203.0.113.1", None, "waf: stale");

    // A sync without site-2 drops the site, its domain index entries
    // and its dynamic blocks — it must not keep serving from stale
    // cached rules.
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            sites: vec![site("site-1", "a.example.com")],
            ..Default::default()
        })
        .unwrap();
    assert!(cache.get_site_rules_by_id("site-2").is_none());
    assert!(cache.get_site_rules("b.example.com").is_none());
    assert_eq!(cache.blocked_reason("site-2", "203.0.113.1"), None);
    // The surviving site is untouched, and a missing proto field still
    // resolves to the 60-second default.
    assert!(cache.get_site_rules_by_id("site-1").is_some());
    assert_eq!(
        cache
            .get_site_rules_by_id("site-1")
            .unwrap()
            .downstream_timeout_secs,
        60
    );

    // A payload listing no site is authoritative too: it is what the
    // control plane sends once the agent's last site is deleted.
    let hash_before = cache.config_hash();
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            config_hash: "empty".to_string(),
            ..Default::default()
        })
        .unwrap();
    assert!(cache.get_site_rules_by_id("site-1").is_none());
    assert!(cache.get_site_rules("a.example.com").is_none());
    assert!(cache.all_sites().sites.is_empty());
    // The data plane reloads on a hash change, so the hash must move.
    assert_ne!(cache.config_hash(), hash_before);
}

#[test]
fn incremental_bundle_preserves_site_identity_and_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "example".to_string(),
                domain: "example.com".to_string(),
                alternate_domains: vec!["www.example.com".into()],
                status: 1,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    ..Default::default()
                }),
                trust_proxy_headers: true,
                trusted_header: "x-real-ip".into(),
                trust_last_hop: false,
                trusted_proxy_ranges: vec!["192.0.2.1/32".into()],
                downstream_timeout_secs: 180,
                forwarded_headers: 2,
            }],
            ..Default::default()
        })
        .unwrap();
    cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-2".to_string(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        cache
            .get_site_rules_by_id("site-1")
            .unwrap()
            .downstream_timeout_secs,
        180,
        "a rule-only sync must not reset the site-level timeout"
    );
    let rules = cache.get_site_rules("www.example.com").unwrap();
    assert!(rules.is_paused());
    assert!(rules.proxy_trust.enabled);
    assert_eq!(rules.proxy_trust.header, "x-real-ip");
    assert_eq!(rules.proxy_trust.trusted_ranges, ["192.0.2.1/32"]);
    assert!(matches!(
        rules.forwarded_headers,
        Some(ForwardedHeadersMode::Replace)
    ));
    assert!(Arc::ptr_eq(
        &rules,
        &cache.get_site_rules("example.com").unwrap()
    ));
    assert!(cache.get_site_rules("").is_none());
}

#[test]
fn body_limit_rides_the_bundle_and_is_sticky() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    cache
        .update_from_site_config(&proto::SiteConfig {
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                domain: "example.com".to_string(),
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    client_max_body_size: Some(8_000_000),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cache.all_sites().client_max_body_size, Some(8_000_000));

    // An incremental bundle replaces the value, including 0 = unlimited.
    cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-2".to_string(),
            client_max_body_size: Some(0),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cache.all_sites().client_max_body_size, Some(0));

    // A bundle without the field keeps the last value (old server).
    cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-3".to_string(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cache.all_sites().client_max_body_size, Some(0));
}

#[test]
fn rule_snapshot_flush_covers_debounced_updates() {
    // A full sync pushes one bundle per site. Persisting each bundle
    // rewrites the whole snapshot, so the update path is debounced; the
    // background flush (and shutdown) must still write the final state.
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    let site = |id: &str, domain: &str| proto::Site {
        id: id.to_string(),
        domain: domain.to_string(),
        rules: Some(proto::RuleBundle {
            site_id: id.to_string(),
            config_hash: "hash-1".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            sites: vec![site("site-a", "a.example.com")],
            ..Default::default()
        })
        .unwrap();
    // A second update inside the debounce window only marks the cache
    // dirty.
    cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-b".to_string(),
            config_hash: "hash-2".to_string(),
            ..Default::default()
        })
        .unwrap();
    cache.flush_rule_cache_if_dirty();
    let bytes = std::fs::read(dir.path().join("sites.json")).unwrap();
    let rules: CachedRules = serde_json::from_slice(&bytes).unwrap();
    assert!(rules.sites.contains_key("site-a"), "first site missing");
    assert!(
        rules.sites.contains_key("site-b"),
        "debounced update missing after flush"
    );
    // The snapshot is compact JSON: the whitespace of the old
    // `to_string_pretty` cost ~25% of every write and backup roll.
    assert!(!bytes.contains(&b'\n'), "sites.json should be compact");
}

#[test]
fn wildcard_sites_resolve_subdomains_via_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    let policies = vec![
        proto::SitePolicy {
            domain: "*.example.com".to_string(),
            alternate_domains: Vec::new(),
            mode: proto::FailoverMode::FailoverClosed as i32,
        },
        proto::SitePolicy {
            domain: "app.example.com".to_string(),
            alternate_domains: Vec::new(),
            mode: proto::FailoverMode::FailoverOpen as i32,
        },
    ];
    let site = |id: &str, domain: &str| proto::Site {
        id: id.to_string(),
        name: id.to_string(),
        domain: domain.to_string(),
        alternate_domains: Vec::new(),
        status: 0,
        rules: Some(proto::RuleBundle {
            site_id: id.to_string(),
            config_hash: "hash".to_string(),
            site_policies: policies.clone(),
            ..Default::default()
        }),
        trust_proxy_headers: false,
        trusted_header: String::new(),
        trust_last_hop: false,
        trusted_proxy_ranges: Vec::new(),
        downstream_timeout_secs: 60,
        forwarded_headers: 0,
    };
    cache
        .update_from_site_config(&proto::SiteConfig {
            server_header: None,
            sites: vec![
                site("site-exact", "app.example.com"),
                site("site-wild", "*.example.com"),
                site("site-deep", "*.a.example.com"),
            ],
            ..Default::default()
        })
        .unwrap();

    let id_of =
        |domain: &str| cache.get_site_rules(domain).map(|r| r.site_id.clone());

    // An exact site always wins over any wildcard.
    assert_eq!(id_of("app.example.com").as_deref(), Some("site-exact"));
    // Direct subdomains fall back to the wildcard site — before this
    // fix a wildcard site lost its WAF rules, cache policy, challenge
    // and error pages entirely.
    assert_eq!(id_of("foo.example.com").as_deref(), Some("site-wild"));
    // The most specific wildcard wins for deeper names.
    assert_eq!(id_of("a.example.com").as_deref(), Some("site-wild"));
    assert_eq!(id_of("www.a.example.com").as_deref(), Some("site-deep"));
    // The apex itself is not covered by a wildcard — the same
    // semantics as `HostSelector::Suffix` in the routing layer.
    assert!(cache.get_site_rules("example.com").is_none());

    // The failover registry follows the same fallback, so a wildcard
    // site's disconnected policy actually applies to its subdomains.
    assert_eq!(
        cache.failover_for_domain("app.example.com"),
        Some(FailoverMode::Open)
    );
    assert_eq!(
        cache.failover_for_domain("foo.example.com"),
        Some(FailoverMode::Closed)
    );
    assert_eq!(cache.failover_for_domain("example.com"), None);
}
