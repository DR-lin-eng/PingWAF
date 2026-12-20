use super::*;

/// Wildcard sites let scanner-invented hosts cache per-host contexts;
/// the host-cache sweep must drop entries idle beyond the TTL instead of
/// letting them accumulate forever.
#[tokio::test]
async fn site_contexts_are_ttl_pruned() {
    let (_guard, agent, _dir) = install_test_agent().await;
    // Give the site a wildcard domain: any subdomain resolves, so any
    // Host header a scanner invents caches a full compiled context.
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            ip_groups: Vec::new(),
            upstream_pq_mode: String::new(),
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "example".to_string(),
                domain: "*.example.com".to_string(),
                alternate_domains: Vec::new(),
                status: 0,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    waf: Some(proto::WafConfig {
                        enabled: true,
                        mode: 2, // block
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
            }],
            config_hash: "hash-1".to_string(),
            updated_at: None,
        })
        .unwrap();
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // First resolve caches the scanner host (the sweep gate arms here).
    plugin.resolve_site("scanner.example.com");
    assert!(plugin.site_contexts.contains_key("scanner.example.com"));

    // Age the entry beyond the TTL and re-arm the sweep gate.
    plugin
        .site_contexts
        .get_mut("scanner.example.com")
        .unwrap()
        .last_used = std::sync::atomic::AtomicU64::new(0);
    plugin.context_sweep.reset();

    // The next resolve prunes the idle entry and rebuilds it fresh.
    plugin.resolve_site("scanner.example.com");
    let cached = plugin.site_contexts.get("scanner.example.com").unwrap();
    assert!(
        cached.last_used.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "idle context must be pruned and re-stamped on the next resolve"
    );
}
