use super::*;

#[test]
fn pools_and_routes_build_separate_locations() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool(
        "pool-a",
        vec![
            peer("10.0.0.1:8080"),
            UpstreamPeer {
                address: "10.0.0.2:8080".to_string(),
                weight: 3,
                tls: false,
            },
        ],
    );
    default_pool.is_default = true;
    let second_pool = pool("pool-b", vec![peer("10.0.0.3:9090")]);
    // Empty pools are skipped entirely.
    site.upstreams =
        vec![default_pool, second_pool, pool("pool-empty", vec![])];

    let mut r1 = route("r1", "prefix", "/api", "pool-b");
    r1.priority = Some(100);
    let r2 = route("r2", "exact", "/healthz", "pool-a");
    let r3 = route("r3", "regex", r"^/static/.*", "pool-b");
    let mut disabled = route("r4", "prefix", "/gone", "pool-b");
    disabled.enabled = false;
    // Route referencing the skipped empty pool falls back to the
    // site's default pool instead of disappearing.
    let orphan = route("r5", "prefix", "/orphan", "pool-empty");
    site.routes = vec![r1, r2, r3, disabled, orphan];

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    assert_eq!(config.upstreams.len(), 2);
    let default_upstream =
        config.upstreams.get("pool-a").expect("pool-a upstream");
    assert!(
        default_upstream
            .addrs
            .contains(&"10.0.0.2:8080 3".to_string())
    );

    let fallback = config
        .locations
        .get("site1_loc")
        .expect("default pool fallback location");
    assert_eq!(fallback.upstream.as_deref(), Some("pool-a"));
    assert_eq!(fallback.path.as_deref(), Some("/"));
    assert_eq!(fallback.weight, Some(0));

    let api = config
        .locations
        .get("site1_route_r1")
        .expect("prefix route location");
    assert_eq!(api.path.as_deref(), Some("/api"));
    assert_eq!(api.upstream.as_deref(), Some("pool-b"));
    assert_eq!(api.weight, Some(100));

    let healthz = config
        .locations
        .get("site1_route_r2")
        .expect("exact route location");
    assert_eq!(healthz.path.as_deref(), Some("=/healthz"));
    assert_eq!(healthz.upstream.as_deref(), Some("pool-a"));
    assert_eq!(healthz.weight, None);

    let static_route = config
        .locations
        .get("site1_route_r3")
        .expect("regex route location");
    assert_eq!(static_route.path.as_deref(), Some("~^/static/.*"));

    assert!(!config.locations.contains_key("site1_route_r4"));
    let orphan = config
        .locations
        .get("site1_route_r5")
        .expect("orphan route falls back to the default pool");
    assert_eq!(orphan.upstream.as_deref(), Some("pool-a"));
}

/// The route's path-rewrite knobs reach the location the data plane
/// builds. An empty `rewrite_path` on the wire means "no replacement", so
/// it must not become `Some("")` in the generated config.
#[test]
fn route_path_rewrite_reaches_the_location_config() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("pool-a", vec![peer("10.0.0.1:8080")])];

    let mut strip = route("r1", "prefix", "/api", "pool-a");
    strip.strip_prefix = true;
    let mut replace = route("r2", "exact", "/legacy", "pool-a");
    replace.rewrite_path = "  /v2  ".to_string();
    let plain = route("r3", "prefix", "/static", "pool-a");
    let blank = route("r4", "prefix", "/blank", "pool-a");
    site.routes = vec![strip, replace, plain, blank];

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let loc = config
        .locations
        .get("site1_route_r1")
        .expect("strip route location");
    assert_eq!(loc.strip_prefix, Some(true));
    assert_eq!(loc.rewrite_path, None);

    let loc = config
        .locations
        .get("site1_route_r2")
        .expect("replace route location");
    // Only `rewrite_path` is set: stripping stays unset, not `Some(false)`,
    // so a config that never opted in keeps the historical behaviour.
    assert_eq!(loc.strip_prefix, None);
    assert_eq!(loc.rewrite_path.as_deref(), Some("/v2"));

    for name in ["site1_route_r3", "site1_route_r4"] {
        let loc = config.locations.get(name).expect("plain route location");
        assert_eq!(loc.strip_prefix, None, "{name} must not strip");
        assert_eq!(loc.rewrite_path, None, "{name} must not replace");
    }
}

/// D-5: the route's `Host` override reaches the generated location as
/// `upstream_host`. An unset value stays `None`, i.e. the client's Host is
/// forwarded — the behaviour every existing route relies on.
#[test]
fn route_upstream_host_reaches_the_location_config() {
    let mut site = site_rules("site1", "mirror.example.com");
    site.upstreams = vec![pool("pool-a", vec![peer("172.17.53.244:5000")])];

    let mut mirror = route("r1", "prefix", "/google", "pool-a");
    mirror.upstream_host = "  www.google.com  ".to_string();
    let plain = route("r2", "prefix", "/api", "pool-a");
    site.routes = vec![mirror, plain];

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let loc = config
        .locations
        .get("site1_route_r1")
        .expect("mirror route location");
    // Trimmed, so a padded value still builds a valid HeaderValue.
    assert_eq!(loc.upstream_host.as_deref(), Some("www.google.com"));

    let loc = config
        .locations
        .get("site1_route_r2")
        .expect("plain route location");
    assert_eq!(loc.upstream_host, None, "unset keeps the client's Host");
}

/// `site_hosts` (the OutsideSite warning's allow-list) is only injected
/// where the location still serves this site's own origin: normal route
/// locations and the `/` fallback get the site's names, while a mirror
/// route (`upstream_host` set) points at a foreign vhost and must carry
/// an empty set — otherwise every mirrored request would warn.
#[test]
fn site_hosts_are_injected_only_for_own_origin_locations() {
    let mut site = site_rules("site1", "mirror.example.com");
    site.alternate_domains = vec!["  www.Mirror.Example.COM  ".into()];
    let mut default_pool = pool("pool-a", vec![peer("172.17.53.244:5000")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];

    let mut mirror = route("r1", "prefix", "/google", "pool-a");
    mirror.upstream_host = "www.google.com".to_string();
    let plain = route("r2", "prefix", "/api", "pool-a");
    site.routes = vec![mirror, plain];

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let expected: Vec<String> = vec![
        "mirror.example.com".to_string(),
        "www.mirror.example.com".to_string(),
    ];

    // Normal route location: the site's own host list.
    let loc = config
        .locations
        .get("site1_route_r2")
        .expect("plain route location");
    assert_eq!(loc.site_hosts.as_deref(), Some(&expected[..]));

    // Mirror route location: empty set, so no OutsideSite warning.
    let loc = config
        .locations
        .get("site1_route_r1")
        .expect("mirror route location");
    assert_eq!(
        loc.site_hosts.as_deref(),
        Some(&[][..]),
        "a mirror route points at a foreign vhost and must not warn"
    );

    // The `/` fallback location serves the site's own origin: full list.
    let loc = config
        .locations
        .get("site1_loc")
        .expect("fallback location");
    assert_eq!(loc.site_hosts.as_deref(), Some(&expected[..]));
}

#[test]
fn empty_cache_and_empty_sites_produce_no_config() {
    assert!(
        cached_rules_to_pingap_config(
            &CachedRules::default(),
            Path::new("/tmp/pingwaf-test-cache")
        )
        .is_none()
    );

    let mut site = site_rules("site1", "");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    assert!(
        cached_rules_to_pingap_config(
            &one_site_cache(site),
            Path::new("/tmp/pingwaf-test-cache")
        )
        .is_none()
    );
}

/// Startup declines an empty cache, a reload must not: it is how the
/// last deleted site leaves the running proxy.
#[test]
fn reload_of_an_empty_cache_unloads_every_site() {
    let config = convert_cached_rules(
        &CachedRules::default(),
        Path::new("/tmp/pingwaf-test-cache"),
    );
    assert!(config.upstreams.is_empty());
    assert!(config.locations.is_empty());
    assert!(config.certificates.is_empty());
    // Both listeners stay, routing to nothing.
    assert_eq!(config.servers.len(), 2);
    for server in config.servers.values() {
        assert_eq!(server.locations.as_deref(), Some(&[][..]));
    }
    // The document survives the config manager's parse and validation.
    let raw = toml::to_string_pretty(&config).unwrap();
    let parsed = pingap_config::PingapTomlConfig::from_toml(&raw)
        .unwrap()
        .to_pingap_config(true)
        .unwrap();
    assert!(parsed.locations.is_empty());
    assert_eq!(parsed.servers.len(), 2);
}
