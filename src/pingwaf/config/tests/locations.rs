use super::*;

#[test]
fn generated_body_cap_uses_the_deployment_setting() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let mut cached = one_site_cache(site);
    let dir = tempfile::tempdir().unwrap();

    cached.client_max_body_size = Some(8_000_000);
    let config = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
    assert!(
        config
            .locations
            .values()
            .all(|location| location.client_max_body_size
                == Some(bytesize::ByteSize::b(8_000_000))),
        "the configured cap must reach every generated location"
    );

    cached.client_max_body_size = Some(0);
    let config = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
    assert!(
        config
            .locations
            .values()
            .all(|location| location.client_max_body_size.is_none()),
        "0 means unlimited and must not write a per-location cap"
    );

    cached.client_max_body_size = None;
    let config = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
    assert!(
        config
            .locations
            .values()
            .all(|location| location.client_max_body_size
                == Some(bytesize::ByteSize::b(16_000_000))),
        "an old control plane keeps the historical 16MB cap"
    );
}

fn error_page(
    id: &str,
    status_code: u32,
    scope: &str,
    enabled: bool,
) -> CustomErrorPage {
    CustomErrorPage {
        id: id.to_string(),
        status_code,
        content_type: "text/html".to_string(),
        body_template: format!(
            "<p>{{{{ host }}}} {{{{ request_id }}}} {status_code}</p>"
        ),
        name: format!("page-{id}"),
        enabled,
        scope: scope.to_string(),
    }
}

#[test]
fn no_unmatched_pages_means_no_fallback_location() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    site.error_pages = vec![error_page("g1", 404, "site", true)];
    let cached = one_site_cache(site);
    let dir = tempfile::tempdir().unwrap();
    let config = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
    assert!(
        !config.locations.contains_key("pingwaf_unmatched_host")
            && !config.plugins.contains_key("pingwaf:fallback_page"),
        "without an unmatched_host page neither the location nor the \
             plugin may exist"
    );
}

#[test]
fn unmatched_pages_generate_weight_zero_fallback_location() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    site.error_pages = vec![
        error_page("u1", 503, "unmatched_host", true),
        // Disabled pages must not reach the generated config.
        error_page("u2", 421, "unmatched_host", false),
    ];
    let cached = one_site_cache(site);
    let dir = tempfile::tempdir().unwrap();
    let config = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();
    let loc = config
        .locations
        .get("pingwaf_unmatched_host")
        .expect("fallback location");
    assert!(loc.upstream.is_none());
    assert!(loc.host.is_none());
    assert_eq!(Some(0), loc.weight);
    assert_eq!(Some(vec!["pingwaf:fallback_page".to_string()]), loc.plugins);
    let conf = config.plugins.get("pingwaf:fallback_page").unwrap();
    // Only the enabled page is carried, with its template intact.
    let pages = conf.get("pages").and_then(|v| v.as_array()).unwrap();
    assert_eq!(1, pages.len());
    assert_eq!(
        503,
        pages[0]
            .get("status_code")
            .and_then(|v| v.as_integer())
            .unwrap()
    );
    assert!(
        pages[0]
            .get("template")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("{{ host }}"),
        "the control-plane template must pass through untouched"
    );
}

#[test]
fn the_reload_key_moves_when_only_the_tunnel_policy_changes() {
    // The config hash is identical; only the tunnel policy differs. Without
    // the policy in the key, the reload pass (the only place that applies
    // it) would never run and a revoked tunnel would keep its session.
    let site = site_rules("site1", "a.example.com");
    let mut cached = one_site_cache(site);
    let base = tunnel_policy_fingerprint(&cached);

    let tunnel = |key: &str| pingwaf_agent::cache::TunnelConfig {
        tunnel_id: "tunnel-1".to_string(),
        name: "branch".to_string(),
        session_public_key: key.to_string(),
        enabled: true,
        targets: vec!["10.0.0.5:8080".to_string()],
    };
    cached.tunnels = std::sync::Arc::new(vec![tunnel(&"aa".repeat(32))]);
    let rotated = tunnel_policy_fingerprint(&cached);
    assert_ne!(base, rotated, "a new public key must move the key");

    let mut disabled = tunnel(&"bb".repeat(32));
    disabled.enabled = false;
    cached.tunnels = std::sync::Arc::new(vec![disabled]);
    assert_ne!(
        rotated,
        tunnel_policy_fingerprint(&cached),
        "disabling a tunnel must move the key"
    );
}

#[test]
fn a_tunnel_pool_without_a_session_never_falls_back_to_the_default_pool() {
    // A route whose pool is bound to a tunnel has no upstream while the
    // connector is offline. Falling back to the site's default pool would
    // send the request — Host, cookies, Authorization — to a different
    // origin, so the route must keep pointing at the missing pool and
    // answer 503 instead.
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let mut tunneled = pool("pool_t", vec![peer("10.0.0.5:8080")]);
    tunneled.tunnel_id = "tunnel-1".to_string();
    site.upstreams.push(tunneled);
    site.routes = vec![route("r1", "prefix", "/api", "pool_t")];
    let cached = one_site_cache(site);
    let dir = tempfile::tempdir().unwrap();
    let config = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();

    // The tunnel pool has no upstream on this edge (no session).
    assert!(
        !config.upstreams.contains_key("pool_t"),
        "a tunnel pool with no session must not have an upstream"
    );
    // …and the route still targets it, not the default pool.
    let location = config
        .locations
        .get("site1_route_r1")
        .expect("route location");
    assert_eq!(
        location.upstream.as_deref(),
        Some("pool_t"),
        "the route must not fall back to another origin"
    );
}

#[test]
fn site_locations_outrank_the_unmatched_fallback() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    site.error_pages = vec![error_page("u1", 404, "unmatched_host", true)];
    let cached = one_site_cache(site);
    let dir = tempfile::tempdir().unwrap();
    let config = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();

    // The fallback is registered on the servers and is ordered after the
    // site's host-specific location. `try_init_server_locations` sorts
    // by weight with a stable sort, so this order is the match order:
    // a host that belongs to a site never reaches the fallback.
    let http = config.servers.get("pingwaf").unwrap();
    let names = http.locations.as_deref().unwrap();
    let site_pos = names
        .iter()
        .position(|n| n == "site1_loc")
        .expect("site location");
    let fallback_pos = names
        .iter()
        .position(|n| n == "pingwaf_unmatched_host")
        .expect("fallback location");
    assert!(
        site_pos < fallback_pos,
        "site location must come before the fallback: {names:?}"
    );
    // The site location keeps its host restriction and its upstream.
    let site_loc = config.locations.get("site1_loc").unwrap();
    assert_eq!(Some("a.example.com".to_string()), site_loc.host);
    assert!(site_loc.upstream.is_some());
}

#[test]
fn grpc_tls_and_other_settings_unaffected_by_fallback() {
    // With and without an unmatched page, the unrelated knobs (TLS mode
    // plumbing, cache absence, certificate handling) stay identical.
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let cached = one_site_cache(site);
    let dir = tempfile::tempdir().unwrap();
    let without = cached_rules_to_pingap_config(&cached, dir.path()).unwrap();

    let mut site2 = site_rules("site1", "a.example.com");
    site2.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    site2.error_pages = vec![error_page("u1", 404, "unmatched_host", true)];
    let mut cached2 = CachedRules::default();
    cached2.sites.insert("site1".into(), Arc::new(site2));
    let with = cached_rules_to_pingap_config(&cached2, dir.path()).unwrap();

    // The only differences are the fallback location and its plugin.
    assert!(
        with.locations.len() == without.locations.len() + 1
            && with.plugins.len() == without.plugins.len() + 1
    );
    for (name, server) in &without.servers {
        let other = &with.servers[name];
        assert_eq!(server.addr, other.addr);
        assert_eq!(server.global_certificates, other.global_certificates);
    }
    assert!(with.locations.contains_key("pingwaf_unmatched_host"));
}

#[test]
fn site_downstream_timeout_reaches_generated_locations() {
    let mut site = site_rules("site1", "a.example.com");
    site.downstream_timeout_secs = 120;
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let cached = one_site_cache(site);
    let config = cached_rules_to_pingap_config(
        &cached,
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let location = config
        .locations
        .values()
        .find(|location| location.host.as_deref() == Some("a.example.com"))
        .expect("site location");
    assert_eq!(location.downstream_timeout_secs, Some(120));
}

#[test]
fn low_priority_routes_still_beat_the_site_fallback() {
    // Regression: the fallback location used to carry the auto weight
    // (128), so a route with priority ≤ 127 sorted behind the catch-all
    // `/` location and never matched. The fallback now pins weight 0.
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    let mut routed_pool = pool("pool2", vec![peer("10.0.0.2:8080")]);
    routed_pool.is_default = false;
    site.upstreams.push(routed_pool);
    let mut r = route("r1", "prefix", "/api", "pool2");
    r.priority = Some(1);
    site.routes.push(r);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let fallback = config
        .locations
        .get("site1_loc")
        .expect("fallback location");
    assert_eq!(fallback.weight, Some(0));
    let routed = config
        .locations
        .get("site1_route_r1")
        .expect("route location");
    assert_eq!(routed.weight, Some(1));
}

#[test]
fn routes_fall_back_to_the_default_pool_when_theirs_is_empty() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    let mut empty_pool = pool("pool2", vec![]);
    empty_pool.is_default = false;
    site.upstreams.push(empty_pool);
    site.routes.push(route("r1", "prefix", "/api", "pool2"));
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let location = config
        .locations
        .get("site1_route_r1")
        .expect("route location should exist");
    assert_eq!(location.upstream.as_deref(), Some("pool1"));
}
