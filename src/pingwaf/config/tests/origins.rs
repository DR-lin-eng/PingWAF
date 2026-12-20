use super::*;

#[test]
fn single_pool_without_routes_matches_legacy_layout() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let upstream = config
        .upstreams
        .get("site1_upstream")
        .expect("legacy upstream key");
    assert_eq!(upstream.addrs, vec!["10.0.0.1:8080"]);
    assert_eq!(upstream.algo, None);

    let loc = config
        .locations
        .get("site1_loc")
        .expect("fallback location");
    assert_eq!(loc.path.as_deref(), Some("/"));
    assert_eq!(loc.upstream.as_deref(), Some("site1_upstream"));
    assert_eq!(loc.host.as_deref(), Some("a.example.com"));
    // The catch-all sorts behind every route: pinned to the floor so
    // even priority-1 routes match first (see
    // low_priority_routes_still_beat_the_site_fallback).
    assert_eq!(loc.weight, Some(0));
}

#[test]
fn multi_peer_pool_defaults_to_stats_and_breaker() {
    // P0-2 (NODE-EVALUATION-REPORT-20261009): the control plane exposes
    // no knobs for backend stats or circuit breaking, so multi-node pools
    // must get request-level protection by default — otherwise a bad
    // origin is only caught by the 10s TCP probe and 5xx-style soft
    // failures are never accounted for.
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams =
        vec![pool("", vec![peer("10.0.0.1:8080"), peer("10.0.0.2:8080")])];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let upstream = config
        .upstreams
        .get("site1_upstream")
        .expect("legacy upstream key");
    assert_eq!(upstream.enable_backend_stats, Some(true));
    assert_eq!(upstream.circuit_break_max_consecutive_failures, Some(5));
    assert_eq!(upstream.circuit_break_max_failure_percent, Some(50));
    assert_eq!(upstream.circuit_break_min_requests_threshold, Some(10));
    assert_eq!(
        upstream.circuit_break_open_duration,
        Some(Duration::from_secs(10))
    );
    // A misjudged health check or an all-open breaker must degrade to
    // the least-bad origin instead of failing the site with 503s.
    assert_eq!(upstream.enable_unhealthy_fallback, Some(true));

    // Single-node pools stay untouched: with no alternative backend an
    // open breaker would only short-circuit requests into 503.
    let mut site = site_rules("site2", "b.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.3:8080")])];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let upstream = config
        .upstreams
        .get("site2_upstream")
        .expect("single upstream key");
    assert_eq!(upstream.enable_backend_stats, None);
    assert_eq!(upstream.circuit_break_max_consecutive_failures, None);
    assert_eq!(upstream.circuit_break_max_failure_percent, None);
    assert_eq!(upstream.enable_unhealthy_fallback, None);
}

#[test]
fn health_check_url_synthesis() {
    let hc = HealthCheckConfig {
        enabled: true,
        path: "/healthz".to_string(),
        interval_seconds: 15,
        timeout_ms: 2000,
        unhealthy_threshold: 3,
        healthy_threshold: 2,
    };
    assert_eq!(
        health_check_url("site1_upstream", &hc),
        "http://site1_upstream/healthz?check_frequency=15s&\
             connection_timeout=2000ms&read_timeout=2000ms&failure=3&\
             success=2"
    );

    // Missing leading slash is normalized, empty path becomes "/".
    let mut hc = hc.clone();
    hc.path = "ping".to_string();
    assert!(health_check_url("u", &hc).contains("u/ping?"));
    hc.path = String::new();
    assert!(health_check_url("u", &hc).contains("u/?"));

    // Zeroes from a corrupt cache entry clamp to safe probe values.
    let corrupt = HealthCheckConfig {
        enabled: true,
        path: "/".to_string(),
        interval_seconds: 0,
        timeout_ms: 0,
        unhealthy_threshold: 0,
        healthy_threshold: 0,
    };
    let url = health_check_url("u", &corrupt);
    assert!(url.contains("check_frequency=1s&"));
    assert!(url.contains("connection_timeout=1ms&"));
    assert!(url.contains("failure=1&success=1"));
}

/// End-to-end over the config path: the server-side shape of a pool
/// carrying a health check (proto message → agent cache struct) must
/// survive the translation into a data-plane `UpstreamConf`, and the
/// synthesized URL must be accepted by `pingap-health` when the data
/// plane actually builds the upstream.
#[test]
fn health_check_flows_end_to_end_into_the_data_plane() {
    let mut up = pool("", vec![peer("10.0.0.1:8080"), peer("10.0.0.2:8080")]);
    up.health_check = Some(HealthCheckConfig {
        enabled: true,
        path: "/healthz".to_string(),
        interval_seconds: 15,
        timeout_ms: 2000,
        unhealthy_threshold: 3,
        healthy_threshold: 2,
    });
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![up];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let conf = config
        .upstreams
        .get("site1_upstream")
        .expect("multi-node upstream key");
    assert_eq!(
        conf.health_check.as_deref(),
        Some(
            "http://site1_upstream/healthz?check_frequency=15s&\
                 connection_timeout=2000ms&read_timeout=2000ms&failure=3&\
                 success=2"
        )
    );

    // Building the upstream parses the health check URL for real: a
    // malformed synthesis fails right here instead of at traffic time.
    pingap_upstream::Upstream::new("site1_upstream", conf, None)
        .expect("the synthesized health check URL must build");

    // A disabled check keeps the data plane on its TCP-probe default.
    let mut up = pool("", vec![peer("10.0.0.1:8080")]);
    up.health_check = Some(HealthCheckConfig {
        enabled: false,
        path: "/healthz".to_string(),
        interval_seconds: 15,
        timeout_ms: 2000,
        unhealthy_threshold: 3,
        healthy_threshold: 2,
    });
    let mut site = site_rules("site2", "b.example.com");
    site.upstreams = vec![up];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let conf = config
        .upstreams
        .get("site2_upstream")
        .expect("single upstream key");
    assert_eq!(conf.health_check, None);
}

#[test]
fn legacy_multi_pool_cache_falls_back_to_first_pool() {
    // Before pools existed each upstream entry overwrote the site's
    // single location; now the first pool deterministically serves.
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![
        pool("", vec![peer("10.0.0.1:8080")]),
        pool("", vec![peer("10.0.0.2:8080")]),
    ];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    assert!(config.upstreams.contains_key("site1_upstream_0"));
    assert!(config.upstreams.contains_key("site1_upstream_1"));
    let loc = config.locations.get("site1_loc").expect("location");
    assert_eq!(loc.upstream.as_deref(), Some("site1_upstream_0"));
    assert_eq!(config.locations.len(), 1);
}

#[test]
fn sni_verify_cert_and_algo_pass_through() {
    let mut site = site_rules("site1", "a.example.com");
    let mut tls_pool = pool("pool-a", vec![peer("https://10.0.0.1:8443")]);
    tls_pool.is_default = true;
    tls_pool.sni = "origin.example.com".to_string();
    tls_pool.verify_cert = Some(false);
    tls_pool.algo = "hash:cookie:session".to_string();
    site.upstreams = vec![tls_pool];

    // A cache restored from the persisted snapshot carries `null`: the
    // default is now strict, so a self-signed origin must opt out
    // explicitly in the control plane.
    let mut snapshot_pool = pool("pool-c", vec![peer("https://10.0.0.3:8443")]);
    snapshot_pool.sni = "origin.example.com".to_string();
    snapshot_pool.verify_cert = None;
    site.upstreams.push(snapshot_pool);

    // Strict stays strict: an operator who opted in keeps it.
    let mut strict_pool = pool("pool-d", vec![peer("https://10.0.0.4:8443")]);
    strict_pool.sni = "origin.example.com".to_string();
    strict_pool.verify_cert = Some(true);
    site.upstreams.push(strict_pool);

    let mut legacy_pool = pool("pool-b", vec![peer("10.0.0.2:8080")]);
    legacy_pool.algo = "lbconsistenthash".to_string();
    site.upstreams.push(legacy_pool);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let tls = config.upstreams.get("pool-a").expect("tls pool");
    assert_eq!(tls.sni.as_deref(), Some("origin.example.com"));
    assert_eq!(tls.verify_cert, Some(false));
    assert_eq!(
        tls.algo.as_deref(),
        Some("hash:cookie:session"),
        "valid hash algo passes through"
    );
    assert_eq!(
        tls.addrs,
        vec!["10.0.0.1:8443"],
        "scheme is stripped from peer addresses"
    );

    assert_eq!(
        config.upstreams.get("pool-b").unwrap().algo,
        None,
        "legacy enum debug names collapse to the round_robin default"
    );

    // A pool with no opinion of its own passes `null` through and is
    // resolved against the deployment default, which the generator
    // states explicitly. The default is strict so a self-signed
    // origin must opt out explicitly.
    assert_eq!(
        config.upstreams.get("pool-c").unwrap().verify_cert,
        None,
        "snapshot null follows the deployment default"
    );
    assert_eq!(
        config.basic.origin_verify_cert,
        Some(true),
        "the deployment default is always stated and defaults to strict"
    );
    assert_eq!(
        config.upstreams.get("pool-d").unwrap().verify_cert,
        Some(true),
        "explicit opt-in keeps strict verification"
    );
}

/// The control plane's global switch reaches the generated config, so a
/// pool that follows the default is verified without touching the pool.
#[test]
fn origin_verify_cert_flows_into_the_basic_conf() {
    let mut site = site_rules("site1", "a.example.com");
    let mut pool_a = pool("pool-a", vec![peer("https://10.0.0.1:8443")]);
    pool_a.sni = "origin.example.com".to_string();
    pool_a.verify_cert = None;
    site.upstreams = vec![pool_a];

    let mut cached = one_site_cache(site);
    cached.origin_verify_cert = Some(true);

    let config = cached_rules_to_pingap_config(
        &cached,
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    assert_eq!(config.basic.origin_verify_cert, Some(true));
    assert_eq!(
        config.upstreams.get("pool-a").unwrap().verify_cert,
        None,
        "the pool keeps following the default"
    );
}

#[test]
fn sanitize_algo_rejects_unknown_names() {
    assert_eq!(sanitize_algo(""), None);
    assert_eq!(sanitize_algo("round_robin"), None);
    assert_eq!(
        sanitize_algo("least_connections"),
        Some("least_connections".to_string())
    );
    assert_eq!(sanitize_algo("random"), Some("random".to_string()));
    assert_eq!(sanitize_algo("lbconsistenthash"), None);
    assert_eq!(sanitize_algo("hash:"), None);
    assert_eq!(sanitize_algo("hash:bogus"), None);
    assert_eq!(sanitize_algo("hash:ip"), Some("hash:ip".to_string()));
    assert_eq!(sanitize_algo("hash:url"), Some("hash:url".to_string()));
    assert_eq!(sanitize_algo("hash:path"), Some("hash:path".to_string()));
    assert_eq!(
        sanitize_algo("hash:header:x-user"),
        Some("hash:header:x-user".to_string())
    );
    assert_eq!(
        sanitize_algo("hash:cookie:session_id"),
        Some("hash:cookie:session_id".to_string())
    );
    assert_eq!(
        sanitize_algo("hash:query:q"),
        Some("hash:query:q".to_string())
    );
}
