use super::*;

#[test]
fn pq_mode_aggregation_prefers_require() {
    assert_eq!(effective_pq_mode(std::iter::empty()), "prefer");
    assert_eq!(effective_pq_mode(["off"].into_iter()), "off");
    assert_eq!(effective_pq_mode(["off", "prefer"].into_iter()), "prefer");
    assert_eq!(effective_pq_mode(["off", "require"].into_iter()), "require");
    // Empty predates the field; it must not turn the listener off.
    assert_eq!(effective_pq_mode(["", "off"].into_iter()), "prefer");
}

#[test]
fn pq_curves_map_the_pool_policy() {
    assert_eq!(
        pq_curves("prefer", "prefer").as_deref(),
        Some("X25519MLKEM768:X25519:P-256")
    );
    assert_eq!(
        pq_curves("require", "prefer").as_deref(),
        Some("X25519MLKEM768")
    );
    assert_eq!(pq_curves("off", "prefer").as_deref(), Some("X25519:P-256"));
    // `inherit` follows the deployment policy; an empty value from an
    // older control plane does too.
    assert_eq!(pq_curves("inherit", "off").as_deref(), Some("X25519:P-256"));
    assert_eq!(pq_curves("", "require").as_deref(), Some("X25519MLKEM768"));
    assert_eq!(pq_curves("inherit", ""), None);
}

/// The global Server header policy reaches both generated listeners, and
/// the three modes map onto the config's tri-state.
/// The runtime provider must spell `default` out as the identity stamp:
/// returning "no opinion" would let the value captured at startup win
/// after switching back from custom.
#[test]
fn server_header_provider_policy_is_authoritative() {
    assert_eq!(
        Some(pingap_proxy::DEFAULT_SERVER_HEADER.to_string()),
        server_header_policy_for_provider(None)
    );
    assert_eq!(
        Some("edge-1".to_string()),
        server_header_policy_for_provider(Some(ServerHeaderPolicy::Custom(
            "edge-1".to_string()
        )))
    );
    assert_eq!(
        None,
        server_header_policy_for_provider(Some(ServerHeaderPolicy::Hidden))
    );
}

#[test]
fn server_header_policy_reaches_both_listeners() {
    let build = |policy: Option<ServerHeaderPolicy>| {
        let mut site = site_rules("site1", "a.example.com");
        let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
        default_pool.is_default = true;
        site.upstreams = vec![default_pool];
        let mut cached = one_site_cache(site);
        cached.server_header = policy;
        cached_rules_to_pingap_config(&cached, Path::new("/tmp/cache"))
            .expect("config should build")
    };

    let config = build(Some(ServerHeaderPolicy::Custom("edge-1".to_string())));
    for name in ["pingwaf", "pingwaf_tls"] {
        let server = config.servers.get(name).expect("listener");
        assert_eq!(
            Some(ServerHeader::Value("edge-1".to_string())),
            server.server_header,
            "listener {name}"
        );
    }

    let config = build(Some(ServerHeaderPolicy::Hidden));
    for name in ["pingwaf", "pingwaf_tls"] {
        let server = config.servers.get(name).expect("listener");
        assert_eq!(
            Some(ServerHeader::Disabled(false)),
            server.server_header,
            "listener {name}"
        );
    }

    // Unset keeps the historical `server: pingwaf` stamp.
    let config = build(None);
    for name in ["pingwaf", "pingwaf_tls"] {
        let server = config.servers.get(name).expect("listener");
        assert_eq!(None, server.server_header, "listener {name}");
    }
}

#[test]
fn hsts_and_https_redirect_are_wired_per_site() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("pool1", vec![peer("10.0.0.1:8080")])];
    let mut ssl = acme_ssl();
    ssl.hsts_enabled = true;
    ssl.hsts_max_age = 15_552_000;
    ssl.always_use_https = true;
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let hsts = config.plugins.get("site1_hsts").expect("hsts plugin");
    assert_eq!(
        hsts.get("category").and_then(|v| v.as_str()),
        Some("response_headers")
    );
    let add_headers = hsts
        .get("add_headers")
        .and_then(|v| v.as_array())
        .expect("add_headers list");
    assert_eq!(
        add_headers[0].as_str(),
        Some("Strict-Transport-Security: max-age=15552000")
    );

    let redirect = config.plugins.get("site1_https").expect("redirect plugin");
    assert_eq!(
        redirect.get("category").and_then(|v| v.as_str()),
        Some("redirect")
    );
    assert_eq!(
        redirect.get("http_to_https").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        redirect.get("status").and_then(|v| v.as_integer()),
        Some(301)
    );

    let names = config
        .locations
        .get("site1_loc")
        .and_then(|loc| loc.plugins.clone())
        .unwrap_or_default();
    assert!(names.contains(&"site1_hsts".to_string()), "{names:?}");
    assert!(names.contains(&"site1_https".to_string()), "{names:?}");
}

#[test]
fn hsts_and_redirect_plugins_are_absent_when_not_configured() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("pool1", vec![peer("10.0.0.1:8080")])];
    let mut ssl = acme_ssl();
    ssl.hsts_enabled = true;
    // A zero window means "send no header", not "pin max-age=0".
    ssl.hsts_max_age = 0;
    ssl.always_use_https = false;
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    assert!(!config.plugins.contains_key("site1_hsts"));
    assert!(!config.plugins.contains_key("site1_https"));
    let names = config
        .locations
        .get("site1_loc")
        .and_then(|loc| loc.plugins.clone())
        .unwrap_or_default();
    assert!(
        !names
            .iter()
            .any(|name| name.contains("_hsts") || name.contains("_https")),
        "{names:?}"
    );
}

#[test]
fn waf_plugin_is_injected_and_referenced_by_every_location() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    site.routes = vec![route("r1", "prefix", "/api", "pool1")];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let waf = config.plugins.get("pingwaf:waf").expect("waf plugin");
    let category = waf.get("category").and_then(|v| v.as_str());
    assert_eq!(category, Some("waf"));
    // A site without a posture row must land on the documented monitor
    // default, not the plugin's fail-closed parse of an empty mode.
    assert_eq!(waf.get("mode").and_then(|v| v.as_str()), Some("monitor"));

    assert!(config.locations.contains_key("site1_loc"));
    assert!(config.locations.contains_key("site1_route_r1"));
    for (name, loc) in &config.locations {
        assert_eq!(
            loc.plugins.as_deref(),
            Some(
                [
                    "pingwaf:waf".to_string(),
                    "pingwaf:challenge".to_string(),
                    "pingwaf:rewrite".to_string(),
                    "pingwaf:error_page".to_string(),
                ]
                .as_slice()
            ),
            "location {name} must reference the waf and challenge plugins"
        );
    }
}

/// The generated WAF plugin states the withheld-body stage timeout, so the
/// value an operator reads is the one the plugin runs with. No site-level
/// downstream timeout exists yet, so it is the 30s default.
#[test]
fn waf_plugin_states_the_body_stage_timeout() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let timeout = config
        .plugins
        .get("pingwaf:waf")
        .and_then(|conf| conf.get("body_stage_timeout_secs"))
        .and_then(|value| value.as_integer())
        .expect("the waf plugin must state body_stage_timeout_secs");

    assert_eq!(timeout, 30, "an unset site timeout means 30s");
    assert!(timeout <= 30, "the plugin hard-caps the stage at 30s");

    // Read the value back through the very function the WAF plugin uses
    // (pingap-plugin/src/waf.rs). The distinct fallback makes a typo in
    // the key name fail here instead of silently reverting to the default
    // on the data plane.
    let conf = config
        .plugins
        .get("pingwaf:waf")
        .expect("the waf plugin conf must exist");
    assert_eq!(
        pingap_plugin::get_int_conf_or_default(
            conf,
            "body_stage_timeout_secs",
            7
        ),
        30,
        "the generated key is exactly the one the waf plugin reads"
    );
}

/// The resolver mirrors the plugin rule: unset means 30s, a shorter site
/// timeout wins, anything longer is clamped to the 30s ceiling.
#[test]
fn waf_body_stage_timeout_defaults_and_caps_at_30s() {
    assert_eq!(waf_body_stage_timeout_secs(None), 30);
    assert_eq!(waf_body_stage_timeout_secs(Some(Duration::from_secs(5))), 5);
    assert_eq!(
        waf_body_stage_timeout_secs(Some(Duration::from_secs(30))),
        30
    );
    assert_eq!(
        waf_body_stage_timeout_secs(Some(Duration::from_secs(120))),
        30
    );
}

/// R-06: the resolver never states 0, because the plugin reads 0 as "do
/// not withhold the body" rather than as the 30s default. A sub-second (or
/// zero) site timeout therefore floors at the shortest real stage, 1s.
#[test]
fn waf_body_stage_timeout_never_states_zero() {
    assert_eq!(
        waf_body_stage_timeout_secs(Some(Duration::from_millis(500))),
        1,
        "a sub-second timeout must not round down to 0 (no withholding)"
    );
    assert_eq!(waf_body_stage_timeout_secs(Some(Duration::ZERO)), 1);
    assert_eq!(
        waf_body_stage_timeout_secs(Some(Duration::from_nanos(1))),
        1
    );
    assert_eq!(
        waf_body_stage_timeout_secs(Some(Duration::from_millis(1999))),
        1
    );
    // The floor does not leak into the other branches.
    assert_eq!(waf_body_stage_timeout_secs(None), 30);
    assert_eq!(
        waf_body_stage_timeout_secs(Some(Duration::from_secs(120))),
        30
    );
}
