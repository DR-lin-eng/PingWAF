use super::*;

/// D-6: a site's response replacement policy becomes a `sub_filter` plugin
/// instance wired into that site's locations, using the key names
/// `pingap-plugin/src/sub_filter.rs` actually reads.
#[test]
fn site_response_replace_generates_a_sub_filter_plugin() {
    let mut site = site_rules("site1", "mirror.example.com");
    let mut default_pool = pool("pool-a", vec![peer("172.17.53.244:5000")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    // Deliberately no `ssl_config`: the plugin must appear for a
    // plain-HTTP site too, which is why it is not built inside
    // `site_posture_plugins` (that one returns early without TLS).
    assert!(site.ssl_config.is_none());
    site.response_replace = Some(ResponseReplaceConfig {
        path: "  ^/google/.*  ".to_string(),
        status_codes: vec![200, 404],
        rules: vec![
            ResponseReplaceRule {
                pattern: "Google".to_string(),
                replacement: "PingWAF".to_string(),
                is_regex: false,
            },
            ResponseReplaceRule {
                pattern: "Go+gle".to_string(),
                replacement: "PingWAF".to_string(),
                is_regex: true,
            },
        ],
    });

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site.clone()),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let conf = config
        .plugins
        .get("site1_sub_filter")
        .expect("per-site sub_filter plugin");
    let value = |key: &str| {
        conf.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(value("category"), "sub_filter");
    assert_eq!(value("path"), "^/google/.*");
    assert_eq!(value("status_codes"), "200,404");
    let filters: Vec<&str> = conf
        .get("filters")
        .and_then(|v| v.as_array())
        .expect("filters array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    // `g` is always stated: without it the plugin replaces only the first
    // occurrence. `sub_filter` matches literally, `subs_filter` is the
    // regex directive.
    assert_eq!(
        filters,
        vec![
            "sub_filter 'Google' 'PingWAF' g",
            "subs_filter 'Go+gle' 'PingWAF' g",
        ]
    );

    let fallback = config
        .locations
        .get("site1_loc")
        .expect("fallback location");
    assert!(
        fallback
            .plugins
            .as_ref()
            .expect("plugins")
            .iter()
            .any(|name| name == "site1_sub_filter"),
        "the site's locations must reference the plugin"
    );

    // Without a policy nothing is generated: no dead plugin instance.
    let mut bare = site;
    bare.response_replace = None;
    let config = cached_rules_to_pingap_config(
        &one_site_cache(bare),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    assert!(!config.plugins.contains_key("site1_sub_filter"));
    assert!(
        config
            .locations
            .get("site1_loc")
            .expect("fallback location")
            .plugins
            .as_ref()
            .expect("plugins")
            .iter()
            .all(|name| name != "site1_sub_filter")
    );
}

/// The OIDC plugin's configuration is read by the upstream plugin with
/// `get_str_conf` / `get_str_slice_conf` / `get_duration_conf`, and those
/// three disagree about types in a way that fails *silently*: a scopes list
/// written as one joined string comes back empty (and the provider then
/// refuses every login), a `session_ttl` written as a number is rejected by
/// `humantime` and falls back to 12 hours, and a `claims_to_headers` array
/// of tables injects nothing. So this asserts the `toml::Value` *variant*
/// of every key, not just its value.
#[test]
fn site_oidc_generates_a_plugin_with_the_types_the_plugin_reads() {
    let mut site = site_rules("site1", "app.example.com");
    let mut default_pool = pool("pool-a", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    site.oidc = Some(OidcConfig {
        enabled: true,
        issuer: "https://idp.example.com".to_string(),
        client_id: "pingwaf".to_string(),
        client_secret: "s3cret".to_string(),
        cookie_secret: "0123456789abcdef".to_string(),
        redirect_path: "/oauth2/callback".to_string(),
        logout_path: "/oauth2/logout".to_string(),
        redirect_url: String::new(),
        scopes: vec![
            "openid".to_string(),
            "email".to_string(),
            "profile".to_string(),
        ],
        cookie_name: "pingap_oidc".to_string(),
        session_ttl_seconds: 1800,
        claims_to_headers: vec![
            OidcHeaderClaim {
                claim: "email".to_string(),
                header: "X-Auth-Email".to_string(),
            },
            OidcHeaderClaim {
                claim: "https://example.com/roles".to_string(),
                header: "X-Auth-Roles".to_string(),
            },
        ],
        access_mode: "require_any".to_string(),
        access_rules: vec![
            OidcAccessRule {
                claim: "groups".to_string(),
                operator: "contains".to_string(),
                value: "waf-admins".to_string(),
            },
            OidcAccessRule {
                claim: "hd".to_string(),
                operator: "exists".to_string(),
                value: String::new(),
            },
        ],
        auth_mode: "both".to_string(),
        path: "/admin".to_string(),
        match_type: "prefix".to_string(),
    });

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site.clone()),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let conf = config
        .plugins
        .get("site1_oidc")
        .expect("per-site oidc plugin");
    let string = |key: &str| {
        conf.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    // The keys `get_str_conf` reads must be strings.
    assert_eq!(string("category"), "oidc");
    assert_eq!(string("issuer"), "https://idp.example.com");
    assert_eq!(string("client_id"), "pingwaf");
    assert_eq!(string("client_secret"), "s3cret");
    assert_eq!(string("cookie_secret"), "0123456789abcdef");
    assert_eq!(string("redirect_path"), "/oauth2/callback");
    assert_eq!(string("logout_path"), "/oauth2/logout");
    // An empty `redirect_url` is stated, not omitted: the generated config
    // has to reconcile with the stored row key by key.
    assert_eq!(string("redirect_url"), "");
    assert_eq!(string("cookie_name"), "pingap_oidc");
    // `session_ttl` goes through `get_duration_conf`, which needs a
    // humantime string. A bare number would silently become 12h.
    assert_eq!(string("session_ttl"), "1800s");
    // The two `get_str_slice_conf` keys must be arrays of strings.
    let array = |key: &str| -> Vec<String> {
        conf.get(key)
            .and_then(|v| v.as_array())
            .expect("array")
            .iter()
            .map(|v| v.as_str().expect("string element").to_string())
            .collect()
    };
    assert_eq!(array("scopes"), vec!["openid", "email", "profile"]);
    assert_eq!(
        array("claims_to_headers"),
        vec![
            "email:X-Auth-Email",
            "https://example.com/roles:X-Auth-Roles"
        ]
    );

    // The gate must sit ahead of the cache in the site's locations, or a
    // cache hit would serve a page without a session.
    let names = config
        .locations
        .get("site1_loc")
        .expect("fallback location")
        .plugins
        .clone()
        .expect("plugins");
    let index = |name: &str| names.iter().position(|entry| entry == name);
    let oidc = index("site1_oidc").expect("oidc must be referenced");
    if let Some(cache) = index(CACHE_PLUGIN_NAME) {
        assert!(oidc < cache, "oidc must run before the cache");
    }
    if let Some(rewrite) = index(REWRITE_PLUGIN_NAME) {
        assert!(rewrite < oidc, "oidc must run after the rewrite");
    }

    // `both` puts two gates on the chain, and the visitor one runs first —
    // so it has to know what belongs to the other. Without these the
    // provider's callback would be gated (the code could never be
    // exchanged) and a visitor holding an OIDC session would be sent back
    // to the local login page on every request.
    let visitor = config
        .plugins
        .get("site1_visitor_auth")
        .expect("both mode registers the visitor gate");
    let visitor_array = |key: &str| -> Vec<String> {
        visitor
            .get(key)
            .and_then(|v| v.as_array())
            .expect("array")
            .iter()
            .map(|v| v.as_str().expect("string element").to_string())
            .collect()
    };
    assert_eq!(
        visitor_array("delegated_paths"),
        vec!["/oauth2/callback", "/oauth2/logout"],
        "the provider's paths must be handed to the OIDC plugin"
    );
    assert_eq!(
        visitor.get("oidc_cookie_name").and_then(|v| v.as_str()),
        Some("pingap_oidc"),
        "the visitor gate must recognise the other kind of session"
    );
    assert_eq!(
        visitor.get("scope_path").and_then(|v| v.as_str()),
        Some("/admin"),
        "outside the OIDC scope the first gate must step aside"
    );
    assert_eq!(
        visitor.get("scope_match_type").and_then(|v| v.as_str()),
        Some("prefix")
    );
    let visitor_index =
        index("site1_visitor_auth").expect("visitor gate referenced");
    assert!(
        visitor_index < oidc,
        "the visitor gate runs first, which is why it needs the delegation"
    );

    // A disabled or absent policy generates nothing at all.
    let mut off = site.clone();
    off.oidc = None;
    let config = cached_rules_to_pingap_config(
        &one_site_cache(off),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    assert!(!config.plugins.contains_key("site1_oidc"));

    let mut disabled = site;
    if let Some(oidc) = disabled.oidc.as_mut() {
        oidc.enabled = false;
    }
    let config = cached_rules_to_pingap_config(
        &one_site_cache(disabled),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    assert!(
        !config.plugins.contains_key("site1_oidc"),
        "a switched-off gate must not be registered"
    );
}
