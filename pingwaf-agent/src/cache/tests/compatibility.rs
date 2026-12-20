use super::*;

/// The control plane's bool must survive the proto -> agent cache
/// conversion; the cached-rules bundle is what `src/pingwaf/config/` reads
/// when it decides whether to attach the compression plugin.
#[test]
fn response_compression_reaches_the_agent_cache() {
    let proto = proto::SiteCacheSettings {
        response_compression_enabled: true,
        ..Default::default()
    };
    assert!(
        RuleCache::convert_site_cache_settings(&proto)
            .response_compression_enabled
    );
    assert!(
        !RuleCache::convert_site_cache_settings(
            &proto::SiteCacheSettings::default()
        )
        .response_compression_enabled
    );
}

#[test]
fn server_header_policy_maps_the_control_plane_modes() {
    use pingwaf_proto::control_plane::ServerHeaderConfig;
    let config = |mode: &str, value: &str| ServerHeaderConfig {
        mode: mode.to_string(),
        value: value.to_string(),
    };
    assert_eq!(None, server_header_policy(None));
    assert_eq!(
        None,
        server_header_policy(Some(&config("default", ""))),
        "default must fall back to the built-in pingwaf stamp"
    );
    assert_eq!(
        Some(ServerHeaderPolicy::Custom("edge-1".to_string())),
        server_header_policy(Some(&config("custom", "edge-1")))
    );
    assert_eq!(
        Some(ServerHeaderPolicy::Hidden),
        server_header_policy(Some(&config("hidden", "ignored")))
    );
    assert_eq!(
        None,
        server_header_policy(Some(&config("unknown", "x"))),
        "an unknown mode is ignored rather than guessed"
    );
}

/// A `sites.json` written before origin pools existed carries none of the
/// new fields; it must still load.
#[test]
fn old_cache_format_still_deserializes() {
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
                "upstreams": [
                    {
                        "name": "example.com",
                        "peers": [{"address": "10.0.0.1:80", "weight": 1, "tls": false}],
                        "algorithm": "LbRoundRobin",
                        "connection_timeout_ms": 0,
                        "read_timeout_ms": 0,
                        "write_timeout_ms": 0
                    }
                ]
            }
        },
        "domain_index": {"example.com": "site-1"},
        "updated_at": "2026-01-01T00:00:00Z",
        "config_hash": "abc"
    });
    let cached: CachedRules =
        serde_json::from_str(&old.to_string()).expect("old format loads");
    let site = cached.sites.get("site-1").expect("site present");
    assert!(site.routes.is_empty());
    assert_eq!(site.upstreams.len(), 1);
    assert!(site.upstreams[0].pool_id.is_empty());
    assert!(!site.upstreams[0].is_default);
    // The failover fields default sensibly on a cache written before
    // they existed: an empty registry and an unsynced global default.
    assert!(cached.failover_registry.is_empty());
    assert_eq!(cached.global_fail_open, None);
    // Same for the response replacement policy: a snapshot written
    // before it existed must load as "replace nothing", not fail.
    assert!(site.response_replace.is_none());
}

/// A `sites.json` written before site-level OIDC existed has no `oidc`
/// key; the `#[serde(default)]` `Option` must load it as `None` instead
/// of failing (which would force a full cold-start refetch from the
/// control plane). This is why `CACHE_FORMAT_VERSION` is not bumped.
#[test]
fn oidc_absent_in_old_snapshot_defaults_to_none() {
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
                "basic_auth": null
            }
        },
        "domain_index": {"example.com": "site-1"},
        "updated_at": "2026-01-01T00:00:00Z",
        "config_hash": "abc"
    });
    let cached: CachedRules = serde_json::from_str(&old.to_string())
        .expect("old snapshot without oidc loads");
    let site = cached.sites.get("site-1").expect("site present");
    assert!(site.oidc.is_none());
}

/// `convert_oidc` must carry every proto field over unchanged — a
/// dropped field would silently change the edge's OIDC behaviour.
#[test]
fn convert_oidc_round_trips_every_field() {
    let proto_cfg = proto::OidcConfig {
        enabled: true,
        issuer: "https://idp.example.com".to_string(),
        client_id: "client-1".to_string(),
        client_secret: "secret".to_string(),
        cookie_secret: "cookie-secret".to_string(),
        redirect_path: "/_oidc/callback".to_string(),
        logout_path: "/logout".to_string(),
        redirect_url: "https://example.com/_oidc/callback".to_string(),
        scopes: vec!["openid".to_string(), "email".to_string()],
        cookie_name: "pw_oidc".to_string(),
        session_ttl_seconds: 3600,
        claims_to_headers: vec![proto::OidcHeaderClaim {
            claim: "email".to_string(),
            header: "X-Oidc-Email".to_string(),
        }],
        access_mode: "require_any".to_string(),
        access_rules: vec![proto::OidcAccessRule {
            claim: "groups".to_string(),
            operator: "contains".to_string(),
            value: "waf-admins".to_string(),
        }],
        auth_mode: "both".to_string(),
        path: "/admin".to_string(),
        match_type: proto::PathMatchType::PathMatchRegex as i32,
    };
    let converted = RuleCache::convert_oidc(&proto_cfg);
    assert!(converted.enabled);
    assert_eq!(converted.issuer, proto_cfg.issuer);
    assert_eq!(converted.client_id, proto_cfg.client_id);
    assert_eq!(converted.client_secret, proto_cfg.client_secret);
    assert_eq!(converted.cookie_secret, proto_cfg.cookie_secret);
    assert_eq!(converted.redirect_path, proto_cfg.redirect_path);
    assert_eq!(converted.logout_path, proto_cfg.logout_path);
    assert_eq!(converted.redirect_url, proto_cfg.redirect_url);
    assert_eq!(converted.scopes, proto_cfg.scopes);
    assert_eq!(converted.cookie_name, proto_cfg.cookie_name);
    assert_eq!(converted.path, proto_cfg.path);
    assert_eq!(converted.match_type, "regex");
    assert_eq!(converted.session_ttl_seconds, proto_cfg.session_ttl_seconds);
    assert_eq!(converted.claims_to_headers.len(), 1);
    assert_eq!(converted.claims_to_headers[0].claim, "email");
    assert_eq!(converted.claims_to_headers[0].header, "X-Oidc-Email");
    assert_eq!(converted.access_mode, proto_cfg.access_mode);
    assert_eq!(converted.access_rules.len(), 1);
    assert_eq!(converted.access_rules[0].claim, "groups");
    assert_eq!(converted.access_rules[0].operator, "contains");
    assert_eq!(converted.access_rules[0].value, "waf-admins");
    assert_eq!(converted.auth_mode, proto_cfg.auth_mode);
}

/// Copy-on-write snapshot economics: cloning a `CachedRules` — what
/// every rcu update does first — must share the registry and the
/// cache settings by pointer and reuse the domain-index strings,
/// not duplicate them. This is the regression guard for the
/// "large-bundle swap transiently doubles memory" issue: the clone
/// stays O(map headers + reference counts) regardless of how many
/// domains and policies are registered.
#[test]
fn cached_rules_clone_shares_the_heavy_fields() {
    let rules = CachedRules {
        server_header: None,
        upstream_pq_mode: String::new(),
        tunnels: Arc::new(Vec::new()),
        tunnel_settings: None,
        sites: HashMap::new(),
        domain_index: HashMap::from([
            (Arc::from("example.com"), Arc::from("site-1")),
            (Arc::from("*.example.net"), Arc::from("site-1")),
        ]),
        failover_registry: Arc::new(HashMap::from([(
            "example.com".to_string(),
            FailoverMode::Closed,
        )])),
        global_fail_open: None,
        global_cache: Some(Arc::new(GlobalCacheSettings {
            max_space_mb: Some(512),
            ..Default::default()
        })),
        origin_verify_cert: None,
        client_max_body_size: None,
        log_settings: None,
        updated_at: Utc::now(),
        config_hash: Arc::from("abc"),
    };
    let clone = rules.clone();
    assert!(
        Arc::ptr_eq(&rules.failover_registry, &clone.failover_registry),
        "the registry must move by pointer, not by map copy"
    );
    assert!(
        rules
            .global_cache
            .as_ref()
            .zip(clone.global_cache.as_ref())
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b)),
        "the cache settings must move by pointer"
    );
    for (key, value) in &rules.domain_index {
        assert!(
            clone
                .domain_index
                .get(key.as_ref())
                .is_some_and(|cloned| Arc::ptr_eq(value, cloned)),
            "domain-index entries must be shared, not re-allocated"
        );
    }
}

#[test]
fn failover_registry_covers_alternate_domains() {
    use proto::SitePolicy;
    let policies = [SitePolicy {
        domain: "example.com".to_string(),
        alternate_domains: vec!["m.example.com".to_string()],
        mode: proto::FailoverMode::FailoverClosed as i32,
    }];
    let registry = failover_registry_from(&policies);
    assert_eq!(registry.get("example.com"), Some(&FailoverMode::Closed));
    assert_eq!(registry.get("m.example.com"), Some(&FailoverMode::Closed));
    assert_eq!(registry.get("other.example.com"), None);
}

/// The watcher records why a reload failed and clears it when one goes
/// through; the heartbeat ships the detail bounded.
#[test]
fn config_apply_error_is_recorded_bounded_and_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    assert_eq!(cache.config_apply_error(), "");

    cache.set_config_apply_error(Some("upstreams: no such host".into()));
    assert_eq!(cache.config_apply_error(), "upstreams: no such host");

    cache.set_config_apply_error(Some("x".repeat(1000)));
    assert_eq!(cache.config_apply_error().chars().count(), 301);

    cache.set_config_apply_error(None);
    assert_eq!(cache.config_apply_error(), "");
}
