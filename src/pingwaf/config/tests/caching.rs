use super::*;

fn enabled_cache_rule(disk_quota_mb: u32) -> AgentCacheRule {
    AgentCacheRule {
        id: "rule-1".to_string(),
        name: "static".to_string(),
        match_expression: String::new(),
        edge_ttl_seconds: 300,
        browser_ttl_seconds: 60,
        disk_quota_mb,
        cache_eligible: true,
        cache_key_headers: Vec::new(),
        respect_origin_headers: true,
        stale_while_revalidate_seconds: 0,
        enabled: true,
    }
}

#[test]
fn cache_plugin_conf_follows_global_settings() {
    // Defaults (no global_cache): the historical shape — 16 MiB cap, no
    // budget, no fallback TTL.
    let mut site = site_rules("site1", "a.example.com");
    site.cache_rules = vec![enabled_cache_rule(0)];
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let mut cached = one_site_cache(site);
    let config = cached_rules_to_pingap_config(
        &cached,
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let cache_conf =
        config.plugins.get(CACHE_PLUGIN_NAME).expect("cache plugin");
    assert_eq!(
        cache_conf.get("max_file_size").and_then(|v| v.as_str()),
        Some("16mb")
    );
    assert_eq!(
        cache_conf.get("directory").and_then(|v| v.as_str()),
        Some("/tmp/pingwaf-test-cache")
    );
    assert_eq!(cache_conf.get("max_ttl"), None);

    // Global settings: cap, budget and fallback TTL all land in the
    // generated configuration.
    cached.global_cache = Some(std::sync::Arc::new(GlobalCacheSettings {
        max_file_size_mb: Some(64),
        max_space_mb: Some(2048),
        master_enabled: Some(true),
        default_edge_ttl_seconds: Some(600),
    }));
    let config = cached_rules_to_pingap_config(
        &cached,
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let cache_conf =
        config.plugins.get(CACHE_PLUGIN_NAME).expect("cache plugin");
    assert_eq!(
        cache_conf.get("max_file_size").and_then(|v| v.as_str()),
        Some("64mb")
    );
    assert_eq!(
        cache_conf.get("directory").and_then(|v| v.as_str()),
        Some("/tmp/pingwaf-test-cache?max_size=2048mb")
    );
    assert_eq!(
        cache_conf.get("max_ttl").and_then(|v| v.as_str()),
        Some("600s")
    );

    // Master switch off: no cache plugin at all, not even in locations.
    cached.global_cache = Some(std::sync::Arc::new(GlobalCacheSettings {
        master_enabled: Some(false),
        ..Default::default()
    }));
    let config = cached_rules_to_pingap_config(
        &cached,
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    assert!(!config.plugins.contains_key(CACHE_PLUGIN_NAME));
    for loc in config.locations.values() {
        let plugins = loc.plugins.as_deref().unwrap_or(&[]);
        assert!(
            !plugins.iter().any(|name| name == CACHE_PLUGIN_NAME),
            "master-off must drop the cache plugin from locations"
        );
    }
}

fn cache_rule(enabled: bool) -> pingwaf_agent::cache::CacheRule {
    pingwaf_agent::cache::CacheRule {
        id: "cr1".to_string(),
        name: "static assets".to_string(),
        match_expression: r#"path starts_with "/assets/""#.to_string(),
        edge_ttl_seconds: 300,
        browser_ttl_seconds: 60,
        disk_quota_mb: 0,
        cache_eligible: true,
        cache_key_headers: vec![],
        respect_origin_headers: true,
        stale_while_revalidate_seconds: 0,
        enabled,
    }
}

#[test]
fn cache_plugin_is_wired_when_a_site_has_cache_rules() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    site.cache_rules = vec![cache_rule(true)];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/var/lib/pingwaf/cache"),
    )
    .expect("config should build");

    let conf = config
        .plugins
        .get("pingwaf:cache")
        .expect("cache plugin must be present");
    assert_eq!(conf.get("category").and_then(|v| v.as_str()), Some("cache"));
    assert_eq!(
        conf.get("directory").and_then(|v| v.as_str()),
        Some("/var/lib/pingwaf/cache")
    );
    for (name, loc) in &config.locations {
        assert_eq!(
            loc.plugins.as_deref(),
            Some(
                [
                    "pingwaf:waf".to_string(),
                    "pingwaf:challenge".to_string(),
                    "pingwaf:rewrite".to_string(),
                    "pingwaf:error_page".to_string(),
                    "pingwaf:cache".to_string(),
                ]
                .as_slice()
            ),
            "location {name} must reference the cache plugin"
        );
    }
}

#[test]
fn response_compression_follows_the_site_setting_on_all_routes() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    site.routes = vec![route("assets", "prefix", "/assets", "pool1")];

    for enabled in [false, true, false] {
        if enabled || site.cache_settings.is_some() {
            site.cache_settings =
                Some(pingwaf_agent::cache::SiteCacheSettings {
                    response_compression_enabled: enabled,
                    ..Default::default()
                });
        }
        let config = cached_rules_to_pingap_config(
            &one_site_cache(site.clone()),
            Path::new("/var/lib/pingwaf/cache"),
        )
        .expect("config should build");
        assert_eq!(config.locations.len(), 2);
        for (name, location) in &config.locations {
            let plugins = location.plugins.as_ref().expect("site plugins");
            assert_eq!(
                plugins.iter().any(|plugin| plugin == "pingap:compression"),
                enabled,
                "location {name} must follow the site's compression setting"
            );
            assert!(!plugins.iter().any(|plugin| plugin == CACHE_PLUGIN_NAME));
        }
    }
}

/// The image optimizer is a per-site plugin: present only when the site
/// enabled it, registered under a site-scoped name, and wired into the
/// site's own locations behind the cache.
#[cfg(feature = "imageoptim")]
#[test]
fn image_optimization_plugin_follows_the_site_policy() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    site.cache_rules = vec![cache_rule(true)];

    // Unconfigured: no plugin, and no location references one.
    let plain = cached_rules_to_pingap_config(
        &one_site_cache(site.clone()),
        Path::new("/var/lib/pingwaf/cache"),
    )
    .expect("config should build");
    assert!(!plain.plugins.contains_key("site1_image_optim"));

    // Disabled policy: still nothing.
    let mut disabled = site.clone();
    disabled.cache_settings = Some(pingwaf_agent::cache::SiteCacheSettings {
        image_optimization: Some(pingwaf_agent::cache::ImageOptimization {
            enabled: false,
            formats: vec!["webp".to_string()],
            png_quality: 90,
            jpeg_quality: 80,
            avif_quality: 75,
            webp_quality: 80,
            avif_speed: 3,
        }),
        ..Default::default()
    });
    let off = cached_rules_to_pingap_config(
        &one_site_cache(disabled),
        Path::new("/var/lib/pingwaf/cache"),
    )
    .expect("config should build");
    assert!(!off.plugins.contains_key("site1_image_optim"));

    // Enabled: the plugin carries the site's formats and qualities, and
    // every site location references it after the cache.
    let mut enabled = site;
    enabled.cache_settings = Some(pingwaf_agent::cache::SiteCacheSettings {
        image_optimization: Some(pingwaf_agent::cache::ImageOptimization {
            enabled: true,
            formats: vec!["avif".to_string(), "webp".to_string()],
            png_quality: 91,
            jpeg_quality: 82,
            avif_quality: 73,
            webp_quality: 82,
            avif_speed: 5,
        }),
        ..Default::default()
    });
    let config = cached_rules_to_pingap_config(
        &one_site_cache(enabled),
        Path::new("/var/lib/pingwaf/cache"),
    )
    .expect("config should build");
    let conf = config
        .plugins
        .get("site1_image_optim")
        .expect("image optimization plugin must be present");
    assert_eq!(
        conf.get("category").and_then(|value| value.as_str()),
        Some("image_optim")
    );
    assert_eq!(
        conf.get("output_types").and_then(|value| value.as_str()),
        Some("avif,webp")
    );
    assert_eq!(
        conf.get("png_quality").and_then(|value| value.as_integer()),
        Some(91)
    );
    assert_eq!(
        conf.get("avif_speed").and_then(|value| value.as_integer()),
        Some(5)
    );
    assert_eq!(
        conf.get("webp_quality")
            .and_then(|value| value.as_integer()),
        Some(82)
    );
    for (name, loc) in &config.locations {
        let plugins = loc.plugins.clone().unwrap_or_default();
        assert!(
            plugins.contains(&"site1_image_optim".to_string()),
            "location {name} must reference the image optimizer"
        );
        let cache = plugins.iter().position(|plugin| plugin == "pingwaf:cache");
        let optim = plugins
            .iter()
            .position(|plugin| plugin == "site1_image_optim");
        assert!(
            cache < optim,
            "the optimizer must run after the cache on {name}"
        );
    }
}

#[test]
fn cache_plugin_is_absent_without_enabled_cache_rules() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    // Disabled rules must not pull the plugin in.
    site.cache_rules = vec![cache_rule(false)];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/var/lib/pingwaf/cache"),
    )
    .expect("config should build");

    assert!(!config.plugins.contains_key("pingwaf:cache"));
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
            "location {name} must not reference the cache plugin"
        );
    }
}

#[test]
fn cache_plugin_is_wired_by_the_type_policy_alone() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    site.cache_settings = Some(pingwaf_agent::cache::SiteCacheSettings {
        type_policy: Some(pingwaf_agent::cache::CacheTypePolicy {
            web_assets: Some(pingwaf_agent::cache::CacheTypeCategory {
                enabled: true,
                edge_ttl_seconds: 3600,
                browser_ttl_seconds: 60,
                extensions: vec!["css".to_string()],
            }),
            ..Default::default()
        }),
        ..Default::default()
    });
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    assert!(
        config.plugins.contains_key(CACHE_PLUGIN_NAME),
        "an enabled classification preset must enable the cache plugin"
    );
}

#[test]
fn cache_plugin_is_absent_when_every_policy_category_is_disabled() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    site.cache_settings = Some(pingwaf_agent::cache::SiteCacheSettings {
        type_policy: Some(pingwaf_agent::cache::CacheTypePolicy {
            web_assets: Some(pingwaf_agent::cache::CacheTypeCategory {
                enabled: false,
                edge_ttl_seconds: 3600,
                browser_ttl_seconds: 60,
                extensions: vec!["css".to_string()],
            }),
            ..Default::default()
        }),
        ..Default::default()
    });
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    assert!(!config.plugins.contains_key(CACHE_PLUGIN_NAME));
}
