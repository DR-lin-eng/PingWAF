use super::*;

/// An allow rule above a catch-all block rule yields a whitelist: the
/// listed IP passes, everything else is answered with 403.
#[tokio::test]
async fn test_ip_access_rules_whitelist() {
    let (_guard, _agent, _dir) = install_whitelist_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // The allow rule is scoped to /admin: the whitelisted client passes
    // there ...
    assert!(
        run_path_request_from(&plugin, "/admin", "10.1.1.1").await
            == RequestPluginResult::Continue
    );
    // ... but the same client falls through to the catch-all block rule
    // outside that path.
    let RequestPluginResult::Respond(resp) =
        run_path_request_from(&plugin, "/", "10.1.1.1").await
    else {
        panic!("expected the catch-all rule to answer outside /admin");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "203.0.113.7").await
    else {
        panic!("expected the catch-all rule to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
}

/// A matching block rule is enforced even when the site has no WAF engine
/// of its own: access restrictions are not gated on the managed rules.
#[tokio::test]
async fn test_ip_access_rule_applies_with_waf_disabled() {
    let (_guard, agent, _dir) = install_test_agent().await;
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            ip_groups: Vec::new(),
            upstream_pq_mode: String::new(),
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "example".to_string(),
                domain: "example.com".to_string(),
                alternate_domains: Vec::new(),
                status: 0,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    waf: Some(proto::WafConfig {
                        enabled: false,
                        ..Default::default()
                    }),
                    ip_access_rules: vec![proto::IpAccessRule {
                        group_key: String::new(),
                        id: "block-crawlers".to_string(),
                        name: "block crawlers".to_string(),
                        ip_ranges: vec!["192.0.2.0/24".to_string()],
                        action: proto::IpAccessAction::IpAccessChallenge as i32,
                        note: String::new(),
                        enabled: true,
                        path: String::new(),
                        match_type: proto::PathMatchType::PathMatchPrefix
                            as i32,
                    }],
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

    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "192.0.2.9").await
    else {
        panic!("expected the challenge rule to answer");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

    assert!(
        run_request(&plugin, "198.51.100.4").await
            == RequestPluginResult::Continue
    );
}

/// A geo policy denies a client whose country is on the blocked list, and
/// the denial carries the country on the emitted security event.
#[tokio::test]
async fn test_geo_rule_blocks_listed_country() {
    LazyLock::force(&GEO_DB);
    let country = lookup_country_addr("8.8.8.8".parse().unwrap())
        .expect("embedded db resolves 8.8.8.8");

    let (_guard, agent, _dir) = install_test_agent().await;
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            ip_groups: Vec::new(),
            upstream_pq_mode: String::new(),
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "example".to_string(),
                domain: "example.com".to_string(),
                alternate_domains: Vec::new(),
                status: 0,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    geo: Some(proto::GeoConfig {
                        enabled: true,
                        blocked_countries: vec![country.clone()],
                        action: proto::WafAction::Block as i32,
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

    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "8.8.8.8").await
    else {
        panic!("expected the geo rule to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

    let event = agent.client.pop_log().await.unwrap();
    assert_eq!(country, event.country_code);
    assert_eq!("geo_restriction", event.waf_rule_id);
}
