use super::*;

/// Pushes a single-site config whose WAF engine runs in the given proto
/// mode (0=off, 1=monitor, 2=block).
async fn install_agent_with_site_mode(
    waf_mode: i32,
    auto_ban: Option<proto::WafAutoBan>,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    let installed = install_test_agent().await;
    installed
        .1
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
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
                        enabled: true,
                        mode: waf_mode,
                        auto_ban,
                        custom_rules: vec![proto::WafRule {
                            id: "auto-ban-test".into(),
                            name: "Auto ban test".into(),
                            expression: r#"http.request.uri.path eq "/waf-auto-ban-test""#.into(),
                            action: proto::WafAction::Block as i32,
                            mode: proto::WafMode::Block as i32,
                            severity: 1,
                            enabled: true,
                            ..Default::default()
                        }],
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
            ..Default::default()
        })
        .unwrap();
    installed
}

/// A WAF auto-block is an artifact of the engine's block-mode
/// configuration: once the site switches to monitor, the stale entry must
/// not keep refusing clients. Rate-limit blocks keep enforcing.
#[tokio::test]
async fn test_waf_auto_block_skipped_in_site_monitor_mode() {
    let (_guard, agent, _dir) = install_agent_with_site_mode(1, None).await; // monitor
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // Left over from the site's block-mode era: skipped now.
    agent.block_ip("site-1", "203.0.113.7", None, "waf: stale rule");
    assert!(
        run_request(&plugin, "203.0.113.7").await
            == RequestPluginResult::Continue
    );

    // A rate-limit block is its own policy: still enforced.
    agent.block_ip(
        "site-1",
        "203.0.113.8",
        None,
        "rate limit: login brute force",
    );
    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "203.0.113.8").await
    else {
        panic!("expected the rate-limit block to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
}

/// Under observation mode the engine produces no new blocks, so WAF
/// auto-blocks must not silently keep refusing clients either.
#[tokio::test]
async fn test_waf_auto_block_skipped_under_observation() {
    let (_guard, agent, _dir) = install_test_agent().await;
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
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
                        enabled: true,
                        mode: 2, // block
                        ..Default::default()
                    }),
                    observation_mode: true,
                    ..Default::default()
                }),
                trust_proxy_headers: false,
                trusted_header: String::new(),
                trust_last_hop: false,
                trusted_proxy_ranges: Vec::new(),
                downstream_timeout_secs: 60,
                forwarded_headers: 0,
            }],
            ..Default::default()
        })
        .unwrap();
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    agent.block_ip("site-1", "203.0.113.7", None, "waf: stale rule");
    assert!(
        run_request(&plugin, "203.0.113.7").await
            == RequestPluginResult::Continue
    );
}

/// In enforcing block mode a WAF auto-block keeps refusing the client at
/// the edge — the behavior the previous two tests guard the downgrade
/// against.
#[tokio::test]
async fn test_waf_auto_block_enforced_in_block_mode() {
    let (_guard, agent, _dir) = install_agent_with_site_mode(2, None).await; // block
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    agent.block_ip("site-1", "203.0.113.7", None, "waf: fresh rule");
    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "203.0.113.7").await
    else {
        panic!("expected the auto-block to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
}

#[tokio::test]
async fn test_waf_auto_ban_threshold_and_unblock() {
    let policy = proto::WafAutoBan {
        enabled: true,
        threshold: 2,
        ..proto::WafAutoBan::RECOMMENDED
    };
    let (_guard, agent, _dir) =
        install_agent_with_site_mode(2, Some(policy)).await;
    let cache = &agent.rule_cache;
    let ip = "203.0.113.7";
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();
    let send_match =
        || run_path_request_from(&plugin, "/waf-auto-ban-test", ip);
    assert!(
        matches!(send_match().await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
    );
    assert!(!cache.is_ip_blocked("site-1", ip));
    assert!(
        matches!(send_match().await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
    );
    let expiry = cache.blocked_expires_at("site-1", ip);
    assert!(expiry.flatten().is_some());
    assert!(
        matches!(run_request(&plugin, ip).await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
    );
    assert_eq!(cache.blocked_expires_at("site-1", ip), expiry);
    cache.unblock_ip("site-1", ip);
    assert!(
        matches!(send_match().await, RequestPluginResult::Respond(resp) if resp.status == http::StatusCode::FORBIDDEN)
    );
    assert!(!cache.is_ip_blocked("site-1", ip));
}

/// Builds one request with an explicit path and optional cookie header.
async fn run_path_request(
    plugin: &WafPlugin,
    path: &str,
    cookie: Option<&str>,
) -> RequestPluginResult {
    let cookie_line = cookie
        .map(|value| format!("Cookie: {value}\r\n"))
        .unwrap_or_default();
    let input_header = format!(
        "GET {path} HTTP/1.1\r\nHost: example.com\r\n{cookie_line}\r\n"
    );
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    plugin
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap()
}

/// An engine Challenge verdict must not re-challenge a client that
/// already holds a valid clearance: the challenge would loop forever.
#[tokio::test]
async fn test_engine_challenge_skipped_with_valid_clearance() {
    let (_guard, _agent, _dir) = install_test_agent().await;
    _agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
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
                        enabled: true,
                        mode: 2, // block
                        custom_rules: vec![proto::WafRule {
                            id: "challenge-admin".to_string(),
                            name: "challenge /admin".to_string(),
                            description: String::new(),
                            expression: r#"
                                http.request.uri.path starts_with "/admin"
                            "#
                            .to_string(),
                            action: proto::WafAction::Challenge as i32,
                            severity: 1,
                            tags: vec!["custom".to_string()],
                            enabled: true,
                            mode: 2,
                            priority: 0,
                        }],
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
            ..Default::default()
        })
        .unwrap();
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // Without a clearance the challenge page answers.
    let RequestPluginResult::Respond(resp) =
        run_path_request_from(&plugin, "/admin", "10.1.1.1").await
    else {
        panic!("expected the challenge page");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

    // With a valid clearance for this site the same request passes.
    let secret = resolve_cookie_secret("");
    let manager = CookieManager::new(secret.as_bytes(), 3600);
    let cookie = manager.issue_clearance(
        ClearanceLevel::NonInteractive,
        "example.com",
        "fingerprint",
    );
    assert!(
        run_path_request(
            &plugin,
            "/admin",
            Some(&format!("{CLEARANCE_COOKIE_NAME}={cookie}"))
        )
        .await
            == RequestPluginResult::Continue
    );

    // A clearance earned on another site must not exempt this one: the
    // cookie's site id is checked against the request's site.
    let other = manager.issue_clearance(
        ClearanceLevel::NonInteractive,
        "other.example",
        "fingerprint",
    );
    let RequestPluginResult::Respond(resp) = run_path_request(
        &plugin,
        "/admin",
        Some(&format!("{CLEARANCE_COOKIE_NAME}={other}")),
    )
    .await
    else {
        panic!("expected the cross-site clearance to be rejected");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
}
