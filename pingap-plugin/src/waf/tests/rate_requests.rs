use super::*;

/// Builds one GET request with an explicit path and optional cookie.
async fn run_rate_request(
    plugin: &WafPlugin,
    client_ip: &str,
    path: &str,
    cookie: Option<&str>,
) -> RequestPluginResult {
    let cookie_line = cookie
        .map(|value| format!("Cookie: {value}\r\n"))
        .unwrap_or_default();
    let input_header = format!(
        "GET {path} HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\n{cookie_line}\r\n"
    );
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some(client_ip.to_string());
    plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap()
}

#[tokio::test]
async fn rate_limit_expression_matches_named_ip_group() {
    let rule = rate_rule(
        "rl-ip-group",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        r#"ip.src in ip.src.group("trusted_networks")"#,
        1,
        proto::WafAction::Block,
        60,
    );
    let ip_groups = vec![proto::IpGroupSnapshot {
        group_key: "trusted_networks".to_string(),
        ip_ranges: vec!["203.0.113.0/24".to_string()],
    }];
    let (_guard, _agent, _dir) =
        install_rate_agent_with_groups(vec![rule], ip_groups).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    assert!(
        run_rate_request(&plugin, "203.0.113.9", "/", None).await
            == RequestPluginResult::Continue
    );
    let RequestPluginResult::Respond(response) =
        run_rate_request(&plugin, "203.0.113.9", "/", None).await
    else {
        panic!("trusted group member should be rate limited");
    };
    assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, response.status);

    // An address outside the group must not be counted by this rule.
    for _ in 0..3 {
        assert!(
            run_rate_request(&plugin, "198.51.100.7", "/", None).await
                == RequestPluginResult::Continue
        );
    }
}

#[tokio::test]
async fn rate_limit_named_ip_group_exception_skips_counting() {
    let mut rule = rate_rule(
        "rl-ip-group-exception",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        1,
        proto::WafAction::Block,
        60,
    );
    rule.exception_expression =
        r#"ip.src in ip.src.group("trusted_networks")"#.to_string();
    let ip_groups = vec![proto::IpGroupSnapshot {
        group_key: "trusted_networks".to_string(),
        ip_ranges: vec!["203.0.113.0/24".to_string()],
    }];
    let (_guard, _agent, _dir) =
        install_rate_agent_with_groups(vec![rule], ip_groups).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // Members of the exception group never consume the rule's counter.
    for _ in 0..3 {
        assert_eq!(
            RequestPluginResult::Continue,
            run_rate_request(&plugin, "203.0.113.9", "/", None).await
        );
    }

    // A non-member is still subject to the rate limit.
    assert_eq!(
        RequestPluginResult::Continue,
        run_rate_request(&plugin, "198.51.100.7", "/", None).await
    );
    let RequestPluginResult::Respond(response) =
        run_rate_request(&plugin, "198.51.100.7", "/", None).await
    else {
        panic!("non-member should be rate limited");
    };
    assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, response.status);
}

#[tokio::test]
async fn rate_limit_not_in_named_ip_group_supports_ipv6() {
    let rule = rate_rule(
        "rl-ip-group-not-in-v6",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        r#"ip.src not in ip.src.group("blocked_ipv6")"#,
        1,
        proto::WafAction::Block,
        60,
    );
    let ip_groups = vec![proto::IpGroupSnapshot {
        group_key: "blocked_ipv6".to_string(),
        ip_ranges: vec!["2001:db8::/32".to_string()],
    }];
    let (_guard, _agent, _dir) =
        install_rate_agent_with_groups(vec![rule], ip_groups).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // IPv6 addresses inside the group are excluded by "not in".
    for _ in 0..3 {
        assert_eq!(
            RequestPluginResult::Continue,
            run_rate_request(&plugin, "2001:db8::1", "/", None).await
        );
    }

    // An IPv6 address outside the group is counted and rate limited.
    assert_eq!(
        RequestPluginResult::Continue,
        run_rate_request(&plugin, "2001:4860:4860::8888", "/", None).await
    );
    let RequestPluginResult::Respond(response) =
        run_rate_request(&plugin, "2001:4860:4860::8888", "/", None).await
    else {
        panic!("IPv6 non-member should be rate limited");
    };
    assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, response.status);
}

/// A block action answers the third request over the threshold with 429
/// while other IPs keep their own counters.
#[tokio::test]
async fn test_rate_limit_blocks_over_threshold() {
    let (_guard, _agent, _dir) = install_rate_agent(vec![rate_rule(
        "rl-block",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        2,
        proto::WafAction::Block,
        60,
    )])
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    assert!(
        run_rate_request(&plugin, "203.0.113.9", "/", None).await
            == RequestPluginResult::Continue
    );
    assert!(
        run_rate_request(&plugin, "203.0.113.9", "/", None).await
            == RequestPluginResult::Continue
    );
    let RequestPluginResult::Respond(resp) =
        run_rate_request(&plugin, "203.0.113.9", "/", None).await
    else {
        panic!("expected the rate limit to answer");
    };
    assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, resp.status);

    // Another client IP is unaffected.
    assert!(
        run_rate_request(&plugin, "203.0.113.10", "/", None).await
            == RequestPluginResult::Continue
    );
}

/// The path characteristic splits counters and the expression restricts
/// which requests a rule counts at all.
#[tokio::test]
async fn test_rate_limit_path_and_expression() {
    let (_guard, _agent, _dir) = install_rate_agent(vec![rate_rule(
        "rl-api",
        vec![
            proto::RateLimitCharacteristics::RateLimitCharIp,
            proto::RateLimitCharacteristics::RateLimitCharPath,
        ],
        r#"http.request.uri.path starts_with "/api/""#,
        1,
        proto::WafAction::Block,
        0,
    )])
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // First hit counts, second trips, a different path keeps its own
    // counter and requests outside /api/ are never counted.
    assert!(
        run_rate_request(&plugin, "203.0.113.11", "/api/list", None).await
            == RequestPluginResult::Continue
    );
    let RequestPluginResult::Respond(resp) =
        run_rate_request(&plugin, "203.0.113.11", "/api/list", None).await
    else {
        panic!("expected the rate limit to answer");
    };
    assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, resp.status);

    // The tripped client is refused at the edge for the retry window:
    // even an uncounted path is answered without reaching the counters.
    let RequestPluginResult::Respond(resp) =
        run_rate_request(&plugin, "203.0.113.11", "/other", None).await
    else {
        panic!("expected the edge block to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

    // A fresh client proves the path characteristic splits counters
    // (/api/detail keeps counting from zero) and the expression keeps
    // non-/api/ requests out of the rule entirely.
    assert!(
        run_rate_request(&plugin, "203.0.113.15", "/api/list", None).await
            == RequestPluginResult::Continue
    );
    assert!(
        run_rate_request(&plugin, "203.0.113.15", "/api/detail", None).await
            == RequestPluginResult::Continue
    );
    assert!(
        run_rate_request(&plugin, "203.0.113.15", "/other", None).await
            == RequestPluginResult::Continue
    );
    assert!(
        run_rate_request(&plugin, "203.0.113.15", "/other", None).await
            == RequestPluginResult::Continue
    );
}

/// The log action ships a security event but lets the request continue.
#[tokio::test]
async fn test_rate_limit_log_action_records_event() {
    let (_guard, agent, _dir) = install_rate_agent(vec![rate_rule(
        "rl-log",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        1,
        proto::WafAction::Log,
        0,
    )])
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    assert!(
        run_rate_request(&plugin, "203.0.113.12", "/", None).await
            == RequestPluginResult::Continue
    );
    assert!(
        run_rate_request(&plugin, "203.0.113.12", "/", None).await
            == RequestPluginResult::Continue
    );
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("rl-log", event.waf_rule_id);
    assert_eq!("monitor", event.waf_action);
}

/// The challenge action serves the JS challenge; a client holding a valid
/// clearance cookie is exempt and keeps passing.
#[tokio::test]
async fn test_rate_limit_challenge_and_clearance() {
    let (_guard, _agent, _dir) = install_rate_agent(vec![rate_rule(
        "rl-challenge",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        1,
        proto::WafAction::Challenge,
        60,
    )])
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // The second request trips and receives the challenge page.
    assert!(
        run_rate_request(&plugin, "203.0.113.13", "/", None).await
            == RequestPluginResult::Continue
    );
    let RequestPluginResult::Respond(resp) =
        run_rate_request(&plugin, "203.0.113.13", "/", None).await
    else {
        panic!("expected the challenge to answer");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

    // A solved clearance exempts the client: the rule neither counts nor
    // stops it, even though the counter is already over the threshold.
    let secret = resolve_cookie_secret("");
    let manager = CookieManager::new(secret.as_bytes(), 3600);
    let cookie = manager.issue_clearance(
        ClearanceLevel::NonInteractive,
        "example.com",
        "fingerprint",
    );
    assert!(
        run_rate_request(
            &plugin,
            "203.0.113.13",
            "/",
            Some(&format!("{CLEARANCE_COOKIE_NAME}={cookie}"))
        )
        .await
            == RequestPluginResult::Continue
    );
}
