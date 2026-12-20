use super::*;

#[tokio::test]
async fn response_rate_lifecycle_request_without_response() {
    let (_guard, _agent, _dir) = install_rate_agent(vec![response_rate_rule(
        "rl-response-no-origin",
        proto::WafAction::Block,
    )])
    .await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    for _ in 0..5 {
        assert!(
            run_response_rate_request(&plugin, "203.0.113.20", "/", &[],).await
                == RequestPluginResult::Continue
        );
    }

    assert_eq!(plugin.rate_counters.len(), 0);
}

#[tokio::test]
async fn response_rate_lifecycle_nonmatching_status() {
    let (_guard, _agent, _dir) = install_rate_agent(vec![response_rate_rule(
        "rl-response-status",
        proto::WafAction::Block,
    )])
    .await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    for status in [200, 301, 403, 500, 503] {
        assert!(
            run_response_rate_request(&plugin, "203.0.113.21", "/", &[status],)
                .await
                == RequestPluginResult::Continue
        );
    }

    assert_eq!(plugin.rate_counters.len(), 0);
}

#[tokio::test]
async fn response_rate_lifecycle_threshold_and_block() {
    let (_guard, agent, _dir) = install_rate_agent(vec![response_rate_rule(
        "rl-response-block",
        proto::WafAction::Block,
    )])
    .await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // First response reaches the threshold.
    assert!(
        run_response_rate_request(&plugin, "203.0.113.22", "/", &[404],).await
            == RequestPluginResult::Continue
    );

    // Second response exceeds the threshold but is not blocked.
    assert!(
        run_response_rate_request(&plugin, "203.0.113.22", "/", &[404],).await
            == RequestPluginResult::Continue
    );

    // Detection is reported immediately, without another request.
    let event = agent.client.pop_log().await.unwrap();

    assert_eq!("rl-response-block", event.waf_rule_id);
    assert_eq!("monitor", event.waf_action);

    // The next matching request is mitigated.
    let result =
        run_response_rate_request(&plugin, "203.0.113.22", "/", &[]).await;

    let RequestPluginResult::Respond(response) = result else {
        panic!("expected response rate mitigation");
    };

    assert_eq!(429, response.status.as_u16());

    // A different client remains unaffected.
    assert!(
        run_response_rate_request(&plugin, "203.0.113.23", "/", &[200],).await
            == RequestPluginResult::Continue
    );
}

#[tokio::test]
async fn response_rate_lifecycle_duplicate_callback() {
    let (_guard, _agent, _dir) = install_rate_agent(vec![response_rate_rule(
        "rl-response-duplicate",
        proto::WafAction::Block,
    )])
    .await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    assert!(
        run_response_rate_request(
            &plugin,
            "203.0.113.24",
            "/",
            &[404, 404, 404],
        )
        .await
            == RequestPluginResult::Continue
    );

    assert_eq!(plugin.rate_counters.len(), 1);

    let count = plugin
        .rate_counters
        .map
        .iter()
        .next()
        .unwrap()
        .value()
        .count;

    assert_eq!(count, 1);

    // Duplicate callbacks must not activate mitigation.
    assert!(
        run_response_rate_request(&plugin, "203.0.113.24", "/", &[],).await
            == RequestPluginResult::Continue
    );
}

#[tokio::test]
async fn response_rate_lifecycle_informational_response() {
    let (_guard, _agent, _dir) = install_rate_agent(vec![response_rate_rule(
        "rl-response-informational",
        proto::WafAction::Block,
    )])
    .await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    assert!(
        run_response_rate_request(
            &plugin,
            "203.0.113.25",
            "/",
            &[100, 103, 404],
        )
        .await
            == RequestPluginResult::Continue
    );

    assert_eq!(plugin.rate_counters.len(), 1);

    let count = plugin
        .rate_counters
        .map
        .iter()
        .next()
        .unwrap()
        .value()
        .count;

    assert_eq!(count, 1);
}

#[tokio::test]
async fn response_rate_lifecycle_log_only() {
    let (_guard, agent, _dir) = install_rate_agent(vec![response_rate_rule(
        "rl-response-log",
        proto::WafAction::Log,
    )])
    .await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    for _ in 0..2 {
        assert!(
            run_response_rate_request(&plugin, "203.0.113.26", "/", &[404],)
                .await
                == RequestPluginResult::Continue
        );
    }

    let event = agent.client.pop_log().await.unwrap();

    assert_eq!("rl-response-log", event.waf_rule_id);
    assert_eq!("monitor", event.waf_action);

    // Log action must never prevent requests reaching the origin.
    for _ in 0..3 {
        assert!(
            run_response_rate_request(&plugin, "203.0.113.26", "/", &[200],)
                .await
                == RequestPluginResult::Continue
        );
    }
}

#[tokio::test]
async fn response_rate_lifecycle_exception_expression() {
    let mut rule =
        response_rate_rule("rl-response-exception", proto::WafAction::Block);

    rule.exception_expression =
        r#"http.request.uri.path eq "/excluded""#.to_string();

    let (_guard, _agent, _dir) = install_rate_agent(vec![rule]).await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    for _ in 0..5 {
        assert!(
            run_response_rate_request(
                &plugin,
                "203.0.113.27",
                "/excluded",
                &[404],
            )
            .await
                == RequestPluginResult::Continue
        );
    }

    assert_eq!(plugin.rate_counters.len(), 0);

    assert!(
        run_response_rate_request(&plugin, "203.0.113.27", "/other", &[404],)
            .await
            == RequestPluginResult::Continue
    );

    assert_eq!(plugin.rate_counters.len(), 1);
}

#[tokio::test]
async fn response_rate_lifecycle_disabled_rule() {
    let mut rule =
        response_rate_rule("rl-response-disabled", proto::WafAction::Block);

    rule.response_enabled = false;

    let (_guard, _agent, _dir) = install_rate_agent(vec![rule]).await;

    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    for _ in 0..5 {
        assert!(
            run_response_rate_request(&plugin, "203.0.113.28", "/", &[404],)
                .await
                == RequestPluginResult::Continue
        );
    }

    assert_eq!(plugin.rate_counters.len(), 0);
}
