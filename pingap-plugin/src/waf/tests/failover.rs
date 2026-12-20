use super::*;

/// An edge configured to fail closed refuses hosts without synced rules
/// while its control plane is unreachable and reports each refusal;
/// fail-open edges (the default) and hosts with synced rules are
/// unaffected. The test agent never connects, so it stays permanently
/// "disconnected".
#[tokio::test]
async fn test_fail_closed_when_disconnected() {
    // Baseline: the default fail-open agent is also permanently
    // disconnected, and the unknown host still falls through to the
    // base engine.
    {
        let (_guard, _agent, _dir) = install_test_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        assert!(
            run_request(&plugin, "203.0.113.7").await
                == RequestPluginResult::Continue
        );
    }

    // Flipping to fail-closed turns the same miss into a refusal.
    let dir = tempfile::tempdir().unwrap();
    let config = AgentConfig {
        cache_dir: dir.path().to_string_lossy().to_string(),
        fail_open: false,
        ..Default::default()
    };
    let (_guard, agent, _dir) = install_test_agent_with(config, dir).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "203.0.113.7").await
    else {
        panic!("expected the fail-closed edge to refuse the request");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
    let retry_after = resp.headers.as_ref().and_then(|headers| {
        headers
            .iter()
            .find(|(name, _)| name.as_str() == "retry-after")
            .map(|(_, value)| value.to_str().unwrap_or_default().to_string())
    });
    assert_eq!(Some("30".to_string()), retry_after);

    // The refusal ships an access row plus a `fail_closed` security
    // event.
    let access = agent.client.pop_log().await.unwrap();
    assert_eq!(503, access.response_status);
    assert_eq!(String::new(), access.waf_event_type);
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("fail_closed", event.waf_event_type);
    assert_eq!("block", event.waf_action);
    assert_eq!("example.com", event.host);
    assert!(agent.client.pop_log().await.is_none());

    // Hosts the cache knows about keep their synced configuration: once
    // the site is synced the same request flows again.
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
    assert!(
        run_request(&plugin, "203.0.113.7").await
            == RequestPluginResult::Continue
    );

    // Standalone edges have no control plane to lose and never refuse.
    PingWafAgent::set_agent_instance(None);
    assert!(
        run_request(&plugin, "203.0.113.7").await
            == RequestPluginResult::Continue
    );
}

#[tokio::test]
async fn test_fail_closed_registry_overrides_the_local_fallback() {
    // Even with a fail-open local default, a site the registry marks
    // fail-closed is refused while disconnected; the global default
    // covers every other host.
    let dir = tempfile::tempdir().unwrap();
    let config = AgentConfig {
        cache_dir: dir.path().to_string_lossy().to_string(),
        fail_open: true,
        ..Default::default()
    };
    let (_guard, _agent, _dir) = install_test_agent_with(config, dir).await;
    let agent = PingWafAgent::instance().unwrap();
    agent
        .rule_cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-1".to_string(),
            site_policies: vec![proto::SitePolicy {
                domain: "example.com".to_string(),
                alternate_domains: Vec::new(),
                mode: proto::FailoverMode::FailoverClosed as i32,
            }],
            default_fail_open: Some(true),
            ..Default::default()
        })
        .unwrap();
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // The registered host follows its own policy…
    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "203.0.113.7").await
    else {
        panic!("expected the registry-closed host to be refused");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);

    // …and once the registry no longer marks it closed, the global
    // default (fail open) applies again.
    agent
        .rule_cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-2".to_string(),
            site_policies: vec![proto::SitePolicy {
                domain: "example.com".to_string(),
                alternate_domains: Vec::new(),
                mode: proto::FailoverMode::FailoverOpen as i32,
            }],
            default_fail_open: Some(true),
            ..Default::default()
        })
        .unwrap();
    assert!(
        run_request(&plugin, "203.0.113.7").await
            == RequestPluginResult::Continue
    );

    PingWafAgent::set_agent_instance(None);
}
