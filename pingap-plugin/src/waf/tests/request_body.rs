use super::*;

/// Installs an agent whose site runs the WAF engine with the given
/// custom rules. `advanced_mode` body inspection is on, so POST bodies
/// are staged and inspected in the request-body filter.
async fn install_waf_agent(
    mode: proto::WafMode,
    rules: Vec<proto::WafRule>,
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
                        enabled: true,
                        mode: mode as i32,
                        advanced_mode: true,
                        // Tests that exercise the fail-open timeout need a
                        // short window; immediate-body tests are unaffected.
                        body_stage_timeout_secs: 1,
                        custom_rules: rules,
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
    installed
}

/// Drives one POST through the request phase and, when it was not
/// answered there, the full body through the request-body filter. The
/// second element is the response the body phase answered with, if any.
async fn run_post_with_body(
    plugin: &WafPlugin,
    target: &str,
    user_agent: &str,
    body: &str,
) -> (RequestPluginResult, Option<HttpResponse>, Session, Ctx) {
    let input = format!(
        "POST {target} HTTP/1.1\r\nHost: example.com\r\n\
         User-Agent: {user_agent}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mock_io = Builder::new().read(input.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    let mut answered = None;
    if result == RequestPluginResult::Continue {
        answered = plugin
            .handle_request_body(
                &mut session,
                &mut ctx,
                &mut Some(bytes::Bytes::from(body.to_string())),
                true,
            )
            .unwrap();
    }
    (result, answered, session, ctx)
}

/// P0-8 regression: a request inspected in both phases ships exactly one
/// security event and one request count — the request-phase pass defers
/// to the body phase, which runs the final verdict on the complete body.
#[tokio::test]
async fn test_body_inspection_produces_one_event_and_one_count() {
    let (_guard, agent, _dir) =
        install_waf_agent(proto::WafMode::Monitor, Vec::new()).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "monitor""###).unwrap(),
    )
    .unwrap();

    let (result, answered, _session, _ctx) = run_post_with_body(
        &plugin,
        "/api?id=1'%20OR%201=1%20--",
        "check",
        "payload",
    )
    .await;
    assert!(result == RequestPluginResult::Continue);
    assert!(answered.is_none(), "monitor mode answers nothing");

    assert_eq!(
        1,
        agent.metrics.requests_total(),
        "the request is counted once, not once per phase"
    );
    assert_eq!(
        0,
        agent.metrics.blocked_requests_total(),
        "monitor mode never blocks"
    );
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("waf", event.waf_event_type);
    assert!(agent.client.pop_log().await.is_none());
}

/// Without a body-based `allow` rule a header-phase Block verdict stays
/// final: the request is answered in the request phase and the body is
/// never exposed to inspection (behaviour preserved by P0-8/P0-9).
#[tokio::test]
async fn test_request_phase_block_still_answers_before_body() {
    let (_guard, agent, _dir) =
        install_waf_agent(proto::WafMode::Block, Vec::new()).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let (result, answered, _session, _ctx) = run_post_with_body(
        &plugin,
        "/api?id=1'%20OR%201=1%20--",
        "check",
        "payload",
    )
    .await;
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected the header-phase block to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    assert!(answered.is_none(), "the body was never staged");
    assert_eq!(1, agent.metrics.requests_total());
    assert_eq!(1, agent.metrics.blocked_requests_total());
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("block", event.waf_action);
    // The block answered the request: one event and one access row, and
    // no second verdict from a body that was never staged.
    let access = agent.client.pop_log().await.unwrap();
    assert_eq!(403, access.response_status);
    assert!(agent.client.pop_log().await.is_none());
}

/// A deferred header block must not be lost when the body stage times
/// out: the timeout path re-applies the header verdict instead of
/// forwarding a known-bad request upstream.
#[tokio::test]
async fn deferred_block_is_enforced_on_body_timeout() {
    let rules = vec![
        proto::WafRule {
            id: "allow-safe".to_string(),
            name: "allow safe payload".to_string(),
            description: String::new(),
            expression: r#"http.request.body contains "safe""#.to_string(),
            action: proto::WafAction::Allow as i32,
            severity: 3,
            tags: Vec::new(),
            enabled: true,
            mode: proto::WafMode::Monitor as i32,
            priority: 1,
        },
        proto::WafRule {
            id: "block-evil".to_string(),
            name: "block evil client".to_string(),
            description: String::new(),
            expression:
                r#"http.request.headers["user-agent"] contains "evilbot""#
                    .to_string(),
            action: proto::WafAction::Block as i32,
            severity: 5,
            tags: Vec::new(),
            enabled: true,
            mode: proto::WafMode::Block as i32,
            priority: 2,
        },
    ];
    let (_guard, _agent, _dir) =
        install_waf_agent(proto::WafMode::Block, rules).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let input = "POST /upload HTTP/1.1\r\nHost: example.com\r\n\
                 User-Agent: evilbot/1.0\r\n\
                 Content-Length: 1024\r\n\r\n";
    let mock_io = Builder::new().read(input.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(result, RequestPluginResult::Continue);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let answered = plugin
        .handle_request_body(&mut session, &mut ctx, &mut None, true)
        .unwrap()
        .expect("the deferred block must be enforced on timeout");
    assert_eq!(http::StatusCode::FORBIDDEN, answered.status);
}

/// P0-9 regression: a site whose `allow` rule reads `http.request.body`
/// must not be blocked on headers alone — the header-phase block is
/// deferred and the body phase flips the verdict to Pass.
#[tokio::test]
async fn test_body_allow_rule_defeats_header_block() {
    let rules = vec![
        proto::WafRule {
            id: "allow-safe".to_string(),
            name: "allow safe payload".to_string(),
            description: String::new(),
            expression: r#"http.request.body contains "safe""#.to_string(),
            action: proto::WafAction::Allow as i32,
            severity: 3,
            tags: Vec::new(),
            enabled: true,
            mode: proto::WafMode::Monitor as i32,
            priority: 1,
        },
        proto::WafRule {
            id: "block-evil".to_string(),
            name: "block evil client".to_string(),
            description: String::new(),
            expression:
                r#"http.request.headers["user-agent"] contains "evilbot""#
                    .to_string(),
            action: proto::WafAction::Block as i32,
            severity: 5,
            tags: Vec::new(),
            enabled: true,
            mode: proto::WafMode::Block as i32,
            priority: 2,
        },
    ];
    let (_guard, agent, _dir) =
        install_waf_agent(proto::WafMode::Block, rules).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // The header block matches, but the body satisfies the allow rule:
    // the request must pass, once counted, without a block event.
    let (result, answered, _session, _ctx) =
        run_post_with_body(&plugin, "/upload", "evilbot/1.0", "safe payload")
            .await;
    assert!(
        result == RequestPluginResult::Continue,
        "the body-based allow must win over the header block"
    );
    assert!(answered.is_none(), "the passed body flows upstream");
    assert_eq!(1, agent.metrics.requests_total());
    assert_eq!(0, agent.metrics.blocked_requests_total());
    assert!(
        agent.client.pop_log().await.is_none(),
        "a passed request ships no security event"
    );

    // Same headers, body without the allow marker: the deferred verdict
    // confirms the block in the body phase.
    let (result, answered, _session, _ctx) = run_post_with_body(
        &plugin,
        "/upload",
        "evilbot/1.0",
        "hostile payload",
    )
    .await;
    assert!(result == RequestPluginResult::Continue);
    let resp = answered.expect("expected the body phase to confirm the block");
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    assert_eq!(2, agent.metrics.requests_total());
    assert_eq!(1, agent.metrics.blocked_requests_total());
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("block", event.waf_action);
    assert_eq!("block-evil", event.waf_rule_id);
}
