use super::*;

const SITE: &str = "rp-site";

fn install(agent: &PingWafAgent, revision: i64, observe: bool) -> WafPlugin {
    let config = proto::RandomPathConfig {
        mode: "block".into(),
        min_rps: 1,
        min_sources: 2,
        max_rps: 2,
        max_inflight: 2,
        normal_paths: vec!["/article/{id}".into()],
        ..proto::RandomPathConfig::disabled()
    };
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            config_hash: revision.to_string(),
            sites: vec![proto::Site {
                id: SITE.into(),
                domain: "rp.example".into(),
                alternate_domains: vec!["alt.example".into()],
                rules: Some(proto::RuleBundle {
                    site_id: SITE.into(),
                    observation_mode: observe,
                    waf: Some(proto::WafConfig {
                        enabled: true,
                        mode: 2,
                        advanced_mode: true,
                        auto_ban: Some(proto::WafAutoBan::RECOMMENDED),
                        random_path_cc: Some(proto::RandomPathPolicy {
                            revision,
                            config: Some(config),
                        }),
                        ..Default::default()
                    }),
                    challenge: Some(proto::ChallengeConfig {
                        enabled: true,
                        exempt_paths: vec!["/public/*".into()],
                        base_difficulty: 4,
                        max_difficulty: 4,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
    WafPlugin::new(&toml::from_str::<PluginConf>(r#"mode = "block""#).unwrap())
        .unwrap()
}

async fn early(
    plugin: &WafPlugin,
    n: u8,
    target: &str,
    extra: &str,
) -> (Session, Ctx) {
    let host = if n.is_multiple_of(2) {
        "rp.example"
    } else {
        "alt.example"
    };
    let raw = format!(
        "{target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n{extra}\r\n"
    );
    let mut session =
        Session::new_h1(Box::new(Builder::new().read(raw.as_bytes()).build()));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some(format!("192.0.2.{n}"));
    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    assert!(
        result == RequestPluginResult::Continue,
        "unexpected early decision for {target}"
    );
    (session, ctx)
}

async fn upstream(
    plugin: &WafPlugin,
    session: &mut Session,
    ctx: &mut Ctx,
) -> RequestPluginResult {
    plugin
        .handle_request(PluginStep::ProxyUpstream, session, ctx)
        .await
        .unwrap()
}

fn sample(agent: &PingWafAgent) -> proto::RandomPathStatus {
    agent
        .rule_cache
        .cache_statuses()
        .pop()
        .unwrap()
        .random_path
        .unwrap()
}

async fn activate(plugin: &WafPlugin, agent: &PingWafAgent) {
    for n in 1..=10 {
        let (mut s, mut ctx) =
            early(plugin, n, &format!("GET /sample{n:03}"), "").await;
        let result = upstream(plugin, &mut s, &mut ctx).await;
        if matches!(result, RequestPluginResult::Continue) {
            let mut h = ResponseHeader::build(200, None).unwrap();
            plugin
                .handle_upstream_response(&mut s, &mut ctx, &mut h)
                .unwrap();
            plugin
                .handle_response(&mut s, &mut ctx, &mut h)
                .await
                .unwrap();
            let mut body = None;
            plugin
                .handle_response_body(&mut s, &mut ctx, &mut body, true)
                .unwrap();
        }
    }
    assert_eq!(sample(agent).level, 3);
}

#[tokio::test]
async fn late_denial_counts_once_and_does_not_leave_a_body_stage() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = install(&agent, 1, false);
    activate(&plugin, &agent).await;
    assert_eq!(agent.metrics.requests_total(), 10);
    assert_eq!(
        agent.metrics.blocked_requests_total(),
        sample(&agent).throttled
    );
    while agent.client.pop_log().await.is_some() {}
    let before = sample(&agent);
    let (mut s, mut ctx) = early(
        &plugin,
        24,
        "GET /uncached?key=private",
        "Cookie: unrelated=1\r\n",
    )
    .await;
    let id = ctx.state.request_id.clone().unwrap();
    let RequestPluginResult::Respond(r) =
        upstream(&plugin, &mut s, &mut ctx).await
    else {
        panic!("expected rejection")
    };
    assert_eq!(r.status, 429);
    assert!(!LAZY_WAF_STAGE.contains_key(&id));
    assert!(!PENDING_ACCESS.contains_key(&id));
    assert_eq!(agent.metrics.requests_total(), 11);
    assert_eq!(agent.metrics.blocked_requests_total(), before.throttled + 1);
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!(event.waf_rule_id, "random_path_cc");
    assert_eq!(event.request_id, id);
    assert!(
        event.query_string.is_empty() && !event.waf_details.contains("private")
    );
    let access = agent.client.pop_log().await.unwrap();
    assert_eq!(access.request_id, id);
    assert_eq!(access.response_status, 429);
    assert!(agent.client.pop_log().await.is_none());
    let (mut s, mut ctx) =
        early(&plugin, 25, "GET /body", "Content-Length: 10\r\n").await;
    let id = ctx.state.request_id.clone().unwrap();
    assert!(DEFERRED_BODY.contains_key(&id));
    assert!(matches!(
        upstream(&plugin, &mut s, &mut ctx).await,
        RequestPluginResult::Respond(_)
    ));
    assert!(!DEFERRED_BODY.contains_key(&id));
    assert_eq!(agent.metrics.requests_total(), 12);
    assert_eq!(agent.metrics.blocked_requests_total(), before.throttled + 2);
}

#[tokio::test]
async fn cache_hit_and_retries_never_double_charge_and_origin_lifetime_is_bounded()
 {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = install(&agent, 1, false);
    let (mut s, mut ctx) = early(&plugin, 1, "GET /hit", "").await;
    request::random_path::cached(&mut ctx);
    assert_eq!(sample(&agent).cache_hits, 1);
    assert!(
        upstream(&plugin, &mut s, &mut ctx).await
            == RequestPluginResult::Skipped
    );
    assert_eq!(sample(&agent).attempts, 0);
    let (mut s, mut ctx) = early(&plugin, 2, "GET /miss", "").await;
    assert!(
        upstream(&plugin, &mut s, &mut ctx).await
            == RequestPluginResult::Continue
    );
    assert!(
        upstream(&plugin, &mut s, &mut ctx).await
            == RequestPluginResult::Skipped
    );
    assert_eq!(sample(&agent).inflight, 1);
    assert_eq!(sample(&agent).attempts, 1);
    for status in [103, 200, 500] {
        let mut h = ResponseHeader::build(status, None).unwrap();
        plugin
            .handle_upstream_response(&mut s, &mut ctx, &mut h)
            .unwrap();
        assert_eq!(sample(&agent).inflight, u32::from(status == 103));
    }
    let (mut s, mut ctx) = early(&plugin, 3, "HEAD /cancel", "").await;
    upstream(&plugin, &mut s, &mut ctx).await;
    assert_eq!(sample(&agent).inflight, 1);
    drop(ctx);
    assert_eq!(sample(&agent).inflight, 0);
}

#[tokio::test]
async fn configured_scopes_only_skip_this_gate_and_use_original_path() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = install(&agent, 1, false);
    activate(&plugin, &agent).await;
    let before = sample(&agent);
    for target in [
        "GET /article/123",
        "GET /public/home",
        "POST /write",
        "OPTIONS /preflight",
    ] {
        let (mut s, mut ctx) = early(&plugin, 31, target, "").await;
        assert!(
            upstream(&plugin, &mut s, &mut ctx).await
                == RequestPluginResult::Skipped
        );
    }
    assert_eq!(before.attempts, sample(&agent).attempts);
    let (mut s, mut ctx) = early(
        &plugin,
        33,
        "GET /not-listed",
        "Accept: text/html\r\nAuthorization: Bearer test\r\n",
    )
    .await;
    s.req_header_mut().set_uri("/article/999".parse().unwrap());
    let RequestPluginResult::Respond(r) =
        upstream(&plugin, &mut s, &mut ctx).await
    else {
        panic!()
    };
    assert_eq!(r.status, 429);
    let (mut s, mut ctx) =
        early(&plugin, 34, "GET /browser", "Accept: text/html\r\n").await;
    let RequestPluginResult::Respond(r) =
        upstream(&plugin, &mut s, &mut ctx).await
    else {
        panic!()
    };
    assert_eq!(r.status, 503);
    let (mut s, mut ctx) = early(&plugin, 35, "GET /another", "").await;
    install(&agent, 2, true);
    assert!(
        upstream(&plugin, &mut s, &mut ctx).await
            == RequestPluginResult::Continue
    );
    assert_eq!(sample(&agent).throttled, 0);
}
