use super::*;

#[tokio::test]
async fn gateway_requests_skip_both_staging_tables_and_preserve_each_chunk() {
    let (_hold, agent, _dir) = install_test_agent().await;
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            sites: vec![proto::Site {
                id: "gateway".into(),
                domain: "model.example".into(),
                rules: Some(proto::RuleBundle {
                    site_id: "gateway".into(),
                    waf: Some(proto::WafConfig {
                        enabled: true,
                        mode: proto::WafMode::Block as i32,
                        advanced_mode: true,
                        llm_gateway_enabled: true,
                        crs_mode: "block".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            config_hash: "bodyless".into(),
            ..Default::default()
        })
        .unwrap();
    let plugin = WafPlugin::new(&toml::from_str::<PluginConf>(
        "inspect_body = true\nbody_stage_policy = \"strict\"\nencoded_body_policy = \"reject\""
    ).unwrap()).unwrap();

    for target in ["POST /v1/messages", "GET /v1/models"] {
        let raw = format!(
            "{target} HTTP/1.1\r\nHost: model.example\r\nUser-Agent: test-client\r\nContent-Encoding: gzip\r\n\r\n"
        );
        let mut session = Session::new_h1(Box::new(
            Builder::new().read(raw.as_bytes()).build(),
        ));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.client_ip = Some("192.0.2.10".into());
        let outcome = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(matches!(outcome, RequestPluginResult::Continue));
        assert!(ctx.state.llm_gateway);
        let id = ctx.state.request_id.clone().unwrap();
        assert!(!DEFERRED_BODY.contains_key(&id));
        assert!(!LAZY_WAF_STAGE.contains_key(&id));
        for end in [false, true] {
            let original = Bytes::from_static(b"opaque payload");
            let mut body = Some(original.clone());
            assert!(
                plugin
                    .handle_request_body(&mut session, &mut ctx, &mut body, end)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(body, Some(original));
        }
        let (_, pending) = PENDING_ACCESS.remove(&id).unwrap();
        assert_eq!(pending.body_limit, 0);
        assert!(pending.request_body.is_none());
    }
}
