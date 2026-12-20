use super::*;
use crate::content_encoding::ContentEncoding;

fn rules(mode: &str) -> proto::HttpDefense {
    proto::HttpDefense {
        requests: Some(proto::HttpRequestFilter {
            mode: mode.into(),
            method_policy: "allow".into(),
            methods: ["GET", "HEAD", "OPTIONS", "POST"]
                .into_iter()
                .map(String::from)
                .collect(),
            content_types: vec!["application/json".into()],
        }),
        headers: Some(proto::HttpHeaderFilter {
            mode: mode.into(),
            rules: vec![proto::HttpHeaderRule {
                name: "X-Test".into(),
                operator: "contains".into(),
                value: "flag".into(),
            }],
        }),
        directory: Some(proto::DirectoryScan {
            mode: mode.into(),
            window_secs: 60,
            duration_secs: 120,
            threshold: 3,
            distinct_paths: 2,
            ignore_static: true,
            exclude_prefixes: vec!["/ignore".into()],
        }),
        errors: Some(proto::ErrorShield {
            mode: mode.into(),
            include_success: true,
        }),
        ..Default::default()
    }
}

fn configure(
    agent: &PingWafAgent,
    mode: &str,
    observe: bool,
    auto: bool,
) -> WafPlugin {
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            sites: vec![proto::Site {
                id: "web".into(),
                domain: "test.example".into(),
                rules: Some(proto::RuleBundle {
                    site_id: "web".into(),
                    observation_mode: observe,
                    waf: Some(proto::WafConfig {
                        enabled: true,
                        mode: 2,
                        http_defense: Some(rules(mode)),
                        auto_ban: Some(proto::WafAutoBan {
                            enabled: auto,
                            threshold: 2,
                            ..proto::WafAutoBan::RECOMMENDED
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            config_hash: format!("{mode}-{observe}-{auto}"),
            ..Default::default()
        })
        .unwrap();
    WafPlugin::new(&toml::from_str::<PluginConf>(r#"mode = "block""#).unwrap())
        .unwrap()
}

async fn request(
    plugin: &WafPlugin,
    ip: &str,
    line: &str,
    headers: &str,
) -> (RequestPluginResult, Session, Ctx) {
    let raw = format!("{line} HTTP/1.1\r\nHost: test.example\r\n{headers}\r\n");
    let mut session =
        Session::new_h1(Box::new(Builder::new().read(raw.as_bytes()).build()));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some(ip.into());
    let action = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    (action, session, ctx)
}

#[tokio::test]
async fn methods_headers_and_media_types_are_independent_and_charged_once() {
    let (_hold, agent, _dir) = install_test_agent().await;
    let plugin = configure(&agent, "block", false, true);
    let ip = "198.51.100.2";
    let (action, _, _) =
        request(&plugin, ip, "DELETE /test", "X-Test: flag\r\n").await;
    let RequestPluginResult::Respond(resp) = action else {
        panic!("method filter")
    };
    assert_eq!(resp.status, 403);
    assert!(!agent.is_ip_blocked("web", ip));
    assert_eq!(
        agent.client.pop_log().await.unwrap().waf_rule_id,
        "http-method"
    );
    agent.client.pop_log().await.unwrap();
    let (action, _, _) = request(
        &plugin,
        ip,
        "GET /test?demo=true",
        "x-test: ordinary\r\nX-Test: privateFLAGvalue\r\n",
    )
    .await;
    let RequestPluginResult::Respond(resp) = action else {
        panic!("duplicate header")
    };
    assert_eq!(resp.status, 403);
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!(event.waf_rule_id, "http-header");
    assert!(event.waf_details.contains("auto_ban_created"));
    assert!(!event.waf_details.contains("private"));
    assert!(event.query_string.is_empty());
    assert!(
        !agent
            .client
            .pop_log()
            .await
            .unwrap()
            .request_headers
            .contains_key("x-test")
    );
    assert!(agent.is_ip_blocked("web", ip));
    let other = "198.51.100.3";
    for line in ["OPTIONS /api", "POST /api"] {
        let (result, _, _) = request(
            &plugin,
            other,
            line,
            "Content-Type: Application/JSON; charset=utf-8\r\n",
        )
        .await;
        assert!(result == RequestPluginResult::Continue);
    }
    for header in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Type: text/html\r\n",
    ] {
        let (result, _, _) =
            request(&plugin, "198.51.100.4", "POST /api", header).await;
        assert!(matches!(result, RequestPluginResult::Respond(_)));
    }
}

#[tokio::test]
async fn missing_paths_count_only_final_origin_404s_and_share_the_site_ban() {
    let (_hold, agent, _dir) = install_test_agent().await;
    let plugin = configure(&agent, "block", false, false);
    let ip = "198.51.100.8";
    for (path, status) in [
        ("/a.png", 404),
        ("/b.JPG", 404),
        ("/img%2Ewebp", 404),
        ("/ignore", 404),
        ("/ignore/x", 404),
        ("/ignored", 403),
        ("/one?x=1", 404),
        ("/%6fne?x=2", 404),
        ("/one", 404),
        ("/bad-gateway", 502),
        ("/ignorex", 404),
    ] {
        let (action, mut session, mut ctx) =
            request(&plugin, ip, &format!("GET {path}"), "").await;
        assert!(action == RequestPluginResult::Continue, "{path}");
        for s in [103, status, 404] {
            let mut h = ResponseHeader::build(s, None).unwrap();
            plugin
                .handle_upstream_response(&mut session, &mut ctx, &mut h)
                .unwrap();
            assert_eq!(s, h.status.as_u16());
        }
        assert_eq!(
            agent.is_ip_blocked("web", ip),
            path == "/ignorex",
            "{path}"
        );
    }
    assert!(matches!(
        request(&plugin, ip, "GET /", "").await.0,
        RequestPluginResult::Respond(_)
    ));
    assert!(
        request(&plugin, "198.51.100.9", "GET /", "").await.0
            == RequestPluginResult::Continue
    );
}

#[tokio::test]
async fn response_content_is_filtered_even_without_access_state_and_only_after_end()
 {
    let (_hold, agent, _dir) = install_test_agent().await;
    let plugin = configure(&agent, "block", false, false);
    let raw = b"SQLSTATE[42000]: private diagnostic";
    for (encoding, name) in [
        (ContentEncoding::Plain, "identity"),
        (ContentEncoding::Gzip, "gzip"),
        (ContentEncoding::Brotli, "br"),
        (ContentEncoding::Zstd, "zstd"),
        (ContentEncoding::Deflate, "deflate"),
    ] {
        let (action, mut session, mut ctx) =
            request(&plugin, "192.0.2.2", "GET /api", "").await;
        assert!(action == RequestPluginResult::Continue);
        let id = ctx.state.request_id.clone().unwrap();
        PENDING_ACCESS.remove(&id);
        let bytes = encoding.recompress(raw).unwrap();
        let mut h = ResponseHeader::build(500, None).unwrap();
        h.insert_header("content-type", "application/problem+json")
            .unwrap();
        h.insert_header("content-encoding", name).unwrap();
        h.insert_header("content-length", bytes.len().to_string())
            .unwrap();
        h.insert_header("etag", "\"old\"").unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut h)
            .await
            .unwrap();
        assert!(
            !h.headers.contains_key("etag")
                && !h.headers.contains_key("content-length")
        );
        assert_eq!(h.headers["cache-control"], "no-store");
        let mut first = Some(bytes.slice(0..4));
        plugin
            .handle_response_body(&mut session, &mut ctx, &mut first, false)
            .unwrap();
        assert!(first.is_none());
        let mut rest = Some(bytes.slice(4..));
        plugin
            .handle_response_body(&mut session, &mut ctx, &mut rest, true)
            .unwrap();
        let decoded = encoding.decompress(&rest.unwrap(), 256).unwrap();
        assert_eq!(decoded, br#"{"error":"request_failed"}"#);
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!(event.waf_rule_id, "error-disclosure");
        assert!(!event.waf_details.contains("private"));
        assert_eq!(event.response_status, 500);
    }
}

#[tokio::test]
async fn observation_preserves_response_bytes_and_excludes_diagnostics_from_access_logs()
 {
    let (_hold, agent, _dir) = install_test_agent().await;
    for (mode, observe) in [("monitor", false), ("block", true)] {
        let plugin = configure(&agent, mode, observe, true);
        let (action, mut session, mut ctx) =
            request(&plugin, "198.51.100.11", "GET /", "X-Test: FLAG\r\n")
                .await;
        assert!(action == RequestPluginResult::Continue);
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("content-type", "text/html").unwrap();
        h.insert_header("etag", "\"untouched\"").unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut h)
            .await
            .unwrap();
        assert_eq!(h.headers["etag"], "\"untouched\"");
        for (s, end) in [("PHP Fatal ", false), ("error: /private.php", true)] {
            let mut part = Some(Bytes::from_static(s.as_bytes()));
            plugin
                .handle_response_body(&mut session, &mut ctx, &mut part, end)
                .unwrap();
            assert_eq!(part.unwrap().as_ref(), s.as_bytes());
        }
        assert_eq!(agent.client.pop_log().await.unwrap().waf_action, "monitor");
        let event = agent.client.pop_log().await.unwrap();
        assert_eq!(event.waf_rule_id, "error-disclosure");
        assert_eq!(event.waf_action, "monitor");
        let access = agent.client.pop_log().await.unwrap();
        assert!(access.response_body.is_none());
        assert_eq!(access.response_status, 200);
        assert!(!agent.is_ip_blocked("web", "198.51.100.11"));
    }
}
