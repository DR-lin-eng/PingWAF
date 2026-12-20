use super::*;

/// A blocked request logs the page the client received, so the dashboard
/// can show what a denial looked like without replaying the request.
#[tokio::test]
async fn test_blocked_response_is_logged_with_its_body() {
    let (_guard, agent, _dir) = install_whitelist_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "203.0.113.7").await
    else {
        panic!("expected the catch-all rule to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

    // The security event ships first; the access entry follows with the
    // page the client received.
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("block", event.waf_action);
    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(event.request_id, entry.request_id);
    assert_eq!(403, entry.response_status);
    assert_eq!(
        Some("text/html; charset=utf-8"),
        entry
            .response_headers
            .get("content-type")
            .map(String::as_str)
    );
    let body = entry
        .response_body
        .as_deref()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    assert!(
        body.contains("Request Blocked") && body.contains("PingWAF"),
        "body: {body}"
    );
    assert_eq!(entry.response_body_size, body.len() as u64);
    assert!(!entry.response_body_truncated);
}

/// Drives a clean request through `handle_request` and hands the
/// session/ctx back for the response phases.
async fn run_clean_request(
    plugin: &WafPlugin,
    input_header: &str,
) -> (Session, Ctx) {
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some("10.1.1.1".to_string());
    assert!(
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap()
            == RequestPluginResult::Continue
    );
    (session, ctx)
}

/// A chunked upstream response (no content-length) still lands its real
/// byte count in the access log: the entry is held until the body phase
/// has counted every chunk. Body content stays out of the log when the
/// payload is not capturable, even with a generous body limit.
#[tokio::test]
async fn test_chunked_response_size_is_counted_without_body_capture() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();
    let (mut session, mut ctx) = run_clean_request(
        &plugin,
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;

    let mut response = ResponseHeader::build(200, None).unwrap();
    response
        .insert_header("content-type", "application/octet-stream")
        .unwrap();
    plugin
        .handle_response(&mut session, &mut ctx, &mut response)
        .await
        .unwrap();

    let mut body = Some(bytes::Bytes::from_static(b"hello "));
    plugin
        .handle_response_body(&mut session, &mut ctx, &mut body, false)
        .unwrap();
    let mut body = Some(bytes::Bytes::from_static(b"chunked world"));
    plugin
        .handle_response_body(&mut session, &mut ctx, &mut body, true)
        .unwrap();

    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(200, entry.response_status);
    assert_eq!(19, entry.response_body_size);
    assert!(entry.response_body.is_none());
    assert!(!entry.response_body_truncated);
    assert!(agent.client.pop_log().await.is_none());
}

/// HEAD (and 204/304) never stream a body: the entry completes at the
/// header phase with the announced content length.
#[tokio::test]
async fn test_head_response_completes_with_announced_size() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();
    let (mut session, mut ctx) = run_clean_request(
        &plugin,
        "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;

    let mut response = ResponseHeader::build(200, None).unwrap();
    response.insert_header("content-type", "text/html").unwrap();
    response.insert_header("content-length", "512").unwrap();
    plugin
        .handle_response(&mut session, &mut ctx, &mut response)
        .await
        .unwrap();

    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(200, entry.response_status);
    assert_eq!(512, entry.response_body_size);
    assert!(entry.response_body.is_none());
    assert!(agent.client.pop_log().await.is_none());
}

/// The announced content length fills in when the body streamed nothing
/// at all — entries swept mid-exchange after the headers, for instance.
#[tokio::test]
async fn test_announced_size_fills_in_when_nothing_streamed() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();
    let (mut session, mut ctx) = run_clean_request(
        &plugin,
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;

    let mut response = ResponseHeader::build(200, None).unwrap();
    response.insert_header("content-type", "text/html").unwrap();
    response.insert_header("content-length", "7777").unwrap();
    plugin
        .handle_response(&mut session, &mut ctx, &mut response)
        .await
        .unwrap();

    // Simulate the sweep taking the entry before any body arrived.
    let request_id = ctx.state.request_id.clone().unwrap();
    let (_, mut pending) = PENDING_ACCESS.remove(&request_id).unwrap();
    let mut facts = pending.response.take().unwrap();
    facts.abandoned = true;
    emit_access(&agent, &request_id, pending, facts);

    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(200, entry.response_status);
    assert_eq!(7777, entry.response_body_size);
    assert!(entry.response_body.is_none());
}
