use super::*;

#[tokio::test]
async fn test_access_log_pipeline() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // ── Blocked request: security event + immediate access entry ──
    let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected a block response");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    assert_eq!(1, agent.metrics.requests_total());
    assert_eq!(1, agent.metrics.blocked_requests_total());

    // First shipped entry is the security event with the real scheme,
    // protocol and status (no more hardcoded https/HTTP/1.1/403 trio).
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("block", event.waf_action);
    assert_eq!(403, event.response_status);
    assert_eq!("http", event.scheme);
    assert_eq!("HTTP/1.1", event.protocol);

    // Second is the access entry, emitted at request time because a
    // Respond result never reaches handle_response.
    let blocked_id = event.request_id.clone();
    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(blocked_id, entry.request_id);
    assert_eq!(403, entry.response_status);
    assert_eq!("GET", entry.method);
    assert_eq!("/api/users", entry.path);
    assert_eq!("example.com", entry.host);
    assert_eq!("http", entry.scheme);
    assert_eq!("HTTP/1.1", entry.protocol);

    // The pending entry was consumed: handle_response must not re-send.
    let mut resp = ResponseHeader::build(200, None).unwrap();
    plugin
        .handle_response(&mut session, &mut ctx, &mut resp)
        .await
        .unwrap();
    assert!(agent.client.pop_log().await.is_none());

    // ── Passed request: metrics counted, access logged at response ──
    // A distinct client IP: the blocked request above auto-blocked its
    // own client at the edge, and this leg must stay reachable.
    let input_header =
        "GET /api/users?page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some("203.0.113.21".to_string());
    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    assert!(result == RequestPluginResult::Continue);
    assert_eq!(2, agent.metrics.requests_total());
    assert_eq!(1, agent.metrics.blocked_requests_total());

    // Nothing ships until the response arrives.
    assert!(agent.client.pop_log().await.is_none());

    let request_id = ctx.state.request_id.clone().unwrap();
    let mut resp = ResponseHeader::build(200, None).unwrap();
    plugin
        .handle_response(&mut session, &mut ctx, &mut resp)
        .await
        .unwrap();
    // A capturable payload holds the entry back until the body ends.
    assert!(agent.client.pop_log().await.is_none());
    plugin
        .handle_response_body(
            &mut session,
            &mut ctx,
            &mut Some(bytes::Bytes::from_static(b"page one")),
            true,
        )
        .unwrap();
    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(request_id, entry.request_id);
    assert_eq!(200, entry.response_status);
    assert_eq!("page=1", entry.query_string);
    assert_eq!(Some(b"page one".to_vec()), entry.response_body);
    // Consumed exactly once.
    assert!(agent.client.pop_log().await.is_none());
}

/// The authenticated identity survives every hop from the plugin to the
/// control plane.
///
/// Regression: the WAF put it on `AccessLogEntry`, but the agent's
/// `log_access` built the shipped `LogEntry` with a hardcoded empty
/// string, so the column was NULL on every deployment — while
/// `security_events` (a different conversion) carried the account. This
/// walks the same path the plugin does and asserts on the value the agent
/// would send.
#[tokio::test]
async fn test_access_log_carries_the_authenticated_identity() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let input_header = "GET /whoami HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some("203.0.113.44".to_string());
    plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();

    // What the OIDC plugin does once it validates a session, in the
    // request phase — before the response phase completes the entry.
    ctx.state.user_identity = Some("user-42".to_string());
    let request_id = ctx.state.request_id.clone().unwrap();
    amend_pending_access_identity(&request_id, "user-42");

    let mut resp = ResponseHeader::build(200, None).unwrap();
    plugin
        .handle_response(&mut session, &mut ctx, &mut resp)
        .await
        .unwrap();
    plugin
        .handle_response_body(&mut session, &mut ctx, &mut None, true)
        .unwrap();

    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(request_id, entry.request_id);
    assert_eq!(
        "user-42", entry.user_identity,
        "the identity must reach the shipped entry, not be dropped in the \
         agent's conversion"
    );
}

/// The client's AS number survives the hop from the pending entry to the
/// shipped log entry.
///
/// Regression: the protocol field (`LogEntry.asn`) and the Elasticsearch
/// document both carried an ASN, but `AccessLogEntry` had no field for it
/// and the agent hardcoded 0, so the control plane's ASN column could
/// never be populated and the traffic pages had no networks to rank.
///
/// The lookup itself is not asserted here on purpose: the embedded GeoIP
/// snapshot the edge ships carries country ranges only, so a real address
/// currently resolves to "unknown" (0). What must not regress is the
/// pass-through — a resolved number has to reach the wire.
#[tokio::test]
async fn test_access_log_carries_the_client_asn() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let mut pending = skip_pending("/whoami", false);
    pending.asn = 15_169; // AS15169, Google LLC
    emit_access(&agent, "req-asn", pending, ResponseFacts::generated(200));

    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!("req-asn", entry.request_id);
    assert_eq!(
        15_169, entry.asn,
        "the ASN must reach the shipped entry, not be dropped in the \
         agent's conversion"
    );
}

#[test]
fn cap_headers_limits_size_and_count() {
    let headers: Vec<(String, String)> = (0..100)
        .map(|i| (format!("x-header-{i:03}"), format!("value-{i}")))
        .collect();
    let capped =
        cap_headers(headers.iter().map(|(n, v)| (n.clone(), v.as_str())));
    assert_eq!(MAX_LOG_HEADERS, capped.len());

    let huge: Vec<(String, String)> =
        vec![("x-big".to_string(), "a".repeat(MAX_LOG_HEADERS_BYTES))];
    let capped = cap_headers(huge.iter().map(|(n, v)| (n.clone(), v.as_str())));
    assert!(capped.is_empty());

    let mut big = vec![("x-ok".to_string(), "v".to_string())];
    big.push(("x-big".to_string(), "b".repeat(MAX_LOG_HEADERS_BYTES)));
    let capped = cap_headers(big.iter().map(|(n, v)| (n.clone(), v.as_str())));
    assert_eq!(1, capped.len());
}

#[test]
fn cap_headers_keeps_credentials_verbatim() {
    // Cookies and authorization values must survive: incident response
    // replays the captured request, so the log keeps them.
    let headers = [
        ("Authorization".to_string(), "Bearer tok".to_string()),
        ("cookie".to_string(), "sid=secret".to_string()),
        ("Proxy-Authorization".to_string(), "Basic xyz".to_string()),
    ];
    let capped =
        cap_headers(headers.iter().map(|(n, v)| (n.clone(), v.as_str())));
    let value = |name: &str| {
        capped
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .unwrap()
    };
    assert_eq!("Bearer tok", value("Authorization"));
    assert_eq!("sid=secret", value("cookie"));
    assert_eq!("Basic xyz", value("Proxy-Authorization"));
}

#[test]
fn log_body_prefix_keeps_configured_prefix() {
    // A body of exactly the cap arrives complete.
    let mut prefix = LogBodyPrefix::new(1024);
    prefix.absorb(&[b'a'; 1024]);
    let (body, size, truncated) = prefix.finish();
    assert_eq!(1024, body.unwrap().len());
    assert_eq!(1024, size);
    assert!(!truncated);

    // Anything longer is cut to the cap and flagged; the reported size
    // still counts every byte read.
    let mut prefix = LogBodyPrefix::new(1024);
    prefix.absorb(&[b'a'; 1024]);
    prefix.absorb(b"overflow");
    let (body, size, truncated) = prefix.finish();
    assert_eq!(1024, body.unwrap().len());
    assert_eq!(1024 + 8, size);
    assert!(truncated);

    // No body at all.
    let (body, size, truncated) = LogBodyPrefix::new(1024).finish();
    assert!(body.is_none());
    assert_eq!(0, size);
    assert!(!truncated);

    // Capture disabled: nothing kept, size still counted when the bytes
    // were read for another reason.
    let mut prefix = LogBodyPrefix::new(0);
    prefix.absorb(b"ignored");
    let (body, size, truncated) = prefix.finish();
    assert!(body.is_none());
    assert_eq!(7, size);
    assert!(!truncated);
}

#[test]
fn response_capture_skips_bodiless_and_binary_payloads() {
    let build = |status: u16, headers: &[(&str, &str)]| {
        let mut response = ResponseHeader::build(status, None).unwrap();
        for (name, value) in headers {
            response.insert_header(name.to_string(), *value).unwrap();
        }
        response
    };

    // Textual payloads are captured.
    assert!(should_capture_response_body(
        "GET",
        200,
        &build(200, &[("content-type", "text/html; charset=utf-8")])
    ));
    // Unknown payload: best effort.
    assert!(should_capture_response_body("GET", 200, &build(200, &[])));

    // HEAD and bodyless statuses never stream a body.
    assert!(!should_capture_response_body(
        "HEAD",
        200,
        &build(200, &[("content-type", "text/html")])
    ));
    assert!(!should_capture_response_body("GET", 204, &build(204, &[])));
    assert!(!should_capture_response_body("GET", 304, &build(304, &[])));

    // Compressed payloads are not replayable text.
    assert!(!should_capture_response_body(
        "GET",
        200,
        &build(200, &[("content-encoding", "gzip")])
    ));
    // Binary payloads are not worth keeping.
    assert!(!should_capture_response_body(
        "GET",
        200,
        &build(200, &[("content-type", "image/png")])
    ));
    assert!(!should_capture_response_body(
        "GET",
        200,
        &build(200, &[("content-type", "application/octet-stream")])
    ));
    // An explicitly empty body needs no capture.
    assert!(!should_capture_response_body(
        "GET",
        200,
        &build(200, &[("content-length", "0")])
    ));
}

#[tokio::test]
async fn test_access_log_captures_request_detail() {
    let (_guard, agent, _dir) = install_test_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let body = "username=admin&password=secret";
    let input = format!(
        "POST /login HTTP/1.1\r\nHost: example.com\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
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
    assert!(result == RequestPluginResult::Continue);

    // The request body is captured when it streams through the
    // request-body filter — the request phase no longer reads it (the
    // headers arrive before any body byte).
    assert!(
        plugin
            .handle_request_body(
                &mut session,
                &mut ctx,
                &mut Some(bytes::Bytes::from(body)),
                true,
            )
            .unwrap()
            .is_none(),
        "the request was not blocked"
    );

    // The access entry only ships once the response arrives.
    assert!(agent.client.pop_log().await.is_none());
    let mut resp = ResponseHeader::build(200, None).unwrap();
    resp.insert_header("content-type", "text/plain; charset=utf-8")
        .unwrap();
    plugin
        .handle_response(&mut session, &mut ctx, &mut resp)
        .await
        .unwrap();
    assert!(agent.client.pop_log().await.is_none());
    plugin
        .handle_response_body(
            &mut session,
            &mut ctx,
            &mut Some(bytes::Bytes::from_static(b"welcome back")),
            true,
        )
        .unwrap();
    let entry = agent.client.pop_log().await.unwrap();

    assert_eq!(
        body.as_bytes(),
        entry.request_body.as_deref().unwrap_or(&[])
    );
    assert!(!entry.request_body_truncated);
    assert_eq!(body.len() as u64, entry.request_body_size);
    assert_eq!(
        Some("example.com"),
        entry.request_headers.get("host").map(String::as_str)
    );
    assert_eq!(
        Some("application/x-www-form-urlencoded"),
        entry
            .request_headers
            .get("content-type")
            .map(String::as_str)
    );
    // The response side is captured alongside the request.
    assert_eq!(Some(b"welcome back".to_vec()), entry.response_body);
    assert_eq!(12, entry.response_body_size);
    assert!(!entry.response_body_truncated);
    assert_eq!(
        Some("text/plain; charset=utf-8"),
        entry
            .response_headers
            .iter()
            .find(|(name, _)| *name == "content-type")
            .map(|(_, value)| value.as_str())
    );
}
