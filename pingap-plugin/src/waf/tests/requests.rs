use super::*;

#[tokio::test]
async fn test_blocks_sqli() {
    let _agent_lock = lock_agent().await;
    // Start from no instance: a leftover agent from a sibling test
    // would otherwise observe (and count) this request.
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let result = plugin
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected a block response");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    // The block page carries the same timing header as a proxied response.
    let timing = resp
        .headers
        .as_ref()
        .unwrap()
        .iter()
        .find(|(name, _)| name.as_str() == "server-timing")
        .map(|(_, value)| value.to_str().unwrap().to_string())
        .expect("server-timing on a block page");
    assert!(timing.contains("waf;dur="), "{timing}");
    assert!(timing.contains("total;dur="), "{timing}");
}

/// Reads one header off a generated response.
fn mitigated_of(resp: &HttpResponse) -> Option<String> {
    resp.headers.as_ref().and_then(|headers| {
        headers
            .iter()
            .find(|(name, _)| name.as_str() == "x-pingwaf-mitigated")
            .map(|(_, value)| value.to_str().unwrap_or_default().to_string())
    })
}

/// D26: a WAF block and an upstream 403 share the status code, so the WAF
/// response carrying the mitigation marker is what tells them apart.
#[tokio::test]
async fn test_waf_block_carries_the_mitigation_header() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let input_header = "GET /api/users?id=1'%20OR%201=1%20-- HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let result = plugin
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected a block response");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
    assert_eq!(mitigated_of(&resp).as_deref(), Some("block"));
}

/// D26: a clean request never carries the marker — its presence alone must
/// mean security intervened.
#[tokio::test]
async fn test_a_clean_request_carries_no_mitigation_header() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let input_header =
        "GET /api/users?page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let result = plugin
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert!(matches!(result, RequestPluginResult::Continue));
}

/// D26: the marker value is a fixed vocabulary word, never a rule id,
/// rule name or matched payload — the header must not leak what fired.
#[test]
fn test_the_mitigation_header_leaks_no_rule_detail() {
    let blocked = stamp_mitigated(
        block_page("req-1", "SQLi rule matched PINGWAF-1002"),
        false,
    );
    assert_eq!(mitigated_of(&blocked).as_deref(), Some("block"));

    let challenged = stamp_mitigated(
        block_page("req-2", "challenge for PINGWAF-1005"),
        true,
    );
    assert_eq!(mitigated_of(&challenged).as_deref(), Some("challenge"));

    for response in [&blocked, &challenged] {
        let headers = response.headers.as_ref().expect("headers");
        let marker_values: Vec<&str> = headers
            .iter()
            .filter(|(name, _)| name.as_str() == "x-pingwaf-mitigated")
            .map(|(_, value)| value.to_str().unwrap_or_default())
            .collect();
        // Exactly one marker, and never a rule identifier in it.
        assert_eq!(marker_values.len(), 1);
        let value = marker_values[0];
        assert!(matches!(value, "block" | "challenge"), "{value}");
        assert!(!value.contains("PINGWAF"), "{value}");
        assert!(!value.contains("1002"), "{value}");
    }
}

/// D26: stamping is idempotent in the on-the-wire sense — the marker is
/// replaced, never duplicated, when a page builder already set it.
#[test]
fn test_stamping_replaces_a_preexisting_marker() {
    let once = stamp_mitigated(block_page("req-3", "blocked"), false);
    let twice = stamp_mitigated(once, false);
    let markers = twice
        .headers
        .as_ref()
        .expect("headers")
        .iter()
        .filter(|(name, _)| name.as_str() == "x-pingwaf-mitigated")
        .count();
    assert_eq!(markers, 1);
}

#[tokio::test]
async fn test_passes_clean_request() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let input_header =
        "GET /api/users?page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let result = plugin
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert!(result == RequestPluginResult::Continue);
}

#[tokio::test]
async fn test_blocks_body_without_content_length() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(
            r###"mode = "block"
inspect_body = true"###,
        )
        .unwrap(),
    )
    .unwrap();

    // The header shape an HTTP/2 or HTTP/3 client sends: no
    // `Content-Length` (legal — END_STREAM delimits the body) and no
    // `Transfer-Encoding` (forbidden by both protocols). The old
    // header-only `has_body` test found no body here, so the body stage
    // was never registered and `handle_request_body` had nothing to
    // inspect: the payload below reached the upstream unread.
    let input_header = "POST /api/search HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();

    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    assert!(result == RequestPluginResult::Continue);
    let request_id = ctx
        .state
        .request_id
        .clone()
        .expect("the plugin mints a request id");
    assert!(
        DEFERRED_BODY.contains_key(&request_id),
        "the body stage must be registered for a bodyless-header POST"
    );

    // The staged bytes are inspected at end of stream.
    let mut body = Some(bytes::Bytes::from_static(b"q=1' OR 1=1--"));
    let response = plugin
        .handle_request_body(&mut session, &mut ctx, &mut body, true)
        .unwrap();
    let response = response.expect("the payload should be blocked");
    assert_eq!(http::StatusCode::FORBIDDEN, response.status);
}

#[tokio::test]
async fn test_body_stage_not_registered_for_a_bodyless_get() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(
            r###"mode = "block"
inspect_body = true"###,
        )
        .unwrap(),
    )
    .unwrap();

    // The other side of the balance: a GET really cannot carry a body,
    // so registering the stage for it would only cost a map insert and
    // an empty-buffer inspection per request.
    let input_header = "GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    let request_id = ctx.state.request_id.clone().unwrap();
    assert!(!DEFERRED_BODY.contains_key(&request_id));
}

#[tokio::test]
async fn test_acme_challenge_path_is_skipped() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // A CA http-01 validation request must never be evaluated: no rule
    // run, no block page — otherwise certificates could never issue on
    // a WAF-protected site.
    let input_header = "GET /.well-known/acme-challenge/x-token HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let result = plugin
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert!(result == RequestPluginResult::Skipped);
}

/// The visitor-auth pages are skipped by the WAF, whatever any rule says.
///
/// Regression: the visitor plugin runs *after* this one, so a rule that
/// matched `/_pingwaf/login` answered the site's own front door with a
/// block page. Found by driving the flow against a live deployment — a
/// burst of sign-ins tripped a rule and every later visit to the login
/// page returned 403 until the IP was unblocked by hand, which is a
/// lockout with no way back in from the site itself.
#[tokio::test]
async fn test_visitor_auth_paths_are_skipped() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    for path in [
        crate::visitor_auth::LOGIN_PATH,
        crate::visitor_auth::LOGOUT_PATH,
        crate::visitor_auth::PORTAL_PATH,
        crate::visitor_auth::PASSKEY_LOGIN_PATH,
    ] {
        let input_header =
            format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(
            result == RequestPluginResult::Skipped,
            "{path} must be skipped, or a rule can lock a visitor out"
        );
    }

    // Nothing else under the prefix is skipped. A prefix test would hand
    // `/_pingwaf/anything` — and `/_pingwaf/../admin`, which most origins
    // normalise back — to the upstream with no rule evaluation, on every
    // site. Found by driving the login flow against a live deployment: on a
    // site with no login page, `/_pingwaf/anything` reached the origin
    // while `/.env` was still blocked.
    for path in [
        "/_pingwaf/anything",
        "/_pingwaf/../admin",
        "/_pingwaf/",
        "/_pingwaf",
    ] {
        let input_header =
            format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = plugin
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert!(
            result != RequestPluginResult::Skipped,
            "{path} must still be evaluated: it is not an endpoint"
        );
    }

    // The site's own content is still evaluated — the skip is the auth
    // surface, not everything.
    let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let result = plugin
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert!(
        result != RequestPluginResult::Skipped,
        "the site's own content must still be evaluated"
    );
}
