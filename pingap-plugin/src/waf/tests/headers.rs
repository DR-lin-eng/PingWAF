use super::*;

#[test]
fn server_timing_lists_every_phase() {
    assert_eq!(
        server_timing_value(3, Some(8), "hit", 12),
        "waf;dur=3, upstream;dur=8, cache;desc=\"hit\", total;dur=12"
    );
    // A generated answer has no upstream; cache is omitted when disabled.
    assert_eq!(
        server_timing_value(0, None, "", 1),
        "waf;dur=0, total;dur=1"
    );
}

#[test]
fn server_timing_is_appended_to_an_origin_header() {
    assert_eq!(
        merge_server_timing(Some("origin;dur=5"), "waf;dur=1, total;dur=2"),
        "waf;dur=1, total;dur=2, origin;dur=5"
    );
    assert_eq!(merge_server_timing(None, "total;dur=1"), "total;dur=1");
    assert_eq!(merge_server_timing(Some(""), "total;dur=1"), "total;dur=1");
}

#[test]
fn generated_response_merges_server_timing_headers() {
    let mut response = block_page("req-1", "blocked");
    insert_server_timing(&mut response, "waf;dur=1, total;dur=2");
    insert_server_timing(&mut response, "waf;dur=3, total;dur=4");

    let value = response
        .headers
        .as_ref()
        .unwrap()
        .iter()
        .find(|(name, _)| name.as_str() == "server-timing")
        .map(|(_, value)| value.to_str().unwrap().to_string())
        .unwrap();
    assert_eq!(value, "waf;dur=3, total;dur=4, waf;dur=1, total;dur=2");
}

/// Standalone deployments have no agent, but the challenge plugin still
/// signs with the process-wide fallback: clearance validation must use the
/// same key instead of rejecting every cookie.
#[tokio::test]
async fn clearance_is_valid_without_an_agent() {
    let _guard = lock_agent().await;
    PingWafAgent::set_agent_instance(None);

    let secret = resolve_cookie_secret("");
    let manager = CookieManager::new(secret.as_bytes(), 3600);
    let cookie = manager.issue_clearance(
        ClearanceLevel::NonInteractive,
        "example.com",
        "fingerprint",
    );
    assert!(clearance_valid(Some(cookie), "example.com"));
}

/// A broad rule must not challenge the endpoint that issues the clearance
/// cookie; otherwise the page can never finish.
#[tokio::test]
async fn verify_endpoint_is_not_evaluated_by_rules() {
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();
    let input = "POST /_pingwaf/challenge/verify HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
    let mock_io = Builder::new().read(input.as_bytes()).build();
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
    assert!(matches!(result, RequestPluginResult::Skipped));
}
