use super::*;

#[test]
fn challenge_layer_suppresses_a_policy_challenge() {
    let denial = Denial {
        rule_id: "ip1".to_string(),
        rule_name: "IP rule".to_string(),
        detail: "client ip matched challenge rule".to_string(),
        challenge: true,
        basic_auth: false,
    };
    let request = probe("");

    let skipped = WafPlugin::deny_request(
        None,
        "site1",
        "req-skip",
        "example.com",
        &request,
        &denial,
        "/x",
        test_mint_fallback(4),
        true,
        "ip_geo",
        ChallengeKind::Js,
    );
    assert!(matches!(skipped, RequestPluginResult::Continue));

    // Without the exception the challenge page still goes out, and a
    // block is never suppressed by the challenge layer.
    let served = WafPlugin::deny_request(
        None,
        "site1",
        "req-serve",
        "example.com",
        &request,
        &denial,
        "/x",
        test_mint_fallback(4),
        false,
        "ip_geo",
        ChallengeKind::Js,
    );
    assert!(matches!(served, RequestPluginResult::Respond(_)));

    // A block is never waived by the challenge layer, even when the path
    // exception asks to skip challenges.
    let block = Denial {
        challenge: false,
        ..denial
    };
    let blocked = WafPlugin::deny_request(
        None,
        "site1",
        "req-block",
        "example.com",
        &request,
        &block,
        "/x",
        test_mint_fallback(4),
        true,
        "ip_geo",
        ChallengeKind::Js,
    );
    assert!(matches!(blocked, RequestPluginResult::Respond(_)));
}

/// Reads one response header value, case-insensitively.
fn response_header(resp: &HttpResponse, name: &str) -> Option<String> {
    resp.headers
        .as_ref()?
        .iter()
        .find(|(n, _)| n.as_str() == name)
        .map(|(_, v)| v.to_str().unwrap_or_default().to_string())
}

/// Regression (R2): a challenge minted by a WAF rule / access verdict goes
/// through the same guarded path as the CC gate.
///
/// It used to be built with the plugin's static `pow_difficulty`, which no
/// site configures and which no per-IP budget covered — so a rule
/// challenge ignored the site's difficulty and could be minted without
/// limit. The mint must now use the site's base difficulty, record that
/// difficulty for verification, and cost the shared issuance budget.
#[tokio::test]
async fn waf_challenge_verdicts_share_the_site_difficulty_and_budget() {
    let (_guard, _agent, _dir) =
        crate::challenge::tests::install_challenge_agent(Some(
            crate::challenge::tests::site_challenge_config(1, 300, 6, 6),
        ))
        .await;
    let denial = Denial {
        rule_id: "ip1".to_string(),
        rule_name: "IP rule".to_string(),
        detail: "client ip matched challenge rule".to_string(),
        challenge: true,
        basic_auth: false,
    };
    let mut request = probe("");
    // A client no other test uses: the guards are process-wide.
    request.client_ip = "198.51.100.21".to_string();
    // A fallback that would mint difficulty 20: the site's 6 must win.
    let fallback = test_mint_fallback(20);

    let first = WafPlugin::deny_request(
        None,
        "site-1",
        "req-waf-mint-1",
        "example.com",
        &request,
        &denial,
        "/x",
        fallback,
        false,
        "ip_geo",
        ChallengeKind::Js,
    );
    let RequestPluginResult::Respond(resp) = first else {
        panic!("a challenge denial must answer");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
    let body = String::from_utf8_lossy(&resp.body).to_string();
    assert!(
        body.contains("difficulty: 6"),
        "the site's base difficulty must be used: {body}"
    );
    assert_eq!(
        Some("challenge".to_string()),
        response_header(&resp, "x-pingwaf-mitigated")
    );
    // The page states the difficulty the verifier will demand.
    let pending = crate::challenge::peek_pending("req-waf-mint-1")
        .expect("the WAF mint must register a pending challenge");
    assert_eq!(6, pending.difficulty);

    // The shared budget refuses the next page for the same client: a rule
    // challenge cannot be used to bypass the per-IP limit.
    let second = WafPlugin::deny_request(
        None,
        "site-1",
        "req-waf-mint-2",
        "example.com",
        &request,
        &denial,
        "/x",
        fallback,
        false,
        "ip_geo",
        ChallengeKind::Js,
    );
    let RequestPluginResult::Respond(resp) = second else {
        panic!("over the budget the WAF must answer");
    };
    assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, resp.status);
    assert_eq!(
        Some("block".to_string()),
        response_header(&resp, "x-pingwaf-mitigated")
    );
    assert!(
        crate::challenge::peek_pending("req-waf-mint-2").is_none(),
        "a refused page must not leave a pending challenge"
    );
}
