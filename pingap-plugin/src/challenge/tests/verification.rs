use super::*;

/// Runs one solution submission against the verify endpoint.
async fn run_verify_submission_as(
    plugin: &ChallengePlugin,
    host: &str,
    client_ip: &str,
    payload: &serde_json::Value,
) -> RequestPluginResult {
    let body = payload.to_string();
    let forwarded = if client_ip.is_empty() {
        String::new()
    } else {
        format!("X-Forwarded-For: {client_ip}\r\n")
    };
    let input_header = format!(
        "POST {VERIFY_ENDPOINT} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n{forwarded}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = TestSession::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    plugin
        .handle_request(
            TestPluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap()
}

/// Reads a `field: value` entry out of the challenge page's JS config.
fn page_config(body: &str, field: &str) -> String {
    let marker = format!("{field}: ");
    let start = body
        .find(&marker)
        .unwrap_or_else(|| panic!("{field} missing from page"))
        + marker.len();
    let rest = &body[start..];
    let end = rest.find(",\n").unwrap_or(rest.len());
    rest[..end].trim().trim_matches('"').to_string()
}

/// The submission the page would send for `request_id`/`nonce` at
/// `difficulty`, with an empty User-Agent matching the mock request.
fn verify_payload(
    request_id: &str,
    solution: &str,
    timestamp: i64,
) -> serde_json::Value {
    serde_json::json!({
        "request_id": request_id,
        "solution": solution,
        "fingerprint_json": serde_json::json!({
            "user_agent": "",
            "screen_width": 1920,
            "screen_height": 1080,
            "timezone_offset": 0,
            "language": "en",
            "platform": "MacIntel",
            "canvas_hash": "abc",
            "webgl_vendor": "",
            "webgl_renderer": "",
            "plugins_count": 0,
            "touch_support": false,
            "hardware_concurrency": 8,
            "device_memory": 8.0
        })
        .to_string(),
        "timestamp": timestamp,
    })
}

/// Brute-forces a solution that satisfies `difficulty` for `nonce`.
fn solve(nonce: &str, difficulty: u32) -> String {
    (0u32..)
        .map(|candidate| candidate.to_string())
        .find(|candidate| {
            pingwaf_challenge::js_challenge::verify::verify_proof_of_work(
                nonce, candidate, difficulty,
            )
        })
        .expect("a solution")
}

/// A solution that does *not* satisfy `difficulty` for `nonce`.
fn unsolved(nonce: &str, difficulty: u32) -> String {
    (0u32..)
        .map(|candidate| candidate.to_string())
        .find(|candidate| {
            !pingwaf_challenge::js_challenge::verify::verify_proof_of_work(
                nonce, candidate, difficulty,
            )
        })
        .expect("an unsolved candidate")
}

/// Requests one challenge page as `client_ip` and returns
/// (status, body, request id). The address is explicit because the guards
/// are process-wide: a test that asserts a budget must describe a client
/// of its own.
async fn challenge_page_as(
    plugin: &ChallengePlugin,
    host: &str,
    client_ip: &str,
) -> (StatusCode, String, String) {
    let RequestPluginResult::Respond(resp) =
        run_challenge_request_as(plugin, host, "/dashboard", client_ip).await
    else {
        panic!("expected a challenge response");
    };
    let body = String::from_utf8_lossy(&resp.body).to_string();
    let request_id = page_config(&body, "requestId");
    (resp.status, body, request_id)
}

/// Clears the process-wide guard tables when the test ends, so a test that
/// deliberately saturates them cannot leak into the next one. Every test
/// that touches a budget holds the agent lock, so the tables are its own
/// while it runs.
struct GuardTablesReset;

impl Drop for GuardTablesReset {
    fn drop(&mut self) {
        ISSUE_LIMITER.clear();
        VERIFY_LIMITER.clear();
        DIFFICULTY_PRESSURE.clear();
    }
}

#[tokio::test]
async fn address_retry_requires_valid_work_and_spends_the_new_addresses_budget()
{
    let config = site_challenge_config(1, 60, 4, 8);
    let (_guard, _agent, _dir) = install_challenge_agent(Some(config)).await;
    let _reset = GuardTablesReset;
    let host = "example.com";
    let first = "2001:db8::42";
    let second = "192.0.2.42";
    let limits = ChallengeLimits::standalone(4, 8, 1, 60);
    let key = guard_key(host, second);
    note_verification(&key, limits.adaptive, false, now_secs());
    for (kind, status) in [
        (ChallengeKind::Js, None),
        (ChallengeKind::ProxiedBot, Some(403)),
        (ChallengeKind::ProxiedBot, Some(429)),
    ] {
        let id = generate_request_id();
        let nonce =
            store_pending(&id, host, "/", first, "browser", 4, kind).unwrap();
        let pending = peek_pending(&id).unwrap();
        let mut submission = ChallengeSubmission {
            request_id: id.clone(),
            challenge_nonce: nonce.clone(),
            fingerprint_json: "test-fingerprint".into(),
            site_id: host.into(),
            solution: unsolved(&nonce, 4),
            timestamp: now_secs(),
        };
        let offer = |s: &ChallengeSubmission| {
            pending.offer_address_retry(s, second, limits, 300)
        };
        assert!(offer(&submission).is_none());
        submission.solution = solve(&nonce, 4);
        let response = offer(&submission);
        assert_eq!(response.as_ref().map(|r| r.status.as_u16()), status);
        if let Some(response) = response {
            assert!(header_value(&response, "set-cookie").is_none());
        }
        if status == Some(403) {
            let proof = pending.address_proof().unwrap();
            assert_eq!(
                proof.proof().1,
                5,
                "use the new address's adaptive difficulty"
            );
            assert!(proof.issued_to(second));
            assert!(!proof.issued_to(first));
        } else {
            assert!(pending.address_proof().is_none());
        }
        assert!(offer(&submission).is_none());
        assert!(consume_pending(&id, &pending), "the original slot survives");
    }
}

/// A client above the site's issuance limit gets an explicit 429 (a
/// challenge it cannot complete would just loop), stamped as mitigated.
#[tokio::test]
async fn test_issuance_over_the_limit_returns_429() {
    let (_guard, _agent, _dir) =
        install_challenge_agent(Some(site_challenge_config(2, 300, 4, 4)))
            .await;
    let _reset = GuardTablesReset;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();
    // The guards are process-wide, so this test uses a client address no
    // other test issues for.
    let client = "198.51.100.11";

    for _ in 0..2 {
        let (status, _, _) =
            challenge_page_as(&plugin, "example.com", client).await;
        assert_eq!(StatusCode::SERVICE_UNAVAILABLE, status);
    }
    let RequestPluginResult::Respond(resp) =
        run_challenge_request_as(&plugin, "example.com", "/dashboard", client)
            .await
    else {
        panic!("over the issuance limit the plugin must answer");
    };
    assert_eq!(StatusCode::TOO_MANY_REQUESTS, resp.status);
    let body = String::from_utf8_lossy(&resp.body).to_string();
    assert!(body.contains("Rate Limit Exceeded"), "body: {body}");
    assert_eq!(
        Some("block"),
        header_value(&resp, "x-pingwaf-mitigated").as_deref()
    );
    assert_eq!(Some("pingwaf"), header_value(&resp, "server").as_deref());
}

/// Regression (R1): a full issuance table must not lock new visitors out.
///
/// `Saturated` means "the table is full of *other* clients", not "this
/// client is over budget" — only `Deny` may refuse a page. Treating
/// saturation as a refusal turned an attacker's address space into a
/// site-wide outage, because every visitor the table had no room for got
/// a 429.
#[tokio::test]
async fn test_saturated_issuance_table_still_issues_a_challenge() {
    let (_guard, _agent, _dir) =
        install_challenge_agent(Some(site_challenge_config(300, 300, 4, 4)))
            .await;
    let _reset = GuardTablesReset;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();

    // Fill the shared budget exactly as a many-source flood would: one
    // key per address, none of them over its own limit.
    let now = now_secs();
    for index in 0..DEFAULT_MAX_TRACKED_KEYS {
        ISSUE_LIMITER.allow(&format!("filler.example:{index}"), 5, now);
    }
    assert_eq!(
        LimitDecision::Saturated,
        ISSUE_LIMITER.allow("new.example:203.0.113.99", 5, now),
        "the table must actually be saturated for this test to mean anything"
    );

    // A visitor the table has never seen still gets a challenge page, and
    // the page is solvable: the difficulty it states is the one recorded
    // with the pending entry, so verification accepts the same work.
    let (status, body, request_id) =
        challenge_page_as(&plugin, "example.com", "198.51.100.14").await;
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, status);
    assert_eq!("4", page_config(&body, "difficulty"));
    let pending = peek_pending(&request_id).expect("pending challenge");
    assert_eq!(4, pending.difficulty);
}

/// Over the verification limit an attempt fails closed *before* the
/// pending lookup, so a flood of guesses cannot spend a legitimate
/// visitor's nonce.
#[tokio::test]
async fn test_verify_over_the_limit_does_not_consume_the_nonce() {
    let (_guard, _agent, _dir) =
        install_challenge_agent(Some(site_challenge_config(300, 2, 4, 4)))
            .await;
    let _reset = GuardTablesReset;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();
    let client = "198.51.100.12";

    let (_, _, request_id) =
        challenge_page_as(&plugin, "example.com", client).await;
    let pending = peek_pending(&request_id).expect("pending challenge");
    let timestamp = chrono::Utc::now().timestamp();
    let wrong =
        verify_payload(&request_id, &unsolved(&pending.nonce, 4), timestamp);

    // Two wrong answers are allowed through to the verifier and rejected
    // there; the pending entry survives (a failed proof is retryable).
    for _ in 0..2 {
        let RequestPluginResult::Respond(resp) =
            run_verify_submission_as(&plugin, "example.com", client, &wrong)
                .await
        else {
            panic!("a wrong solution must be rejected");
        };
        assert_eq!(StatusCode::FORBIDDEN, resp.status);
        assert!(peek_pending(&request_id).is_some());
    }

    // The third attempt is over the limit: a 429, and the nonce is still
    // there — the visitor can retry once the window rolls over.
    let RequestPluginResult::Respond(resp) = run_verify_submission_as(
        &plugin,
        "example.com",
        client,
        &verify_payload(
            &request_id,
            &solve(&pending.nonce, 4),
            chrono::Utc::now().timestamp(),
        ),
    )
    .await
    else {
        panic!("over the verify limit the plugin must answer");
    };
    assert_eq!(StatusCode::TOO_MANY_REQUESTS, resp.status);
    assert!(peek_pending(&request_id).is_some());
}

/// Regression (R4): the over-limit verification refusal answers the
/// request itself, so the access-log response phase never runs. It must be
/// written explicitly, like every other edge-generated response — an
/// invisible 429 would make the limiter look like a silent outage.
#[tokio::test]
async fn verify_rate_limit_is_written_to_the_access_log() {
    let (_guard, agent, _dir) =
        install_challenge_agent(Some(site_challenge_config(300, 1, 4, 4)))
            .await;
    let _reset = GuardTablesReset;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();
    let client = "198.51.100.15";
    let (_, _, request_id) =
        challenge_page_as(&plugin, "example.com", client).await;
    let pending = peek_pending(&request_id).expect("pending challenge");
    // The issuance page itself is logged; this test is about the refusal.
    while agent.client.pop_log().await.is_some() {}

    let wrong = verify_payload(
        &request_id,
        &unsolved(&pending.nonce, 4),
        chrono::Utc::now().timestamp(),
    );
    // The one allowed attempt reaches the verifier and is rejected there;
    // that answer is a plain 403, not a generated edge response.
    let RequestPluginResult::Respond(resp) =
        run_verify_submission_as(&plugin, "example.com", client, &wrong).await
    else {
        panic!("a wrong solution must be rejected");
    };
    assert_eq!(StatusCode::FORBIDDEN, resp.status);
    assert!(agent.client.pop_log().await.is_none());

    // The next attempt is over the budget: a 429 that must be logged.
    let RequestPluginResult::Respond(resp) =
        run_verify_submission_as(&plugin, "example.com", client, &wrong).await
    else {
        panic!("over the verify limit the plugin must answer");
    };
    assert_eq!(StatusCode::TOO_MANY_REQUESTS, resp.status);
    let entry = agent
        .client
        .pop_log()
        .await
        .expect("the verify 429 must reach the access log");
    assert_eq!(429, entry.response_status);
    assert_eq!(request_id, entry.request_id);
    assert_eq!(client, entry.client_ip);
    assert_eq!("site-1", entry.site_id);
}

/// Adaptive difficulty: repeated verification failures raise the work the
/// next page states, up to the site's ceiling, and the same page's
/// solution verifies — the value is per challenge, not a static setting.
#[tokio::test]
async fn test_adaptive_difficulty_raises_then_resets() {
    let (_guard, _agent, _dir) =
        install_challenge_agent(Some(site_challenge_config(300, 300, 4, 6)))
            .await;
    let _reset = GuardTablesReset;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();
    let client = "198.51.100.13";

    let (_, body, request_id) =
        challenge_page_as(&plugin, "example.com", client).await;
    assert_eq!("4", page_config(&body, "difficulty"));

    // Three failures are three steps, capped at the site's max.
    let pending = peek_pending(&request_id).expect("pending challenge");
    let wrong = verify_payload(
        &request_id,
        &unsolved(&pending.nonce, 4),
        chrono::Utc::now().timestamp(),
    );
    for _ in 0..3 {
        let RequestPluginResult::Respond(resp) =
            run_verify_submission_as(&plugin, "example.com", client, &wrong)
                .await
        else {
            panic!("a wrong solution must be rejected");
        };
        assert_eq!(StatusCode::FORBIDDEN, resp.status);
    }

    let (_, raised_body, raised_id) =
        challenge_page_as(&plugin, "example.com", client).await;
    assert_eq!(
        "6",
        page_config(&raised_body, "difficulty"),
        "failures must raise the issued difficulty up to the ceiling"
    );

    // The page and the verifier agree on that difficulty: solving it
    // mints a clearance.
    let raised = peek_pending(&raised_id).expect("pending challenge");
    let RequestPluginResult::Respond(resp) = run_verify_submission_as(
        &plugin,
        "example.com",
        client,
        &verify_payload(
            &raised_id,
            &solve(&raised.nonce, 6),
            chrono::Utc::now().timestamp(),
        ),
    )
    .await
    else {
        panic!("the page's own solution must verify");
    };
    assert_eq!(StatusCode::OK, resp.status);
    assert!(
        header_value(&resp, "set-cookie")
            .unwrap_or_default()
            .contains(&plugin.cookie_name)
    );

    // A success resets the pressure: the next visitor state is the base.
    assert!(
        !DIFFICULTY_PRESSURE.contains_key(&guard_key("example.com", client)),
        "success must clear the pressure"
    );
    let (_, reset_body, _) =
        challenge_page_as(&plugin, "example.com", client).await;
    assert_eq!("4", page_config(&reset_body, "difficulty"));
}

#[tokio::test]
async fn verification_requires_the_issuing_host_without_spending_its_budget() {
    let (_lock, _agent, _dir) =
        install_challenge_agent(Some(site_challenge_config(4, 1, 4, 4))).await;
    let _reset = GuardTablesReset;
    let plugin =
        ChallengePlugin::new(&toml::from_str::<PluginConf>("").unwrap())
            .unwrap();
    let ip = "192.0.2.171";
    let (_, _, id) = challenge_page_as(&plugin, "example.com", ip).await;
    let pending = peek_pending(&id).unwrap();
    let payload = verify_payload(&id, &solve(&pending.nonce, 4), now_secs());
    for (host, status) in [
        ("bare.example.com", 403),
        ("EXAMPLE.com:8443", 200),
        ("example.com", 403),
    ] {
        let RequestPluginResult::Respond(r) =
            run_verify_submission_as(&plugin, host, ip, &payload).await
        else {
            panic!("verify should answer")
        };
        assert_eq!(r.status.as_u16(), status);
        assert_eq!(header_value(&r, "set-cookie").is_some(), status == 200);
    }
}

#[tokio::test]
async fn oversized_verification_is_rejected_without_parsing_a_partial_object() {
    let _lock = lock_agent().await;
    let plugin =
        ChallengePlugin::new(&toml::from_str::<PluginConf>("").unwrap())
            .unwrap();
    let value = serde_json::json!({"padding":" ".repeat(MAX_VERIFY_BODY)});
    let RequestPluginResult::Respond(r) =
        run_verify_submission_as(&plugin, "example.com", "192.0.2.129", &value)
            .await
    else {
        panic!("verify should answer")
    };
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(header_value(&r, "set-cookie").is_none());
}

#[tokio::test]
async fn repeated_failure_is_site_scoped_and_only_a_consumed_solution_resets_it()
 {
    let config = site_challenge_config(60, 60, 4, 4);
    let (_guard, agent, _dir) =
        install_challenge_agent(Some(config.clone())).await;
    let _reset = GuardTablesReset;
    agent
        .rule_cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".into(),
            config_hash: "new-policy".into(),
            challenge: Some(config),
            waf: Some(proto::WafConfig {
                enabled: true,
                mode: 2,
                auto_ban: Some(proto::WafAutoBan::RECOMMENDED),
                http_defense: Some(proto::HttpDefense {
                    challenge: Some(proto::ChallengeAbuse {
                        mode: "block".into(),
                        threshold: 2,
                        window_secs: 60,
                        duration_secs: 120,
                        unanswered_threshold: 0,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();
    let client = "198.51.100.58";
    let host = "example.com";
    let other = "198.51.100.59";
    let now = now_secs();
    let (_, _, id) = challenge_page_as(&plugin, host, client).await;
    let pending = peek_pending(&id).unwrap();
    let wrong = verify_payload(&id, &unsolved(&pending.nonce, 4), now);
    for (h, ip) in [(host, other), ("bare.example.com", client), (host, client)]
    {
        let RequestPluginResult::Respond(response) =
            run_verify_submission_as(&plugin, h, ip, &wrong).await
        else {
            panic!()
        };
        assert_eq!(response.status, 403);
    }
    assert!(!agent.is_ip_blocked("site-1", client));
    assert!(!agent.is_ip_blocked("site-1", other));
    let valid = verify_payload(&id, &solve(&pending.nonce, 4), now);
    let RequestPluginResult::Respond(ok) =
        run_verify_submission_as(&plugin, host, client, &valid).await
    else {
        panic!()
    };
    assert_eq!(ok.status, 200);
    for _ in 0..3 {
        run_verify_submission_as(&plugin, host, client, &valid).await;
    }
    assert!(!agent.is_ip_blocked("site-1", client));
    let (_, _, id) = challenge_page_as(&plugin, host, client).await;
    let pending = peek_pending(&id).unwrap();
    let wrong = verify_payload(&id, &unsolved(&pending.nonce, 4), now);
    for blocked in [false, true] {
        run_verify_submission_as(&plugin, host, client, &wrong).await;
        assert_eq!(agent.is_ip_blocked("site-1", client), blocked);
    }
    assert!(!agent.is_ip_blocked("site-2", client));
    let valid = verify_payload(&id, &solve(&pending.nonce, 4), now);
    let RequestPluginResult::Respond(denied) =
        run_verify_submission_as(&plugin, host, client, &valid).await
    else {
        panic!()
    };
    assert_eq!(denied.status, 403);
    assert!(peek_pending(&id).is_some());
    agent.rule_cache.unblock_ip("site-1", client);
    let RequestPluginResult::Respond(ok) =
        run_verify_submission_as(&plugin, host, client, &valid).await
    else {
        panic!()
    };
    assert_eq!(ok.status, 200);
}
