//! Drive the complete early gate order. Tests use dummy identifiers and
//! never send requests to a real service.
use super::*;

fn load(agent: &PingWafAgent, bundle: proto::RuleBundle) {
    let hash = generate_request_id();
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            sites: vec![proto::Site {
                id: "s1".into(),
                domain: "example.com".into(),
                name: "test".into(),
                rules: Some(proto::RuleBundle {
                    site_id: "s1".into(),
                    config_hash: hash.clone(),
                    ..bundle
                }),
                ..Default::default()
            }],
            config_hash: hash,
            ..Default::default()
        })
        .unwrap();
}

fn plugin() -> WafPlugin {
    WafPlugin::new(&toml::from_str::<PluginConf>("mode = 'block'").unwrap())
        .unwrap()
}

fn credentials() -> proto::BasicAuthConfig {
    proto::BasicAuthConfig {
        enabled: true,
        credentials: vec![proto::BasicAuthCredential {
            username: "sample".into(),
            authorization: base64_encode("sample:accepted"),
        }],
        ..Default::default()
    }
}

fn guarded_login(observe: bool) -> proto::RuleBundle {
    let policy = proto::UrlCcPolicy {
        rules: vec![proto::UrlCcRule {
            name: "login".into(),
            path: "/private".into(),
            method: "*".into(),
            match_type: "prefix".into(),
            enabled: true,
            mode: "challenge".into(),
            error_limit: Some(proto::UrlCcErrors {
                threshold: 2,
                window_secs: 60,
                cooldown_secs: 10,
                status_codes: vec![401],
                include_basic_auth: true,
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    proto::RuleBundle {
        challenge: Some(proto::ChallengeConfig {
            enabled: true,
            url_cc: Some(policy.for_transport()),
            ..Default::default()
        }),
        basic_auth: Some(credentials()),
        observation_mode: observe,
        waf: Some(proto::WafConfig {
            enabled: false,
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn gate_status(
    plugin: &WafPlugin,
    ip: &str,
    path: &str,
    auth: &str,
) -> u16 {
    let header = if auth.is_empty() {
        String::new()
    } else {
        format!("Authorization: Basic {}\r\n", base64_encode(auth))
    };
    let raw =
        format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n{header}\r\n");
    match run_request_raw(plugin, &raw, ip).await {
        RequestPluginResult::Respond(response) => response.status.as_u16(),
        RequestPluginResult::Continue => 200,
        _ => panic!("expected this site to be evaluated"),
    }
}

#[tokio::test]
async fn initial_basic_prompt_is_not_a_failure_and_only_the_matching_source_is_cooled()
 {
    let (_lock, agent, _dir) = install_test_agent().await;
    load(&agent, guarded_login(false));
    let plugin = plugin();
    let ip = "192.0.2.10";
    for _ in 0..4 {
        assert_eq!(gate_status(&plugin, ip, "/private", "").await, 401);
    }
    for _ in 0..2 {
        assert_eq!(
            gate_status(&plugin, ip, "/private/a", "sample:rejected").await,
            401
        );
    }
    assert_eq!(
        gate_status(&plugin, ip, "/private/b", "sample:accepted").await,
        429
    );
    assert_eq!(gate_status(&plugin, ip, "/private", "").await, 401);
    assert_eq!(
        gate_status(&plugin, ip, "/outside", "sample:accepted").await,
        200
    );
    assert_eq!(
        gate_status(&plugin, "192.0.2.11", "/private", "sample:accepted").await,
        200
    );
    let status = agent.rule_cache.cache_statuses()[0].url_cc[0];
    assert_eq!(
        (
            status.basic_auth_failures,
            status.origin_errors,
            status.error_hits
        ),
        (2, 0, 1)
    );
    assert_eq!(status.error_cooldowns, 1);
}

#[tokio::test]
async fn observation_keeps_authentication_and_never_carries_a_penalty_into_enforcement()
 {
    let (_lock, agent, _dir) = install_test_agent().await;
    load(&agent, guarded_login(true));
    let plugin = plugin();
    let ip = "192.0.2.77";
    for _ in 0..3 {
        assert_eq!(
            gate_status(&plugin, ip, "/private", "sample:rejected").await,
            401
        );
    }
    assert_eq!(
        gate_status(&plugin, ip, "/private", "sample:accepted").await,
        200
    );
    load(&agent, guarded_login(false));
    assert_eq!(
        gate_status(&plugin, ip, "/private", "sample:accepted").await,
        200
    );
}

#[tokio::test]
async fn solved_ip_challenge_keeps_both_the_login_gate_and_following_custom_rules()
 {
    let (_lock, agent, _dir) = install_test_agent().await;
    load(
        &agent,
        proto::RuleBundle {
            ip_access_rules: vec![proto::IpAccessRule {
                id: "check".into(),
                enabled: true,
                action: proto::IpAccessAction::IpAccessChallenge as i32,
                ip_ranges: vec!["192.0.2.0/24".into()],
                ..Default::default()
            }],
            basic_auth: Some(credentials()),
            waf: Some(proto::WafConfig {
                enabled: true,
                mode: proto::WafMode::Block as i32,
                custom_rules: vec![proto::WafRule {
                    id: "locked".into(),
                    enabled: true,
                    mode: proto::WafMode::Block as i32,
                    action: proto::WafAction::Block as i32,
                    expression: r#"http.request.uri.path eq "/locked""#.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let plugin = plugin();
    let secret = resolve_cookie_secret("");
    let cookie = CookieManager::new(secret.as_bytes(), 300).issue_clearance(
        ClearanceLevel::NonInteractive,
        "example.com",
        "test",
    );
    for (auth, expected) in [
        ("".to_owned(), 401),
        (
            format!(
                "Authorization: Basic {}\r\n",
                base64_encode("sample:accepted")
            ),
            403,
        ),
    ] {
        let raw = format!(
            "GET /locked HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\nCookie: {CLEARANCE_COOKIE_NAME}={cookie}\r\n{auth}\r\n"
        );
        let RequestPluginResult::Respond(r) =
            run_request_raw(&plugin, &raw, "192.0.2.37").await
        else {
            panic!("later policy must still be evaluated")
        };
        assert_eq!(r.status.as_u16(), expected);
    }
}

#[tokio::test]
async fn a_challenge_exception_still_runs_later_block_rules() {
    let (_lock, agent, _dir) = install_test_agent().await;
    let rate = |name, action| {
        rate_rule(
            name,
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            1,
            action,
            10,
        )
    };
    load(
        &agent,
        proto::RuleBundle {
            path_exceptions: vec![proto::PathException {
                id: "no-js".into(),
                path: "/page".into(),
                enabled: true,
                skip_layers: vec!["challenge".into()],
                ..Default::default()
            }],
            rate_limit_rules: vec![
                rate("document", proto::WafAction::Challenge),
                rate("hard", proto::WafAction::Block),
            ],
            ..Default::default()
        },
    );
    let plugin = plugin();
    let raw =
        "GET /page HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\n\r\n";
    assert_eq!(
        run_request_raw(&plugin, raw, "192.0.2.19").await,
        RequestPluginResult::Continue
    );
    let RequestPluginResult::Respond(response) =
        run_request_raw(&plugin, raw, "192.0.2.19").await
    else {
        panic!("hard limit missing")
    };
    assert_eq!(response.status.as_u16(), 429);
}

#[tokio::test]
async fn file_rules_stage_only_matching_multipart_and_block_before_body_forwarding()
 {
    let (_lock, agent, _dir) = install_test_agent().await;
    let rule=proto::WafRule{
        id:"file-types".into(),name:"Upload extension".into(),mode:proto::WafMode::Block as i32,
        enabled:true,action:proto::WafAction::Block as i32,
        expression:r#"http.request.uri.path eq "/files" and http.request.body.file_ext in {"php" "jsp"}"#.into(),
        ..Default::default()
    };
    load(
        &agent,
        proto::RuleBundle {
            waf: Some(proto::WafConfig {
                enabled: true,
                mode: proto::WafMode::Block as i32,
                advanced_mode: false,
                custom_rules: vec![rule],
                auto_ban: Some(proto::WafAutoBan::RECOMMENDED),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let plugin = plugin();
    let first=b"--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"sample.";
    for (path, mime, staged) in [
        ("/other", "multipart/form-data; boundary=X", false),
        ("/files", "text/plain", false),
        ("/files", "multipart/form-data; boundary=X", true),
    ] {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Type: {mime}\r\nUser-Agent: demo\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        let mut session = Session::new_h1(Box::new(
            Builder::new().read(raw.as_bytes()).build(),
        ));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        assert_eq!(
            plugin
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx
                )
                .await
                .unwrap(),
            RequestPluginResult::Continue
        );
        let mut chunk = Some(Bytes::from_static(first));
        assert!(
            plugin
                .handle_request_body(&mut session, &mut ctx, &mut chunk, false)
                .unwrap()
                .is_none()
        );
        assert_eq!(chunk.as_ref().is_none_or(Bytes::is_empty), staged);
        let mut last =
            Some(Bytes::from_static(b"JSP\"\r\n\r\nsample\r\n--X--\r\n"));
        let result = plugin
            .handle_request_body(&mut session, &mut ctx, &mut last, true)
            .unwrap();
        assert_eq!(
            result.as_ref().map(|r| r.status.as_u16()),
            staged.then_some(403)
        );
    }
}

#[tokio::test]
async fn multiple_monitors_log_each_hit_but_count_the_visit_once() {
    let (_lock, agent, _dir) = install_test_agent().await;
    let mut bundle = guarded_login(false);
    bundle.basic_auth = None;
    bundle.rate_limit_rules = vec![rate_rule(
        "log",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        1,
        proto::WafAction::Log,
        0,
    )];
    let rule = &mut bundle
        .challenge
        .as_mut()
        .unwrap()
        .url_cc
        .as_mut()
        .unwrap()
        .admission_rules[0];
    rule.mode = "monitor".into();
    rule.ip_rpm = 1;
    load(&agent, bundle);
    let plugin = plugin();
    for _ in 0..2 {
        assert_eq!(
            gate_status(&plugin, "192.0.2.99", "/private", "").await,
            200
        );
    }
    assert_eq!(agent.metrics.requests_total(), 2);
    assert_eq!(agent.metrics.blocked_requests_total(), 0);
    let mut events = 0;
    while let Some(entry) = agent.client.pop_log().await {
        assert_eq!(entry.waf_action, "monitor");
        events += 1;
    }
    assert_eq!(events, 2);
}
