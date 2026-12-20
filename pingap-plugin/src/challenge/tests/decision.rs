use super::*;

#[test]
fn safe_redirect_target_keeps_same_origin_paths_only() {
    assert_eq!(safe_redirect_target("/admin?id=1"), "/admin?id=1");
    assert_eq!(safe_redirect_target("/"), "/");
    // Protocol-relative and absolute URLs are open-redirect material.
    assert_eq!(safe_redirect_target("//evil.com"), "/");
    assert_eq!(safe_redirect_target("https://evil.com/x"), "/");
    // Backslash tricks browsers into treating this as scheme-relative.
    assert_eq!(safe_redirect_target("/\\evil.com"), "/");
}

#[test]
fn fallback_cookie_secret_is_random_and_stable_per_process() {
    let first = FALLBACK_COOKIE_SECRET.clone();
    assert!(!first.is_empty());
    assert_ne!(first, "change-me");
    assert_eq!(first.len(), 32);
    assert_eq!(FALLBACK_COOKIE_SECRET.clone(), first);
}

#[test]
fn test_challenge_params() {
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(
            r###"
enabled = true
under_attack_mode = true
clearance_duration_secs = 600
rate_threshold = 50
pow_difficulty = 0
cookie_secret = "test-secret"
cookie_name = "__test_clearance"
exempt_paths = ["/health"]
"###,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(plugin.enabled);
    assert_eq!("__test_clearance", plugin.cookie_name);
    assert_eq!(0, plugin.standalone_limits.adaptive.base());
    assert_eq!(
        DEFAULT_ISSUE_LIMIT_PER_MIN,
        plugin.standalone_limits.issue_limit
    );
    assert_eq!(
        DEFAULT_VERIFY_LIMIT_PER_MIN,
        plugin.standalone_limits.verify_limit
    );
    assert_eq!(PluginStep::EarlyRequest, plugin.plugin_step);
}

#[tokio::test]
async fn test_under_attack_challenges() {
    // Standalone behaviour requires the agent paths to stay off, and a
    // sibling test may otherwise hold an installed agent.
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(
            r###"
under_attack_mode = true
pow_difficulty = 0
cookie_secret = "test-secret"
"###,
        )
        .unwrap(),
    )
    .unwrap();

    let input_header = "GET /dashboard HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\n\r\n";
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
        panic!("expected a challenge response");
    };
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, resp.status);
}

#[tokio::test]
async fn test_exempt_path_passes() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(
            r###"
under_attack_mode = true
exempt_paths = ["/health"]
cookie_secret = "test-secret"
"###,
        )
        .unwrap(),
    )
    .unwrap();

    let input_header = "GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n";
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

/// ACME http-01 validation requests pass even in under-attack mode and
/// without any `exempt_paths` entry: challenging the CA would make the
/// certificate unissuable.
#[tokio::test]
async fn test_acme_challenge_path_is_exempt() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(
            r###"
under_attack_mode = true
pow_difficulty = 0
cookie_secret = "test-secret"
"###,
        )
        .unwrap(),
    )
    .unwrap();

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
    assert!(result == RequestPluginResult::Continue);
}

/// A path exception that skips the rate/challenge layer must suppress
/// this plugin's own gate even when the WAF registered no pending entry
/// (the standalone/old-agent case). `rate_limit` is included because
/// this plugin shares its CC rate window with that layer.
#[tokio::test]
async fn test_path_exception_skips_the_challenge_gate() {
    let (_guard, _agent, _dir) = install_challenge_agent_with_exceptions(
        Some(proto::ChallengeConfig {
            enabled: true,
            under_attack_mode: true,
            default_level: proto::ChallengeLevel::ChallengeNonInteractive
                as i32,
            clearance_duration_seconds: 1800,
            exempt_paths: Vec::new(),
            request_threshold: 0,
            browser_integrity_check: true,
            tls_fingerprint_check: false,
            base_difficulty: 20,
            max_difficulty: 24,
            issue_limit_per_minute: 120,
            verify_limit_per_minute: 300,
            adaptive_cc: None,
            url_cc: None,
        }),
        vec![proto::PathException {
            id: "rate-api".to_string(),
            path: "/api".to_string(),
            match_type: proto::PathMatchType::PathMatchPrefix as i32,
            skip_layers: vec!["rate_limit".to_string()],
            enabled: true,
            log_hits: false,
            note: String::new(),
        }],
    )
    .await;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();

    assert!(
        run_challenge_request(&plugin, "example.com", "/api/x").await
            == RequestPluginResult::Continue,
        "the exception must suppress this plugin's gate"
    );
    assert!(matches!(
        run_challenge_request(&plugin, "example.com", "/other").await,
        RequestPluginResult::Respond(_)
    ));
}

/// Under attack mode is enforced per site: the configured site gets the
/// JS challenge, exempt paths pass, and a site without challenge config
/// is never challenged.
#[tokio::test]
async fn test_agent_under_attack_mode_applies_per_site() {
    let (_guard, _agent, _dir) =
        install_challenge_agent(Some(proto::ChallengeConfig {
            enabled: true,
            under_attack_mode: true,
            default_level: proto::ChallengeLevel::ChallengeNonInteractive
                as i32,
            clearance_duration_seconds: 1800,
            exempt_paths: vec!["/health".to_string()],
            request_threshold: 0,
            browser_integrity_check: true,
            tls_fingerprint_check: false,
            base_difficulty: 20,
            max_difficulty: 24,
            issue_limit_per_minute: 120,
            verify_limit_per_minute: 300,
            adaptive_cc: None,
            url_cc: None,
        }))
        .await;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();

    let RequestPluginResult::Respond(resp) =
        run_challenge_request(&plugin, "example.com", "/dashboard").await
    else {
        panic!("expected under-attack mode to challenge");
    };
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, resp.status);

    assert!(
        run_challenge_request(&plugin, "example.com", "/health").await
            == RequestPluginResult::Continue
    );
    assert!(
        run_challenge_request(&plugin, "bare.example.com", "/dashboard").await
            == RequestPluginResult::Continue
    );
}

/// A clearance solved on one site must not exempt another. Per-site
/// engines share the signing secret, so a valid signature only proves
/// that some site in this deployment issued the cookie; the site id
/// inside it says which one, and the plugin has to compare that with the
/// host it is serving. Without the comparison one solved challenge
/// exempted every site — the cookie is portable because it is signed by a
/// secret all of them share.
#[tokio::test]
async fn test_clearance_is_bound_to_the_site_that_issued_it() {
    let (_guard, _agent, _dir) =
        install_challenge_agent(Some(proto::ChallengeConfig {
            enabled: true,
            under_attack_mode: true,
            default_level: proto::ChallengeLevel::ChallengeNonInteractive
                as i32,
            clearance_duration_seconds: 1800,
            exempt_paths: Vec::new(),
            request_threshold: 0,
            browser_integrity_check: false,
            tls_fingerprint_check: false,
            base_difficulty: 20,
            max_difficulty: 24,
            issue_limit_per_minute: 120,
            verify_limit_per_minute: 300,
            adaptive_cc: None,
            url_cc: None,
        }))
        .await;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();
    // Same secret the plugin signs with, so both cookies below verify.
    let manager = pingwaf_challenge::CookieManager::new(b"test-secret", 1800);

    let mine = manager.issue_clearance(
        ClearanceLevel::NonInteractive,
        "example.com",
        "fingerprint",
    );
    assert!(
        run_challenge_request_with_cookie(
            &plugin,
            "example.com",
            "/dashboard",
            &format!("{}={mine}", plugin.cookie_name),
        )
        .await
            == RequestPluginResult::Continue
    );

    let foreign = manager.issue_clearance(
        ClearanceLevel::NonInteractive,
        "bare.example.com",
        "fingerprint",
    );
    let RequestPluginResult::Respond(resp) = run_challenge_request_with_cookie(
        &plugin,
        "example.com",
        "/dashboard",
        &format!("{}={foreign}", plugin.cookie_name),
    )
    .await
    else {
        panic!("a clearance issued for another site must not exempt this one");
    };
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, resp.status);
}

/// A site without challenge config is never challenged, and the verify
/// endpoint stays reachable for challenges issued by other rules.
#[tokio::test]
async fn test_agent_verify_endpoint_is_served() {
    let (_guard, _agent, _dir) = install_challenge_agent(None).await;
    let plugin = ChallengePlugin::new(
        &toml::from_str::<PluginConf>(r###"cookie_secret = "test-secret""###)
            .unwrap(),
    )
    .unwrap();

    // Requests pass everywhere: no site has challenge config.
    assert!(
        run_challenge_request(&plugin, "example.com", "/").await
            == RequestPluginResult::Continue
    );

    // The verify endpoint answers (403 for a malformed body) instead of
    // falling through to the upstream.
    let input_header = "POST /_pingwaf/challenge/verify HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = TestSession::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let result = plugin
        .handle_request(
            TestPluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected the verify endpoint to answer");
    };
    assert_eq!(StatusCode::FORBIDDEN, resp.status);
}
/// A cache snapshot (or an older control plane) that predates the new
/// settings deserialises them as 0; the guards must fall back to the
/// documented defaults instead of issuing difficulty-0 challenges, so an
/// existing site keeps behaving exactly as before.
#[test]
fn a_site_without_the_new_settings_keeps_difficulty_20() {
    let cfg: CacheChallengeConfig = serde_json::from_value(serde_json::json!({
        "enabled": true,
        "under_attack_mode": false,
        "default_level": "non_interactive",
        "clearance_duration_seconds": 1800,
        "exempt_paths": [],
        "request_threshold": 100,
        "browser_integrity_check": true,
        "tls_fingerprint_check": false,
    }))
    .expect("a snapshot written before the settings existed");
    let limits = site_limits(&cfg);
    assert_eq!(20, limits.adaptive.base());
    assert_eq!(24, limits.adaptive.max());
    assert_eq!(DEFAULT_ISSUE_LIMIT_PER_MIN, limits.issue_limit);
    assert_eq!(DEFAULT_VERIFY_LIMIT_PER_MIN, limits.verify_limit);
    // A quiet visitor is issued the historical difficulty.
    assert_eq!(
        20,
        limits
            .adaptive
            .difficulty(DifficultyState::default(), 0, 0, 100)
    );
}

#[tokio::test]
async fn emergency_cc_uses_json_for_api_and_never_allocates_a_challenge() {
    let (_guard, _agent, _dir) =
        install_challenge_agent(Some(site_challenge_config(10, 10, 5, 5)))
            .await;
    let plugin =
        ChallengePlugin::new(&toml::from_str::<PluginConf>("").unwrap())
            .unwrap();
    for (method, extra) in [
        ("POST", "Accept: text/html"),
        ("GET", "Accept: application/json"),
        ("GET", "Accept: text/html\r\nAuthorization: Bearer sample"),
        ("GET", "Accept: text/html\r\nSec-Fetch-Mode: cors"),
        ("GET", "Accept: */*"),
        ("HEAD", "Accept: text/html"),
    ] {
        let raw = format!(
            "{method} /api HTTP/1.1\r\nHost: example.com\r\n{extra}\r\n\r\n"
        );
        let mut session = TestSession::new_h1(Box::new(
            Builder::new().read(raw.as_bytes()).build(),
        ));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let RequestPluginResult::Respond(r) = plugin
            .handle_request(
                TestPluginStep::EarlyRequest,
                &mut session,
                &mut ctx,
            )
            .await
            .unwrap()
        else {
            panic!("expected protective response")
        };
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            header_value(&r, "content-type").as_deref(),
            Some("application/json")
        );
        assert_eq!(header_value(&r, "retry-after").as_deref(), Some("60"));
        assert!(
            peek_pending(ctx.state.request_id.as_deref().unwrap()).is_none()
        );
    }
}

#[tokio::test]
async fn exempt_probes_do_not_spend_the_fixed_quota() {
    let (_lock, _agent, _dir) =
        install_challenge_agent(Some(proto::ChallengeConfig {
            request_threshold: 1,
            under_attack_mode: false,
            exempt_paths: vec!["/ready".into()],
            ..site_challenge_config(50, 50, 4, 4)
        }))
        .await;
    let plugin =
        ChallengePlugin::new(&toml::from_str::<PluginConf>("").unwrap())
            .unwrap();
    for path in ["/ready", "/ready", "/home"] {
        assert_eq!(
            run_challenge_request(&plugin, "example.com", path).await,
            RequestPluginResult::Continue
        );
    }
    let RequestPluginResult::Respond(r) =
        run_challenge_request(&plugin, "example.com", "/home").await
    else {
        panic!("requires verification")
    };
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
}
