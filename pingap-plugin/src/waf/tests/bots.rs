use super::*;

/// Builds one request with an explicit user agent header.
async fn run_request_with_ua(
    plugin: &WafPlugin,
    client_ip: &str,
    user_agent: &str,
) -> RequestPluginResult {
    let input_header = format!(
        "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {user_agent}\r\n\r\n"
    );
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some(client_ip.to_string());
    plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap()
}

/// Installs an agent whose site has bot protection enabled with the given
/// action and a `Googlebot` whitelist entry, and no WAF engine.
async fn install_bot_agent(
    action: proto::WafAction,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    let installed = install_test_agent().await;
    installed
        .1
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            ip_groups: Vec::new(),
            upstream_pq_mode: String::new(),
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "example".to_string(),
                domain: "example.com".to_string(),
                alternate_domains: Vec::new(),
                status: 0,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    waf: Some(proto::WafConfig {
                        enabled: false,
                        ..Default::default()
                    }),
                    bot_protection: Some(proto::BotProtectionConfig {
                        enabled: true,
                        action: action as i32,
                        known_bots_whitelist: vec!["Googlebot".to_string()],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                trust_proxy_headers: false,
                trusted_header: String::new(),
                trust_last_hop: false,
                trusted_proxy_ranges: Vec::new(),
                downstream_timeout_secs: 60,
                forwarded_headers: 0,
            }],
            config_hash: "hash-1".to_string(),
            updated_at: None,
        })
        .unwrap();
    installed
}

#[tokio::test]
async fn bot_detectors_are_independent_and_respect_clearance() {
    use traffic::Signals;
    let mut policy = BotPolicy::build(&CacheBotProtection {
        enabled: true,
        action: CacheWafAction::Block,
        known_bots_whitelist: Vec::new(),
        verified_bot_ranges: Vec::new(),
        dns_verification_enabled: false,
        methods: pingwaf_agent::cache::BotMethods {
            ua_analysis: Some(false),
            js_detection: true,
            tls_fingerprint: true,
            behavioral_analysis: true,
        },
        automation_exceptions: Vec::new(),
        blocked_tls_fingerprints: vec![hex::encode([17u8; 32])],
    })
    .unwrap();
    let ordinary = Signals::default();
    assert!(matches!(
        policy.classify(None, "Node/1", &ordinary).await,
        BotDecision::Pass
    ));
    let mut html = Signals {
        html: true,
        ..Default::default()
    };
    assert!(
        matches!(policy.classify(None,"browser",&html).await,BotDecision::Deny(d) if d.challenge && d.rule_id=="bot_js")
    );
    html.cleared = true;
    assert!(matches!(
        policy.classify(None, "browser", &html).await,
        BotDecision::Pass
    ));
    html.tls = Some([17; 32]);
    assert!(
        matches!(policy.classify(None,"browser",&html).await,BotDecision::Deny(d) if !d.challenge && d.rule_id=="bot_tls")
    );
    policy.methods.tls_fingerprint = false;
    assert!(matches!(
        policy.classify(None, "browser", &html).await,
        BotDecision::Pass
    ));
    let burst = Signals {
        llm_gateway: true,
        hits: 80,
        repeats: 80,
        ..Default::default()
    };
    policy.action = BotAction::Log;
    assert!(
        matches!(policy.classify(None,"browser",&burst).await,BotDecision::LogOnly(d) if d.rule_id=="bot_behavior")
    );
    policy.methods.behavioral_analysis = false;
    assert!(matches!(
        policy.classify(None, "browser", &burst).await,
        BotDecision::Pass
    ));
}

#[tokio::test]
async fn bot_ua_classification() {
    let policy = BotPolicy::build(&CacheBotProtection {
        enabled: true,
        action: CacheWafAction::Block,
        known_bots_whitelist: vec!["Googlebot".to_string()],
        verified_bot_ranges: Vec::new(),
        dns_verification_enabled: false,
        methods: Default::default(),
        automation_exceptions: Vec::new(),
        blocked_tls_fingerprints: Vec::new(),
    })
    .unwrap();

    assert!(matches!(
        policy
            .evaluate(
                None,
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
            )
            .await,
        BotDecision::Pass
    ));
    assert!(matches!(
        policy
            .evaluate(None, "Mozilla/5.0 (compatible; Googlebot/2.1)")
            .await,
        BotDecision::Pass
    ));
    assert!(matches!(
        policy.evaluate(None, "curl/8.4.0").await,
        BotDecision::Deny(_)
    ));
    assert!(matches!(
        policy.evaluate(None, "").await,
        BotDecision::Deny(_)
    ));
    assert!(matches!(
        policy.evaluate(None, "python-requests/2.31.0").await,
        BotDecision::Deny(_)
    ));
    // Matching is case-insensitive without lowercasing the agent.
    assert!(matches!(
        policy
            .evaluate(None, "mOzIlLa/5.0 (compatible; googlEBot/2.1)")
            .await,
        BotDecision::Pass
    ));
    assert!(matches!(
        policy
            .evaluate(None, "MOZILLA/5.0 (X11; Linux) FIREFOX/128.0")
            .await,
        BotDecision::Pass
    ));
}

/// `allow` used to fall into the catch-all arm and block every scripted
/// client; `log` still records without enforcing.
#[tokio::test]
async fn bot_action_allow_enforces_nothing() {
    let cfg = |action| CacheBotProtection {
        enabled: true,
        action,
        known_bots_whitelist: Vec::new(),
        verified_bot_ranges: Vec::new(),
        dns_verification_enabled: false,
        methods: Default::default(),
        automation_exceptions: Vec::new(),
        blocked_tls_fingerprints: Vec::new(),
    };
    assert!(BotPolicy::build(&cfg(CacheWafAction::Allow)).is_none());

    let log = BotPolicy::build(&cfg(CacheWafAction::Log)).unwrap();
    assert!(matches!(
        log.evaluate(None, "curl/8.4.0").await,
        BotDecision::LogOnly(_)
    ));
}

/// Verified crawler IP ranges pass without any user-agent signal, and a
/// miss falls through to the user-agent classification. Bare IPs compile
/// into /32 host ranges; malformed entries are dropped at build time.
#[tokio::test]
async fn bot_ip_verification_range_hit_passes() {
    let policy = BotPolicy::build(&CacheBotProtection {
        enabled: true,
        action: CacheWafAction::Block,
        known_bots_whitelist: Vec::new(),
        verified_bot_ranges: vec![
            "203.0.113.0/24".to_string(),
            "2001:db8::/32".to_string(),
            "10.20.30.40".to_string(),
            "not-a-range".to_string(),
        ],
        dns_verification_enabled: false,
        methods: Default::default(),
        automation_exceptions: Vec::new(),
        blocked_tls_fingerprints: Vec::new(),
    })
    .unwrap();
    assert_eq!(policy.verified_ranges.len(), 3);

    // Inside the published range: a scripted client nobody whitelisted.
    assert!(matches!(
        policy
            .evaluate(Some("203.0.113.7".parse().unwrap()), "curl/8.4.0")
            .await,
        BotDecision::Pass
    ));
    // Bare IPs act as host ranges.
    assert!(matches!(
        policy
            .evaluate(Some("10.20.30.40".parse().unwrap()), "")
            .await,
        BotDecision::Pass
    ));
    assert!(matches!(
        policy
            .evaluate(
                Some("2001:db8:1::5".parse().unwrap()),
                "python-requests/2.31.0"
            )
            .await,
        BotDecision::Pass
    ));
    // Outside every range: back to the user-agent verdict.
    assert!(matches!(
        policy
            .evaluate(Some("198.51.100.9".parse().unwrap()), "curl/8.4.0")
            .await,
        BotDecision::Deny(_)
    ));
}

/// A trusted-crawler range written in the IPv4-mapped form is the IPv4
/// network it stands for, so a mapped prefix verifies the IPv4 client it
/// covers (and a mapped peer is matched as its IPv4 form). It used to be
/// stored as IPv6 and match nothing.
#[tokio::test]
async fn bot_ip_verification_mapped_range_matches_ipv4_client() {
    let policy = BotPolicy::build(&CacheBotProtection {
        enabled: true,
        action: CacheWafAction::Block,
        known_bots_whitelist: Vec::new(),
        verified_bot_ranges: vec![
            "::ffff:192.168.1.0/120".to_string(),
            "::ffff:203.0.113.10".to_string(),
            "::/0".to_string(),
            "not-a-range".to_string(),
        ],
        dns_verification_enabled: false,
        methods: Default::default(),
        automation_exceptions: Vec::new(),
        blocked_tls_fingerprints: Vec::new(),
    })
    .unwrap();
    // The malformed entry is still dropped; the mapped ones compile.
    assert_eq!(policy.verified_ranges.len(), 3);

    // Inside the mapped range, both spellings of the client address.
    for ip in ["192.168.1.7", "::ffff:192.168.1.7"] {
        assert!(
            matches!(
                policy
                    .evaluate(Some(ip.parse().unwrap()), "curl/8.4.0")
                    .await,
                BotDecision::Pass
            ),
            "{ip}"
        );
    }
    // A single mapped address is the IPv4 host it stands for.
    assert!(matches!(
        policy
            .evaluate(Some("203.0.113.10".parse().unwrap()), "curl/8.4.0")
            .await,
        BotDecision::Pass
    ));
    // `::/0` stays IPv6-only: it covers an IPv6 client, not an IPv4 one.
    assert!(matches!(
        policy
            .evaluate(Some("2001:db8::1".parse().unwrap()), "curl/8.4.0")
            .await,
        BotDecision::Pass
    ));
    for ip in ["192.168.2.1", "203.0.113.11", "8.8.8.8"] {
        assert!(
            matches!(
                policy
                    .evaluate(Some(ip.parse().unwrap()), "curl/8.4.0")
                    .await,
                BotDecision::Deny(_)
            ),
            "{ip}"
        );
    }
}

#[test]
fn contains_ignore_case_matches_substrings_only() {
    assert!(contains_ignore_case("curl/8.4.0", "CURL/"));
    assert!(contains_ignore_case("Curl/8.4.0", "curl/"));
    assert!(!contains_ignore_case("curl/8.4.0", "wget/"));
    // Needle longer than haystack, and empty needle, are not matches.
    assert!(!contains_ignore_case("ab", "abc"));
    assert!(!contains_ignore_case("anything", ""));
}

/// A block action answers non-browser agents with 403 even with the WAF
/// engine disabled; whitelisted bots and browsers pass.
#[tokio::test]
async fn test_bot_protection_blocks_non_browser() {
    let (_guard, _agent, _dir) =
        install_bot_agent(proto::WafAction::Block).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let RequestPluginResult::Respond(resp) =
        run_request_with_ua(&plugin, "203.0.113.7", "curl/8.4.0").await
    else {
        panic!("expected bot protection to answer");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

    assert!(
        run_request_with_ua(
            &plugin,
            "203.0.113.7",
            "Mozilla/5.0 (compatible; Googlebot/2.1)"
        )
        .await
            == RequestPluginResult::Continue
    );
    assert!(
        run_request_with_ua(
            &plugin,
            "203.0.113.7",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/127.0"
        )
        .await
            == RequestPluginResult::Continue
    );
}

/// The challenge action answers with the JS challenge (503).
#[tokio::test]
async fn test_bot_protection_challenge_action() {
    let (_guard, _agent, _dir) =
        install_bot_agent(proto::WafAction::Challenge).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let RequestPluginResult::Respond(resp) =
        run_request_with_ua(&plugin, "203.0.113.7", "wget/1.21").await
    else {
        panic!("expected bot protection to answer");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
}

/// The log action records a security event but lets the request through.
#[tokio::test]
async fn test_bot_protection_log_action() {
    let (_guard, agent, _dir) = install_bot_agent(proto::WafAction::Log).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    assert!(
        run_request_with_ua(&plugin, "203.0.113.7", "python/3.12").await
            == RequestPluginResult::Continue
    );
    let event = agent.client.pop_log().await.unwrap();
    assert_eq!("bot_protection", event.waf_rule_id);
    assert_eq!("monitor", event.waf_action);
}
