use super::*;

/// An entry whose fail-open deadline has passed releases the staged
/// bytes (plus the current chunk) to the upstream and is dropped: the
/// rest of the body flows through untouched.
#[tokio::test]
async fn test_body_stage_timeout_fails_open() {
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

    let input_header = "POST /api/search HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    let request_id = ctx.state.request_id.clone().unwrap();
    assert!(DEFERRED_BODY.contains_key(&request_id));

    // Force the deadline into the past and drip one more chunk in.
    DEFERRED_BODY.entry(request_id.clone()).and_modify(|entry| {
        entry.deadline = Instant::now() - Duration::from_secs(1);
    });
    let mut body = Some(bytes::Bytes::from_static(b"q=1"));
    let response = plugin
        .handle_request_body(&mut session, &mut ctx, &mut body, false)
        .unwrap();
    assert!(response.is_none(), "fail-open must not answer the client");
    assert!(
        !DEFERRED_BODY.contains_key(&request_id),
        "the timed-out stage must be dropped"
    );
    assert_eq!(
        Some(&bytes::Bytes::from_static(b"q=1")),
        body.as_ref(),
        "the withheld body must be released upstream"
    );
}

#[test]
fn test_stage_deadline_timeout() {
    // Unset -> 30s; a generous read timeout is capped at 30s; a shorter
    // one is kept.
    assert_eq!(Duration::from_secs(30), stage_deadline_timeout(None));
    assert_eq!(
        Duration::from_secs(30),
        stage_deadline_timeout(Some(Duration::from_secs(120)))
    );
    assert_eq!(
        Duration::from_secs(10),
        stage_deadline_timeout(Some(Duration::from_secs(10)))
    );
}

#[test]
fn mode_off_site_builds_no_engine_and_chooses_disabled() {
    let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
    cfg.mode = CacheWafMode::Off;
    let rules = site_rules(Some(cfg));
    let site = SiteContext::build(&rules);

    assert!(
        site.engine.is_none(),
        "off sites must not compile a WAF engine"
    );
    assert!(matches!(site.choice(&rules), EngineChoice::Disabled));
    assert!(
        !site.inspect_body,
        "off sites must not stage a body for WAF"
    );
}

#[test]
fn two_sites_keep_their_own_body_stage_timeout() {
    // Two sites compiled from their own configs resolve their own
    // stage deadline: the value lives in each site's context, not in
    // shared state, so the requests never leak into each other.
    let mut cfg_a = cache_waf_config(false, Vec::new(), Vec::new());
    cfg_a.body_stage_timeout_secs = 5;
    // Site B leaves it unset (0) — the site context must carry the
    // raw 0 so the global conf stays reachable at withholding time.
    let mut cfg_b = cache_waf_config(false, Vec::new(), Vec::new());
    cfg_b.body_stage_timeout_secs = 0;

    let site_a = SiteContext::build(&site_rules(Some(cfg_a)));
    let site_b = SiteContext::build(&site_rules(Some(cfg_b)));
    assert_eq!(5, site_a.body_stage_timeout_secs);
    assert_eq!(0, site_b.body_stage_timeout_secs);

    // The deadline each site's staged body gets is derived from its
    // own context value; the global plugin conf does not override it.
    let global = Some(10i64);
    assert_eq!(
        Duration::from_secs(5),
        Duration::from_secs(effective_body_stage_timeout(
            Some(site_a.body_stage_timeout_secs),
            global
        ) as u64)
    );
    // Site B is unset -> the global conf (10) applies, not the 30s
    // default and not site A's value.
    assert_eq!(
        Duration::from_secs(10),
        Duration::from_secs(effective_body_stage_timeout(
            Some(site_b.body_stage_timeout_secs),
            global
        ) as u64)
    );
}

#[test]
fn explicit_site_timeout_wins_over_global() {
    // A site that explicitly sets 30 keeps it even when the global
    // conf asks for less.
    let mut cfg = cache_waf_config(false, Vec::new(), Vec::new());
    cfg.body_stage_timeout_secs = 30;
    let site = SiteContext::build(&site_rules(Some(cfg)));
    assert_eq!(30, site.body_stage_timeout_secs);
    assert_eq!(
        30,
        effective_body_stage_timeout(
            Some(site.body_stage_timeout_secs),
            Some(10)
        )
    );
}

#[test]
fn unset_site_timeout_falls_back_to_the_global_default() {
    // No site config at all -> the site context carries the raw 0
    // ("unset"), so the plugin's global conf value is used.
    let site = SiteContext::build(&site_rules(None));
    assert_eq!(0, site.body_stage_timeout_secs);
    assert_eq!(
        10,
        effective_body_stage_timeout(
            Some(site.body_stage_timeout_secs),
            Some(10)
        )
    );
    // A request with no site context falls back to the global plugin
    // conf value; else the 30s default.
    assert_eq!(10, effective_body_stage_timeout(None, Some(10)));
    // A site value of 0 means "unset" on the wire -> global, else 30.
    assert_eq!(10, effective_body_stage_timeout(Some(0), Some(10)));
    assert_eq!(30, effective_body_stage_timeout(Some(0), None));
    // Neither site nor global -> the 30s default.
    assert_eq!(30, effective_body_stage_timeout(None, None));
    // Above the ceiling -> clamped to 30s.
    assert_eq!(30, effective_body_stage_timeout(Some(120), Some(5)));
}

#[tokio::test]
async fn test_monitor_mode_does_not_block() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "monitor""###).unwrap(),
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
    assert!(result == RequestPluginResult::Continue);
}

#[tokio::test]
async fn test_off_mode_skips() {
    let _agent_lock = lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "off""###).unwrap(),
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
    assert!(result == RequestPluginResult::Skipped);
}
