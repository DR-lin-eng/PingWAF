use super::*;

/// Installs an agent whose only site is paused and carries a catch-all
/// block rule, so the pause must win over the restriction.
async fn install_paused_agent() -> (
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
                status: 1, // SITE_STATUS_PAUSED
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    ip_access_rules: vec![proto::IpAccessRule {
                        group_key: String::new(),
                        id: "block-all".to_string(),
                        name: "block everything".to_string(),
                        ip_ranges: vec!["0.0.0.0/0".to_string()],
                        action: proto::IpAccessAction::IpAccessBlock as i32,
                        note: String::new(),
                        enabled: true,
                        path: String::new(),
                        match_type: proto::PathMatchType::PathMatchPrefix
                            as i32,
                    }],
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

/// The access-log fact backfill: the hot path moves the request facts
/// into the pending entry and caps the header vector in place; the cold
/// path copies them. Both must produce the same log fields.
#[tokio::test]
async fn test_access_log_facts_backfill_helpers() {
    fn pending() -> PendingAccess {
        PendingAccess {
            site_id: "site-1".to_string(),
            client_ip: String::new(),
            method: String::new(),
            scheme: String::new(),
            protocol: String::new(),
            host: "example.com".to_string(),
            path: String::new(),
            query: String::new(),
            user_agent: "ua".to_string(),
            referer: "ref".to_string(),
            tls_version: String::new(),
            country_code: String::new(),
            asn: 0,
            user_identity: String::new(),
            request_headers: Vec::new(),
            request_body: None,
            request_body_size: 0,
            request_body_truncated: false,
            body_limit: 0,
            body_charge: BodyCharge::new(&PENDING_BODIES),
            response: None,
            waf_triggered: false,
            path_bypasses_challenge: false,
            path_bypasses_rate_limit: false,
            start: Instant::now(),
        }
    }
    let headers: Vec<(String, String)> = (0..100)
        .map(|i| (format!("x-h-{i:03}"), format!("v-{i}")))
        .collect();
    let expected_headers =
        cap_headers(headers.iter().map(|(n, v)| (n.clone(), v.as_str())));
    let request = RequestData {
        llm_route: None,
        method: "GET".to_string(),
        path: "/waf-facts".to_string(),
        query: "probe=1".to_string(),
        headers: headers.clone(),
        host: "bench.example.net".into(),
        body: None,
        client_ip: "203.0.113.9".to_string(),
        country_code: Some("US".to_string()),
        scheme: "https".to_string(),
        protocol: "HTTP/2.0".to_string(),
    };

    register_pending_access("facts-move", pending());
    backfill_pending_facts_owned("facts-move", request.clone());
    {
        let entry = PENDING_ACCESS.get("facts-move").unwrap();
        assert_eq!("GET", entry.method);
        assert_eq!("/waf-facts", entry.path);
        assert_eq!("probe=1", entry.query);
        assert_eq!("203.0.113.9", entry.client_ip);
        assert_eq!("US", entry.country_code);
        assert_eq!("https", entry.scheme);
        assert_eq!("HTTP/2.0", entry.protocol);
        assert_eq!(expected_headers, entry.request_headers);
    }
    PENDING_ACCESS.remove("facts-move");

    register_pending_access("facts-copy", pending());
    backfill_pending_facts("facts-copy", &request);
    {
        let entry = PENDING_ACCESS.get("facts-copy").unwrap();
        assert_eq!("GET", entry.method);
        assert_eq!("/waf-facts", entry.path);
        assert_eq!(expected_headers, entry.request_headers);
    }
    PENDING_ACCESS.remove("facts-copy");
}

/// Early-answer paths (paused site, fail-closed edge) emit the access row
/// before `handle_request` returns; the request facts must still be on it.
#[tokio::test]
async fn test_access_log_request_facts_survive_early_paths() {
    let raw = "GET /waf-facts?probe=1 HTTP/1.1\r\nHost: example.com\r\n\
               User-Agent: e2e-agent/1.0\r\n\
               Referer: https://ref.example/page\r\n\
               X-Facts: yes\r\n\r\n";

    {
        let (_guard, agent, _dir) = install_paused_agent().await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        let RequestPluginResult::Respond(resp) =
            run_request_raw(&plugin, raw, "203.0.113.11").await
        else {
            panic!("expected the paused site to answer");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
        let entry = agent.client.pop_log().await.unwrap();
        assert_access_request_facts(&entry, "203.0.113.11");
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            cache_dir: dir.path().to_string_lossy().to_string(),
            fail_open: false,
            ..Default::default()
        };
        let (_guard, agent, _dir) = install_test_agent_with(config, dir).await;
        let plugin = WafPlugin::new(
            &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
        )
        .unwrap();
        let RequestPluginResult::Respond(resp) =
            run_request_raw(&plugin, raw, "203.0.113.12").await
        else {
            panic!("expected the fail-closed edge to refuse");
        };
        assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
        let entry = agent.client.pop_log().await.unwrap();
        assert_access_request_facts(&entry, "203.0.113.12");
    }
}

/// A paused site answers with a 503 maintenance page (and a Retry-After
/// hint) instead of proxying, while still producing an access log row.
#[tokio::test]
async fn test_paused_site_answers_maintenance_page() {
    let (_guard, agent, _dir) = install_paused_agent().await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let RequestPluginResult::Respond(resp) =
        run_request(&plugin, "203.0.113.7").await
    else {
        panic!("expected the paused site to answer");
    };
    assert_eq!(http::StatusCode::SERVICE_UNAVAILABLE, resp.status);
    let retry_after = resp.headers.as_ref().and_then(|headers| {
        headers
            .iter()
            .find(|(name, _)| name.as_str() == "retry-after")
            .map(|(_, value)| value.to_str().unwrap_or_default().to_string())
    });
    assert_eq!(Some("3600".to_string()), retry_after);

    // The access row ships immediately with the 503; the pause is not a
    // WAF decision, so no security event is queued.
    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(503, entry.response_status);
    assert_eq!("GET", entry.method);
    // The page the client receives is recorded, headers and body alike.
    assert_eq!(
        Some("text/html; charset=utf-8"),
        entry
            .response_headers
            .get("content-type")
            .map(String::as_str)
    );
    assert_eq!(
        Some("3600"),
        entry
            .response_headers
            .get("retry-after")
            .map(String::as_str)
    );
    let body = entry
        .response_body
        .as_deref()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    assert!(body.contains("Temporarily Paused"), "body: {body}");
    assert_eq!(
        entry.response_body_size,
        body.len() as u64,
        "the recorded size is the body that was sent"
    );
    assert!(!entry.response_body_truncated);
    assert!(agent.client.pop_log().await.is_none());
}
