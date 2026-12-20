use super::*;

/// Installs an agent whose only site enforces mTLS, revoking `revoked`
/// and pinning the organization to `organization`.
async fn install_mtls_agent(
    require_client_cert: bool,
    organization: &str,
    revoked: &[&str],
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    let installed = install_test_agent().await;
    // The per-domain context cache is keyed on the agent's config hash:
    // give each posture its own so a test that reinstalls the agent does
    // not reuse the previous context.
    let config_hash = format!(
        "hash-mtls-{require_client_cert}-{organization}-{}",
        revoked.join(",")
    );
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
                    config_hash: config_hash.clone(),
                    ssl: Some(proto::SslConfig {
                        enabled: true,
                        mtls_enabled: true,
                        mtls_client_ca: "CA".to_string(),
                        mtls_organization: organization.to_string(),
                        mtls_require_client_cert: require_client_cert,
                        mtls_revoked_fingerprints: revoked
                            .iter()
                            .map(|f| f.to_string())
                            .collect(),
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
            config_hash,
            updated_at: None,
        })
        .unwrap();
    installed
}

async fn run_request_with_cert(
    plugin: &WafPlugin,
    digest: Option<&str>,
    organization: Option<&str>,
) -> RequestPluginResult {
    let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some("203.0.113.7".to_string());
    ctx.conn.tls_peer_cert_digest = digest.map(str::to_string);
    ctx.conn.tls_peer_organization = organization.map(str::to_string);
    plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap()
}

/// A site that requires client certificates answers 403 without one —
/// and without touching the WAF event stream — while a site that only
/// trusts them still serves the request.
#[tokio::test]
async fn test_mtls_requires_a_client_certificate() {
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    {
        let (_guard, agent, _dir) = install_mtls_agent(true, "", &[]).await;
        let RequestPluginResult::Respond(resp) =
            run_request_with_cert(&plugin, None, None).await
        else {
            panic!("expected the missing certificate to be refused");
        };
        assert_eq!(http::StatusCode::FORBIDDEN, resp.status);
        let entry = agent.client.pop_log().await.unwrap();
        assert_eq!(403, entry.response_status);
        // A denial, not a WAF verdict: nothing is queued as a security
        // event.
        assert!(agent.client.pop_log().await.is_none());
    }

    let (_guard, _agent, _dir) = install_mtls_agent(false, "", &[]).await;
    assert!(
        run_request_with_cert(&plugin, None, None).await
            == RequestPluginResult::Continue
    );
}

/// Revoked certificates and certificates issued for another organization
/// are refused even though their chain verified at the TLS layer.
#[tokio::test]
async fn test_mtls_refuses_revoked_and_foreign_certificates() {
    let revoked = "0a1b2c3d";
    let (_guard, _agent, _dir) =
        install_mtls_agent(true, "Acme", &[revoked]).await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // The certificate this site trusts passes.
    assert!(
        run_request_with_cert(&plugin, Some("00ff"), Some("Acme")).await
            == RequestPluginResult::Continue
    );

    let RequestPluginResult::Respond(resp) =
        run_request_with_cert(&plugin, Some(revoked), Some("Acme")).await
    else {
        panic!("expected the revoked certificate to be refused");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

    let RequestPluginResult::Respond(resp) =
        run_request_with_cert(&plugin, Some("00ff"), Some("Other")).await
    else {
        panic!("expected the foreign certificate to be refused");
    };
    assert_eq!(http::StatusCode::FORBIDDEN, resp.status);

    let RequestPluginResult::Respond(_) =
        run_request_with_cert(&plugin, Some("00ff"), None).await
    else {
        panic!("expected a certificate without an organization to fail");
    };
}

/// Posture of a basic auth test agent.
struct BasicAuthPosture {
    /// The site-wide gate is on: every request must authenticate.
    site_wide: bool,
    /// One enabled IP rule: the matched network and its action
    /// (3 = allow, 4 = basic auth).
    rule: Option<(&'static str, i32)>,
    hide_credentials: bool,
    /// Scope of the gate itself; empty = the whole site.
    gate_path: &'static str,
}

/// Installs an agent whose only site carries `credentials` and the given
/// basic auth posture.
async fn install_basic_auth_agent(
    credentials: &[(&str, &str)],
    posture: BasicAuthPosture,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    let installed = install_test_agent().await;
    let ip_rules: Vec<proto::IpAccessRule> = posture
        .rule
        .iter()
        .map(|(network, action)| proto::IpAccessRule {
            group_key: String::new(),
            id: "rule-1".to_string(),
            name: "example".to_string(),
            ip_ranges: vec![(*network).to_string()],
            action: *action,
            note: String::new(),
            enabled: true,
            path: String::new(),
            match_type: proto::PathMatchType::PathMatchPrefix as i32,
        })
        .collect();
    let config_hash = format!(
        "hash-basic-auth-{}-{:?}-{}",
        posture.site_wide, posture.rule, posture.hide_credentials
    );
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
                    config_hash: config_hash.clone(),
                    ip_access_rules: ip_rules,
                    basic_auth: Some(proto::BasicAuthConfig {
                        enabled: posture.site_wide,
                        realm: "Restricted".to_string(),
                        credentials: credentials
                            .iter()
                            .map(|(username, password)| {
                                proto::BasicAuthCredential {
                                    username: (*username).to_string(),
                                    authorization: base64_encode(format!(
                                        "{username}:{password}"
                                    )),
                                }
                            })
                            .collect(),
                        delay_seconds: 0,
                        hide_credentials: posture.hide_credentials,
                        path: posture.gate_path.to_string(),
                        match_type: proto::PathMatchType::PathMatchPrefix
                            as i32,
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
            config_hash,
            updated_at: None,
        })
        .unwrap();
    installed
}

/// Runs one request carrying an optional `Authorization` header, and
/// reports whether the header was still there when the plugin finished.
async fn run_request_with_auth(
    plugin: &WafPlugin,
    client_ip: &str,
    authorization: Option<&str>,
) -> (RequestPluginResult, bool) {
    let auth_header = authorization
        .map(|value| format!("Authorization: {value}\r\n"))
        .unwrap_or_default();
    let input_header =
        format!("GET / HTTP/1.1\r\nHost: example.com\r\n{auth_header}\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some(client_ip.to_string());
    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    let kept = session
        .req_header()
        .headers
        .contains_key(http::header::AUTHORIZATION);
    (result, kept)
}

/// The site-wide gate answers 401 with a challenge until the client
/// presents a stored credential, and the attempt lands in the access log
/// as a response the plugin generated itself.
#[test]
fn basic_auth_gate_scopes_to_its_path() {
    let gate = BasicAuthGate::build(&CacheBasicAuthConfig {
        enabled: true,
        realm: "Restricted".to_string(),
        credentials: vec![pingwaf_agent::cache::BasicAuthCredential {
            username: "alice".to_string(),
            authorization: base64_encode("alice:pw"),
        }],
        delay_seconds: 0,
        hide_credentials: false,
        path: "/admin".to_string(),
        match_type: "prefix".to_string(),
    })
    .expect("gate with one credential");
    let scope = gate.path.as_ref().expect("path scope");
    assert!(scope.matches("/admin"));
    assert!(scope.matches("/admin/users"));
    assert!(!scope.matches("/public"));
}

#[tokio::test]
async fn test_basic_auth_gate_challenges_until_credentials_match() {
    let (_guard, agent, _dir) = install_basic_auth_agent(
        &[("alice", "hunter2")],
        BasicAuthPosture {
            site_wide: true,
            rule: None,
            gate_path: "",
            hide_credentials: false,
        },
    )
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let (result, _) = run_request_with_auth(&plugin, "203.0.113.7", None).await;
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected the gate to challenge the request");
    };
    assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
    let challenge = resp.headers.as_ref().and_then(|headers| {
        headers
            .iter()
            .find(|(name, _)| name == http::header::WWW_AUTHENTICATE)
            .and_then(|(_, value)| value.to_str().ok())
    });
    assert_eq!(Some("Basic realm=\"Restricted\""), challenge);
    let entry = agent.client.pop_log().await.unwrap();
    assert_eq!(401, entry.response_status);
    // A denial, not a WAF verdict: nothing is queued as a security event.
    assert!(agent.client.pop_log().await.is_none());

    let wrong = format!("Basic {}", base64_encode("alice:nope"));
    let (result, _) =
        run_request_with_auth(&plugin, "203.0.113.7", Some(&wrong)).await;
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected the wrong password to be refused");
    };
    assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);

    let right = format!("Basic {}", base64_encode("alice:hunter2"));
    let (result, kept) =
        run_request_with_auth(&plugin, "203.0.113.7", Some(&right)).await;
    assert!(result == RequestPluginResult::Continue);
    // The gate keeps the header unless hiding it was configured.
    assert!(kept);
}

/// `hide_credentials` strips the `Authorization` header once the request
/// is authenticated.
#[tokio::test]
async fn test_basic_auth_hide_credentials_strips_the_header() {
    let (_guard, _agent, _dir) = install_basic_auth_agent(
        &[("alice", "hunter2")],
        BasicAuthPosture {
            site_wide: true,
            rule: None,
            gate_path: "",
            hide_credentials: true,
        },
    )
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let right = format!("Basic {}", base64_encode("alice:hunter2"));
    let (result, kept) =
        run_request_with_auth(&plugin, "203.0.113.7", Some(&right)).await;
    assert!(result == RequestPluginResult::Continue);
    assert!(!kept);
}

/// An IP rule whose action is `basic_auth` gates only the clients it
/// matches — the site-wide switch stays off — and lets them continue
/// once authenticated.
#[tokio::test]
async fn test_basic_auth_rule_action_gates_matching_clients() {
    let (_guard, _agent, _dir) = install_basic_auth_agent(
        &[("alice", "hunter2")],
        BasicAuthPosture {
            site_wide: false,
            rule: Some(("10.1.1.0/24", 4)),
            gate_path: "",
            hide_credentials: false,
        },
    )
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    // A client the rule does not match passes untouched.
    let (result, _) = run_request_with_auth(&plugin, "203.0.113.7", None).await;
    assert!(result == RequestPluginResult::Continue);

    let (result, _) = run_request_with_auth(&plugin, "10.1.1.1", None).await;
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected the rule to require authentication");
    };
    assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);

    let right = format!("Basic {}", base64_encode("alice:hunter2"));
    let (result, _) =
        run_request_with_auth(&plugin, "10.1.1.1", Some(&right)).await;
    assert!(result == RequestPluginResult::Continue);
}

/// A matched `basic_auth` rule is never downgraded to a bypass just
/// because the gate's own path scope names another path.
#[tokio::test]
async fn a_basic_auth_rule_is_not_bypassed_by_the_gate_scope() {
    let (_guard, _agent, _dir) = install_basic_auth_agent(
        &[("alice", "hunter2")],
        BasicAuthPosture {
            site_wide: false,
            rule: Some(("10.1.1.0/24", 4)),
            hide_credentials: false,
            gate_path: "/admin",
        },
    )
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let (result, _) = run_request_with_auth(&plugin, "10.1.1.1", None).await;
    let RequestPluginResult::Respond(resp) = result else {
        panic!("a matched basic_auth rule must require credentials");
    };
    assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
}

/// A rule that requires authentication while the site stores no
/// credential refuses the matched client outright.
#[tokio::test]
async fn test_basic_auth_rule_without_credentials_refuses() {
    let (_guard, _agent, _dir) = install_basic_auth_agent(
        &[],
        BasicAuthPosture {
            site_wide: false,
            rule: Some(("10.1.1.0/24", 4)),
            gate_path: "",
            hide_credentials: false,
        },
    )
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let (result, _) = run_request_with_auth(&plugin, "10.1.1.1", None).await;
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected a refusal without credentials to verify");
    };
    assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
}

/// An `allow` rule exempts its clients from the site-wide gate, so a
/// monitoring range can keep polling a protected site.
#[tokio::test]
async fn test_ip_allow_rule_exempts_the_site_gate() {
    let (_guard, _agent, _dir) = install_basic_auth_agent(
        &[("alice", "hunter2")],
        BasicAuthPosture {
            site_wide: true,
            rule: Some(("10.1.1.0/24", 3)),
            hide_credentials: false,
            gate_path: "",
        },
    )
    .await;
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(r###"mode = "block""###).unwrap(),
    )
    .unwrap();

    let (result, _) = run_request_with_auth(&plugin, "10.1.1.1", None).await;
    assert!(result == RequestPluginResult::Continue);

    let (result, _) = run_request_with_auth(&plugin, "203.0.113.7", None).await;
    let RequestPluginResult::Respond(resp) = result else {
        panic!("expected the gate to challenge an unlisted client");
    };
    assert_eq!(http::StatusCode::UNAUTHORIZED, resp.status);
}
