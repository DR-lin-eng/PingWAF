use super::*;
use pingap_core::PluginStep;
use pingap_util::base64_encode;
use pingora::proxy::Session;
use pingwaf_agent::cache::RuleCache;
use pingwaf_agent::cache::WafRule;
use pingwaf_agent::client::ControlPlaneClient;
use pingwaf_agent::config::AgentConfig;
use pingwaf_agent::heartbeat::MetricsCollector;
use pingwaf_challenge::ClearanceLevel;
use pingwaf_proto::control_plane as proto;
use tokio_test::io::Builder;

mod access;
mod body_policy;
mod bots;
mod capture;
mod challenges;
mod early_access;
mod enforcement;
mod engine;
mod exceptions;
mod failover;
mod gateway;
mod headers;
mod http_defense;
mod identity;
mod logging;
mod policy_chain;
mod random_path;
mod rate_counters;
mod rate_requests;
mod rate_responses;
mod rate_rules;
mod request_body;
mod requests;
mod response;
mod setup;
mod site;

/// The agent instance is a process-wide global, and cargo runs a
/// binary's tests in parallel: any test reaching the plugin's agent
/// paths while another has an agent installed records into that
/// agent's metrics collector. Tests touching the instance therefore
/// serialize on this lock.
static AGENT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) async fn lock_agent() -> tokio::sync::MutexGuard<'static, ()> {
    AGENT_LOCK.lock().await
}

/// Install a never-connecting agent for the duration of one test,
/// holding the agent lock so sibling tests stay off the global.
pub(crate) async fn install_test_agent() -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let config = AgentConfig {
        cache_dir: dir.path().to_string_lossy().to_string(),
        ..Default::default()
    };
    install_test_agent_with(config, dir).await
}

/// Same, with a caller-supplied config. It should point `cache_dir` at
/// `dir` so the temporary rules are cleaned up with it.
pub(crate) async fn install_test_agent_with(
    config: AgentConfig,
    dir: tempfile::TempDir,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    let lock = lock_agent().await;
    let rule_cache =
        RuleCache::new(dir.path().to_path_buf(), "test-agent".to_string())
            .unwrap();
    let metrics = Arc::new(MetricsCollector::new());
    let client = Arc::new(ControlPlaneClient::new(
        config.clone(),
        Arc::clone(&rule_cache),
        Arc::clone(&metrics),
    ));
    let agent_id = config.resolved_agent_id();
    let agent = Arc::new(PingWafAgent {
        config,
        agent_id,
        client,
        rule_cache,
        metrics,
    });
    PingWafAgent::set_agent_instance(Some(Arc::clone(&agent)));
    (lock, agent, dir)
}

fn cache_waf_config(
    advanced_mode: bool,
    monitor_categories: Vec<String>,
    monitor_stacks: Vec<String>,
) -> CacheWafConfig {
    CacheWafConfig {
        crs_mode: String::new(),
        enabled: true,
        mode: CacheWafMode::Block,
        paranoia_level: 2,
        sqli_detection: true,
        xss_detection: true,
        rce_detection: true,
        lfi_detection: true,
        ssrf_detection: true,
        auto_ban: None,
        http_defense: None,
        random_path_cc: None,
        llm_gateway_enabled: false,
        bot_detection: true,
        custom_rules: Vec::new(),
        managed_overrides: Vec::new(),
        rule_exceptions: Vec::new(),
        ml_enabled: false,
        ml_model_path: String::new(),
        ml_threshold: 0.0,
        anomaly_threshold: 0,
        advanced_mode,
        monitor_categories,
        monitor_stacks,
        monitor_managed_rules: Vec::new(),
        body_stage_timeout_secs: 30,
    }
}

/// A minimal site: the WAF config carries the knobs under test,
/// everything else is empty/disabled.
fn site_rules(waf: Option<CacheWafConfig>) -> CacheSiteRules {
    CacheSiteRules {
        site_id: "site-1".into(),
        domain: "example.com".into(),
        alternate_domains: Vec::new(),
        status: pingwaf_agent::cache::SiteStatus::Active,
        downstream_timeout_secs: 60,
        waf_config: waf,
        ip_groups: Vec::new(),
        rate_limit_rules: Vec::new(),
        ip_access_rules: Vec::new(),
        geo_config: None,
        cache_rules: Vec::new(),
        challenge_config: None,
        rewrite_rules: Vec::new(),
        error_pages: Vec::new(),
        ssl_config: None,
        upstreams: Vec::new(),
        routes: Vec::new(),
        bot_protection: None,
        basic_auth: None,
        observation_mode: false,
        cache_settings: None,
        forwarded_headers: None,
        proxy_trust: pingwaf_agent::cache::ProxyTrustConfig {
            enabled: false,
            header: String::new(),
            last_hop_only: true,
            trusted_ranges: Vec::new(),
        },
        response_replace: None,
        ai_crawl: None,
        oidc: None,
        path_exceptions: Vec::new(),
    }
}

/// Guards a standalone WAF plugin would use for a mint, with the
/// difficulty pinned at `base` so a test can assert what the page says.
fn test_mint_fallback(base: u32) -> ChallengeLimits {
    ChallengeLimits::standalone(
        base,
        base,
        DEFAULT_ISSUE_LIMIT_PER_MIN,
        DEFAULT_VERIFY_LIMIT_PER_MIN,
    )
}

fn probe(query: &str) -> RequestData {
    RequestData {
        llm_route: None,
        method: "GET".into(),
        path: "/page".into(),
        query: query.into(),
        headers: vec![
            ("User-Agent".into(), "Mozilla/5.0".into()),
            ("Host".into(), "bench.example.net".into()),
        ],
        host: "bench.example.net".into(),
        body: None,
        client_ip: "203.0.113.10".into(),
        country_code: None,
        scheme: "https".into(),
        protocol: "HTTP/1.1".into(),
    }
}

/// Pushes site rules to the test agent: a whitelist allow rule above a
/// catch-all block rule for `example.com`.
async fn install_whitelist_agent() -> (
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
                    ip_access_rules: vec![
                        proto::IpAccessRule {
                            group_key: String::new(),
                            id: "allow-office".to_string(),
                            name: "office egress".to_string(),
                            ip_ranges: vec!["10.1.1.1".to_string()],
                            action: proto::IpAccessAction::IpAccessAllow as i32,
                            note: String::new(),
                            enabled: true,
                            path: "/admin".to_string(),
                            match_type: proto::PathMatchType::PathMatchPrefix
                                as i32,
                        },
                        proto::IpAccessRule {
                            group_key: String::new(),
                            id: "block-all".to_string(),
                            name: "block everything else".to_string(),
                            ip_ranges: vec!["0.0.0.0/0".to_string()],
                            action: proto::IpAccessAction::IpAccessBlock as i32,
                            note: String::new(),
                            enabled: true,
                            path: String::new(),
                            match_type: proto::PathMatchType::PathMatchPrefix
                                as i32,
                        },
                    ],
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

/// Builds one request carrying the client certificate facts the TLS layer
/// would have put on the connection.
/// Run one request with a custom raw request (line + headers) and client
/// IP, returning the plugin result. Used by the access-log fact tests.
async fn run_request_raw(
    plugin: &WafPlugin,
    input_header: &str,
    client_ip: &str,
) -> RequestPluginResult {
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

/// The access-log request facts an early-answer path must still carry.
fn assert_access_request_facts(
    entry: &pingwaf_agent::client::LogEntry,
    client_ip: &str,
) {
    assert_eq!("GET", entry.method);
    assert_eq!("/waf-facts", entry.path);
    assert_eq!("probe=1", entry.query_string);
    assert_eq!(client_ip, entry.client_ip);
    assert_eq!("example.com", entry.host);
    assert_eq!("http", entry.scheme);
    assert_eq!("HTTP/1.1", entry.protocol);
    assert_eq!("e2e-agent/1.0", entry.user_agent);
    assert_eq!("https://ref.example/page", entry.referer);
    assert_eq!(
        Some("yes"),
        entry.request_headers.get("x-facts").map(String::as_str)
    );
}

/// A request on `path` from a specific client, for path-scope tests.
async fn run_path_request_from(
    plugin: &WafPlugin,
    path: &str,
    client_ip: &str,
) -> RequestPluginResult {
    let input_header =
        format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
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

/// Builds one request against the plugin from `client_ip`.
async fn run_request(
    plugin: &WafPlugin,
    client_ip: &str,
) -> RequestPluginResult {
    let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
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

/// Builds one rate limit rule for the tests.
fn rate_rule(
    id: &str,
    chars: Vec<proto::RateLimitCharacteristics>,
    expression: &str,
    threshold: u32,
    action: proto::WafAction,
    mitigation: u32,
) -> proto::RateLimitRule {
    proto::RateLimitRule {
        response_enabled: false,
        counting_mode: 0,
        response_status_codes: Vec::new(),
        id: id.to_string(),
        name: format!("rule-{id}"),
        expression: expression.to_string(),
        exception_expression: String::new(),
        characteristics: chars.into_iter().map(|c| c as i32).collect(),
        characteristic_params: Vec::new(),
        period_seconds: 60,
        threshold,
        action: action as i32,
        mitigation_timeout_seconds: mitigation,
        enabled: true,
        priority: 0,
    }
}

/// Installs an agent whose site carries the given rate limit rules and no
/// WAF engine.
async fn install_rate_agent(
    rules: Vec<proto::RateLimitRule>,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    install_rate_agent_with_groups(rules, Vec::new()).await
}

/// Constructs a response-counting rule using the legacy-safe flags.
fn response_rate_rule(
    id: &str,
    action: proto::WafAction,
) -> proto::RateLimitRule {
    let mut rule = rate_rule(
        id,
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        1,
        action,
        300,
    );

    rule.counting_mode = 1;
    rule.response_status_codes = vec![404];
    rule.enabled = false;
    rule.response_enabled = true;
    rule.period_seconds = 86400;

    rule
}

/// Runs the request phase and optionally delivers upstream responses
/// using the same session and request context.
async fn run_response_rate_request(
    plugin: &WafPlugin,
    client_ip: &str,
    path: &str,
    statuses: &[u16],
) -> RequestPluginResult {
    let input_header =
        format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mock_io = Builder::new().read(input_header.as_bytes()).build();

    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::default();
    ctx.conn.client_ip = Some(client_ip.to_string());

    let result = plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();

    if result == RequestPluginResult::Continue {
        for status in statuses {
            let mut response = ResponseHeader::build(*status, None).unwrap();

            plugin
                .handle_upstream_response(&mut session, &mut ctx, &mut response)
                .unwrap();

            // Response counting must never change the triggering
            // upstream response.
            assert_eq!(response.status.as_u16(), *status);
        }
    }

    result
}

fn counter(count: u32, blocked_until: u64, expires_at: u64) -> RateCounter {
    RateCounter {
        window: 0,
        count,
        blocked_until,
        expires_at,
    }
}

fn skip_pending(path: &str, waf_triggered: bool) -> PendingAccess {
    PendingAccess {
        site_id: "site-1".to_string(),
        client_ip: "203.0.113.7".to_string(),
        method: "GET".to_string(),
        scheme: "https".to_string(),
        protocol: "HTTP/2.0".to_string(),
        host: "example.com".to_string(),
        path: path.to_string(),
        query: String::new(),
        user_agent: "test".to_string(),
        referer: String::new(),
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
        waf_triggered,
        path_bypasses_challenge: false,
        path_bypasses_rate_limit: false,
        start: Instant::now(),
    }
}

async fn install_rate_agent_with_groups(
    rules: Vec<proto::RateLimitRule>,
    ip_groups: Vec<proto::IpGroupSnapshot>,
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
                    rate_limit_rules: rules,
                    ip_groups,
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
