use super::*;
use pingap_core::PluginStep;
use pingora::proxy::Session;
use tokio_test::io::Builder;

/// Reads one response header value, case-insensitively.
fn header_value(resp: &HttpResponse, name: &str) -> Option<String> {
    resp.headers
        .as_ref()?
        .iter()
        .find(|(n, _)| n.as_str().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.to_str().unwrap_or_default().to_string())
}

// ── Control-plane mode (PingWafAgent installed) ──────────────

use pingap_core::PluginStep as TestPluginStep;
use pingora::proxy::Session as TestSession;

use crate::waf::tests::lock_agent;
use pingwaf_agent::cache::RuleCache;
use pingwaf_agent::client::ControlPlaneClient;
use pingwaf_agent::config::AgentConfig;
use pingwaf_agent::heartbeat::MetricsCollector;
use pingwaf_proto::control_plane as proto;

/// Installs an agent whose site carries the given challenge config, plus
/// a second site with none, to exercise per-site resolution.
pub(crate) async fn install_challenge_agent(
    challenge: Option<proto::ChallengeConfig>,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    install_challenge_agent_with_exceptions(challenge, Vec::new()).await
}

async fn install_challenge_agent_with_exceptions(
    challenge: Option<proto::ChallengeConfig>,
    path_exceptions: Vec<proto::PathException>,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    Arc<PingWafAgent>,
    tempfile::TempDir,
) {
    let lock = lock_agent().await;
    let dir = tempfile::tempdir().unwrap();
    let config = AgentConfig {
        cache_dir: dir.path().to_string_lossy().to_string(),
        ..Default::default()
    };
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

    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            ip_groups: Vec::new(),
            upstream_pq_mode: String::new(),
            server_header: None,
            sites: vec![
                proto::Site {
                    id: "site-1".to_string(),
                    name: "example".to_string(),
                    domain: "example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-1".to_string(),
                        config_hash: "hash-1".to_string(),
                        challenge: challenge.clone(),
                        path_exceptions,
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                },
                proto::Site {
                    id: "site-2".to_string(),
                    name: "bare".to_string(),
                    domain: "bare.example.com".to_string(),
                    alternate_domains: Vec::new(),
                    status: 0,
                    rules: Some(proto::RuleBundle {
                        site_id: "site-2".to_string(),
                        config_hash: "hash-1".to_string(),
                        ..Default::default()
                    }),
                    trust_proxy_headers: false,
                    trusted_header: String::new(),
                    trust_last_hop: false,
                    trusted_proxy_ranges: Vec::new(),
                    downstream_timeout_secs: 60,
                    forwarded_headers: 0,
                },
            ],
            config_hash: "hash-1".to_string(),
            updated_at: None,
        })
        .unwrap();
    (lock, agent, dir)
}

async fn run_challenge_request(
    plugin: &ChallengePlugin,
    host: &str,
    path: &str,
) -> RequestPluginResult {
    run_challenge_request_with_cookie(plugin, host, path, "").await
}

async fn run_challenge_request_with_cookie(
    plugin: &ChallengePlugin,
    host: &str,
    path: &str,
    cookie: &str,
) -> RequestPluginResult {
    run_challenge_request_with_headers(plugin, host, path, cookie, "").await
}

/// Requests a page as `client_ip`, so the process-wide guards see a client
/// no other test uses. (A mock session has no peer address, so the
/// forwarded header is what resolves.)
async fn run_challenge_request_as(
    plugin: &ChallengePlugin,
    host: &str,
    path: &str,
    client_ip: &str,
) -> RequestPluginResult {
    run_challenge_request_with_headers(plugin, host, path, "", client_ip).await
}

async fn run_challenge_request_with_headers(
    plugin: &ChallengePlugin,
    host: &str,
    path: &str,
    cookie: &str,
    client_ip: &str,
) -> RequestPluginResult {
    let forwarded = if client_ip.is_empty() {
        String::new()
    } else {
        format!("X-Forwarded-For: {client_ip}\r\n")
    };
    let input_header = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: text/html\r\nCookie: {cookie}\r\n{forwarded}\r\n"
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

pub(crate) fn site_challenge_config(
    issue_limit: u32,
    verify_limit: u32,
    base: u32,
    max: u32,
) -> proto::ChallengeConfig {
    proto::ChallengeConfig {
        enabled: true,
        under_attack_mode: true,
        default_level: proto::ChallengeLevel::ChallengeNonInteractive as i32,
        clearance_duration_seconds: 1800,
        exempt_paths: Vec::new(),
        request_threshold: 0,
        browser_integrity_check: false,
        tls_fingerprint_check: false,
        base_difficulty: base,
        max_difficulty: max,
        issue_limit_per_minute: issue_limit,
        verify_limit_per_minute: verify_limit,
        adaptive_cc: None,
        url_cc: None,
    }
}

mod decision;
pub(super) mod pages;
mod verification;
