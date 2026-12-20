use super::certificates::{
    acme_certificate_conf, acme_dns_service_url, merge_config_state,
    site_certificate_conf,
};
use super::listeners::effective_pq_mode;
use super::origins::{health_check_url, pq_curves, sanitize_algo};
use super::plugins::{
    CACHE_PLUGIN_NAME, REWRITE_PLUGIN_NAME, waf_body_stage_timeout_secs,
};
use super::*;

use crate::pingwaf::{
    all_addrs_ipv6, options::extract_port, reload::tunnel_policy_fingerprint,
};
use pingap_config::{PingapConfig, ServerHeader};
use pingap_proxy::parse_from_conf;
use pingwaf_agent::cache::{
    CacheRule as AgentCacheRule, CachedRules, GlobalCacheSettings,
    OidcAccessRule, OidcHeaderClaim, ProxyTrustConfig, ResponseReplaceRule,
    RouteConfig, SiteRules, SslConfig, UpstreamConfig, UpstreamPeer,
};
use pingwaf_agent::cache::{
    CustomErrorPage, HealthCheckConfig, OidcConfig, ResponseReplaceConfig,
    ServerHeaderPolicy,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Whether some generated listener serves `port`.
///
/// The public listeners default to the IPv6 wildcard and fall back to the
/// IPv4 one on a host that cannot bind it, so the assertions below check
/// the port (and the dual-stack flag) rather than a family-specific
/// literal that would make the suite host-dependent.
fn listens_on<'a>(addrs: impl IntoIterator<Item = &'a str>, port: u16) -> bool {
    addrs
        .into_iter()
        .any(|addr| extract_port(addr).parse::<u16>() == Ok(port))
}

/// `ipv6_only` must be explicit (`false`, i.e. dual-stack) for a v6
/// listener and absent otherwise.
fn expected_ipv6_only(addr: &str) -> Option<bool> {
    all_addrs_ipv6(addr).then_some(false)
}

fn site_rules(site_id: &str, domain: &str) -> SiteRules {
    SiteRules {
        site_id: site_id.into(),
        domain: domain.into(),
        alternate_domains: vec![],
        status: pingwaf_agent::cache::SiteStatus::Active,
        downstream_timeout_secs: 60,
        waf_config: None,
        ip_groups: Vec::new(),
        rate_limit_rules: vec![],
        ip_access_rules: vec![],
        geo_config: None,
        cache_rules: vec![],
        challenge_config: None,
        rewrite_rules: vec![],
        error_pages: vec![],
        ssl_config: None,
        upstreams: vec![],
        routes: vec![],
        bot_protection: None,
        basic_auth: None,
        observation_mode: false,
        forwarded_headers: None,
        proxy_trust: ProxyTrustConfig::default(),
        cache_settings: None,
        response_replace: None,
        ai_crawl: None,
        oidc: None,
        path_exceptions: Vec::new(),
    }
}

fn pool(pool_id: &str, peers: Vec<UpstreamPeer>) -> UpstreamConfig {
    UpstreamConfig {
        name: pool_id.to_string(),
        peers,
        algorithm: String::new(),
        health_check: None,
        connection_timeout_ms: 0,
        read_timeout_ms: 0,
        write_timeout_ms: 0,
        pool_id: pool_id.to_string(),
        algo: String::new(),
        sni: String::new(),
        verify_cert: None,
        address_family: "auto".to_string(),
        tunnel_id: String::new(),
        pq_mode: String::new(),
        is_default: false,
    }
}

fn peer(address: &str) -> UpstreamPeer {
    UpstreamPeer {
        address: address.to_string(),
        weight: 1,
        tls: false,
    }
}

fn route(id: &str, match_type: &str, path: &str, pool_id: &str) -> RouteConfig {
    RouteConfig {
        id: id.to_string(),
        name: id.to_string(),
        match_type: match_type.to_string(),
        path: path.to_string(),
        priority: None,
        enabled: true,
        pool_id: pool_id.to_string(),
        ip_ranges: vec![],
        strip_prefix: false,
        rewrite_path: String::new(),
        upstream_host: String::new(),
    }
}

fn one_site_cache(site: SiteRules) -> CachedRules {
    let mut cached = CachedRules::default();
    cached.sites.insert(site.site_id.clone(), Arc::new(site));
    cached
}

fn self_signed(domain: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().expect("key");
    let params = rcgen::CertificateParams::new(vec![domain.to_string()])
        .expect("params");
    let cert = params.self_signed(&key).expect("cert");
    (cert.pem(), key.serialize_pem())
}

fn site_ssl(domain: &str) -> SslConfig {
    let (cert_pem, key_pem) = self_signed(domain);
    SslConfig {
        cert_pem,
        key_pem,
        acme_enabled: false,
        acme_email: String::new(),
        acme_challenge_type: String::new(),
        acme_dns_provider: String::new(),
        acme_dns_config: Default::default(),
        min_tls_version: "1.2".to_string(),
        hsts_enabled: false,
        hsts_max_age: 0,
        always_use_https: false,
        enabled: true,
        max_tls_version: String::new(),
        self_signed: false,
        mtls_enabled: false,
        mtls_client_ca: String::new(),
        certificate_id: String::new(),
        mtls_revoked_fingerprints: Vec::new(),
        mtls_organization: String::new(),
        mtls_require_client_cert: None,
        pq_mode: "prefer".to_string(),
        http1_enabled: None,
        http2_enabled: None,
    }
}

fn acme_ssl() -> SslConfig {
    SslConfig {
        cert_pem: String::new(),
        key_pem: String::new(),
        acme_enabled: true,
        acme_email: "admin@example.com".to_string(),
        acme_challenge_type: "AcmeHttp01".to_string(),
        pq_mode: String::new(),
        acme_dns_provider: String::new(),
        acme_dns_config: HashMap::new(),
        min_tls_version: String::new(),
        hsts_enabled: false,
        hsts_max_age: 0,
        always_use_https: false,
        enabled: true,
        max_tls_version: String::new(),
        self_signed: false,
        mtls_enabled: false,
        mtls_client_ca: String::new(),
        certificate_id: String::new(),
        mtls_revoked_fingerprints: vec![],
        mtls_organization: String::new(),
        mtls_require_client_cert: Some(false),
        http1_enabled: Some(true),
        http2_enabled: Some(true),
    }
}

mod acme;
mod caching;
mod locations;
mod origins;
mod plugins;
mod policies;
mod routing;
mod tls;
