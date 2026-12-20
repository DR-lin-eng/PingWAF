//! Assemble proxy configuration from a single rule-cache snapshot.

use pingap_config::{BasicConf, PingapConfig};
use pingwaf_agent::cache::{CachedRules, RuleCache, ServerHeaderPolicy};
use std::collections::HashMap;
use std::path::Path;

use super::env_flag_is_true;

pub(super) mod certificates;
mod listeners;
mod locations;
mod oidc;
mod origins;
mod plugins;
mod site_plugins;
#[cfg(test)]
mod tests;

/// Startup view of the cache: `None` while there is nothing to serve, so the
/// proxy is not started on an empty or unusable configuration.
pub(super) fn cached_rules_to_pingap_config(
    cached: &CachedRules,
    cache_dir: &Path,
) -> Option<PingapConfig> {
    if cached.sites.is_empty() {
        return None;
    }
    let config = convert_cached_rules(cached, cache_dir);
    // A site with an ACME certificate but no usable upstream has no location
    // to proxy to, yet the certificate and its HTTP-01 challenge are still
    // valid work. Keep the certificate-only config so the challenge handler
    // and issuance task can run; ordinary requests simply 404/503 until an
    // upstream is available. Truly empty configs still return None.
    if config.locations.is_empty() && config.certificates.is_empty() {
        return None;
    }
    Some(config)
}

/// Build independent origin pools and routes for each site. All sites
/// share the HTTP and HTTPS listeners. Keep both listeners on an empty
/// reload so removing the last site also unloads its routes and certificates.
pub(super) fn convert_cached_rules(
    cached: &CachedRules,
    cache_dir: &Path,
) -> PingapConfig {
    // Opt-in: forward standard reverse-proxy headers to upstreams.
    // Disabled by default for backward compatibility.
    let enable_reverse_proxy_headers = env_flag_is_true(
        std::env::var("PINGWAF_ENABLE_REVERSE_PROXY_HEADERS")
            .ok()
            .as_deref(),
    );

    let mut upstreams = HashMap::new();
    let mut plugins = plugins::Plugins::new(cached, cache_dir);
    let mut routes = locations::Locations::default();
    let mut listeners = listeners::Listeners::default();
    for (site_id, site) in &cached.sites {
        if site.domain.is_empty() {
            continue;
        }
        let pools = origins::build_pools(
            site_id,
            site,
            &cached.upstream_pq_mode,
            &mut upstreams,
        );
        let host = locations::site_domains(site);
        let chain = plugins.for_site(site_id, site);
        listeners.add_site(site_id, site, &host);
        routes.add_site(
            site_id,
            site,
            host,
            pools,
            chain,
            enable_reverse_proxy_headers,
        );
    }
    routes.add_unmatched_pages(cached, &mut plugins.registry);
    let (locations, location_names) = routes.finish(cached);
    let (servers, certificates) = listeners.finish(cached, location_names);
    let plugins = plugins.registry;

    PingapConfig {
        basic: BasicConf {
            // Always a concrete value, never `None`: pools that do not state
            // their own `verify_cert` resolve against it. The default is
            // strict; a self-signed origin must be explicitly allowed by the
            // control plane rather than silently trusted.
            origin_verify_cert: Some(cached.origin_verify_cert.unwrap_or(true)),
            ..Default::default()
        },
        upstreams,
        locations,
        servers,
        certificates,
        plugins,
        ..Default::default()
    }
}

/// Build a `PingapConfig` from the agent's cached rules.
pub(super) fn build_pingap_config(
    rule_cache: &RuleCache,
) -> Option<PingapConfig> {
    cached_rules_to_pingap_config(
        &rule_cache.all_sites(),
        rule_cache.cache_dir(),
    )
}

/// Reload view of the cache. Unlike [`build_pingap_config`] it never declines:
/// once the proxy is running, "nothing to serve" has to be applied, otherwise
/// the locations and certificates of a deleted site stay loaded.
pub(super) fn build_reload_config(rule_cache: &RuleCache) -> PingapConfig {
    convert_cached_rules(&rule_cache.all_sites(), rule_cache.cache_dir())
}

/// The Server header policy as the proxy's runtime provider expects it.
///
/// Always authoritative: `default` is spelled out as the identity stamp rather
/// than "no opinion", because the listener's static value is the one captured
/// at startup and would otherwise win after switching back to `default`.
pub(super) fn server_header_policy_for_provider(
    policy: Option<ServerHeaderPolicy>,
) -> Option<String> {
    match policy {
        Some(ServerHeaderPolicy::Custom(value)) => Some(value),
        Some(ServerHeaderPolicy::Hidden) => None,
        None => Some(pingap_proxy::DEFAULT_SERVER_HEADER.to_string()),
    }
}
