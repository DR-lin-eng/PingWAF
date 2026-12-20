//! Start the live providers, listeners and background services.

use crate::certificates::{new_certificate_provider, try_update_certificates};
use crate::config_manager::try_init_memory_config_manager;
use crate::locations::{new_location_provider, try_init_locations};
use crate::plugin::{new_plugin_provider, try_init_plugins};
use crate::server_locations::{
    new_server_locations_provider, try_init_server_locations,
};
use crate::upstreams::{new_upstream_provider, try_init_upstreams};
use pingap_acme::new_lets_encrypt_service;
use pingap_cache::new_storage_clear_service;
use pingap_certificate::CertificateProvider;
use pingap_config::{ConfigManager, PingapConfig, PingapTomlConfig};
use pingap_core::BackgroundTaskService;
use pingap_proxy::{
    AppContext, Server as ProxyServer, ServerConf, parse_from_conf,
};
use pingap_upstream::new_upstream_health_check_task;
use pingora::server;
use pingora::server::configuration::Opt;
use pingora::services::background::background_service;
use pingwaf_agent::cache::RuleCache;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{error, info, warn};

use super::config::certificates::{acme_state_path, merge_config_state};
use super::config::{build_pingap_config, server_header_policy_for_provider};
use super::env_flag_is_true;
use super::reload::spawn_reload_watcher;
use super::tunnel::apply_tunnel_policies;
use crate::pingwaf::LOG_TARGET;

/// Start the Pingora-based data plane proxy from the agent's cached rules.
///
/// Waits for the agent to receive its initial configuration from the
/// control plane, then builds a PingapConfig and starts the reverse proxy
/// on ports 80 and 443.
pub async fn start_data_plane(
    rule_cache: Arc<RuleCache>,
) -> anyhow::Result<()> {
    // The deployment-wide Server header is a listener-level setting, but the
    // control plane can change it at any time. The proxy consults this
    // provider per response, so a bundle update applies on the next request
    // instead of waiting for a data-plane restart.
    let header_cache = Arc::clone(&rule_cache);
    pingap_proxy::set_server_header_provider(std::sync::Arc::new(move || {
        Some(server_header_policy_for_provider(
            header_cache.server_header(),
        ))
    }));

    let initial = wait_for_config(&rule_cache).await;
    let (config, config_manager) = restore_acme_state(&rule_cache, initial)?;
    let cert_provider = initialize_providers(&config)?;
    start_proxy(config, &config_manager, cert_provider)?;
    spawn_access_sweeper();

    spawn_reload_watcher(rule_cache, config_manager);
    // Keep the async task alive until the tokio runtime shuts down.
    // The caller (run()) aborts this task on shutdown signal.
    std::future::pending::<()>().await;
    Ok(())
}

async fn wait_for_config(rule_cache: &RuleCache) -> PingapConfig {
    // Wait for the agent to receive initial config from the control plane
    for i in 0..30 {
        let cached = rule_cache.all_sites();
        if !cached.sites.is_empty() {
            break;
        }
        if i == 0 {
            info!(target: LOG_TARGET, "data plane: waiting for control plane configuration...");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // The registry has to reflect the cache the first build reads.
    apply_tunnel_policies(&rule_cache.all_sites());

    let config = match build_pingap_config(rule_cache) {
        Some(config) => config,
        None => {
            warn!(target: LOG_TARGET, "data plane: no sites configured, proxy not started");
            // Keep waiting — the agent may receive config later
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if let Some(config) = build_pingap_config(rule_cache) {
                    break config;
                }
            }
        },
    };

    let site_count = config
        .servers
        .values()
        .flat_map(|s| s.locations.as_deref().unwrap_or_default())
        .count();
    info!(target: LOG_TARGET,
        upstreams = config.upstreams.len(),
        locations = config.locations.len(),
        certificates = config.certificates.len(),
        "data plane: starting reverse proxy with {} site(s)",
        site_count,
    );
    config
}

fn restore_acme_state(
    rule_cache: &RuleCache,
    config: PingapConfig,
) -> anyhow::Result<(PingapConfig, Arc<ConfigManager>)> {
    // Serialize to TOML and create a memory-backed config manager. The
    // freshly converted config is merged with the ACME state left by the
    // previous run first, so already-issued certificates are served (and
    // not reordered) from the first request on.
    let toml_str = toml::to_string_pretty(&config).map_err(|e| {
        anyhow::anyhow!("failed to serialize proxy config: {}", e)
    })?;
    let acme_state = acme_state_path(rule_cache);
    let toml_str = merge_config_state(
        &toml_str,
        &std::fs::read_to_string(&acme_state).unwrap_or_default(),
    );
    let config_manager =
        try_init_memory_config_manager(&toml_str, Some(acme_state)).map_err(
            |_| anyhow::anyhow!("failed to initialize proxy configuration"),
        )?;

    // The lets-encrypt task scans current_config for certificates to issue,
    // so it must reflect the merged state; validation keeps a malformed
    // merge from taking the proxy down (falls back to the fresh config).
    let config = match PingapTomlConfig::from_toml(&toml_str)
        .and_then(|toml_config| toml_config.to_pingap_config(true))
    {
        Ok(merged) => merged,
        Err(_) => {
            warn!(target: LOG_TARGET,
                "data plane: merged config failed validation, using freshly converted config"
            );
            config
        },
    };
    config_manager.set_current_config(config.clone());
    Ok((config, config_manager))
}

fn initialize_providers(
    config: &PingapConfig,
) -> anyhow::Result<Arc<dyn CertificateProvider>> {
    // Initialize providers from the (merged) config
    try_init_upstreams(
        &config.upstreams,
        config.basic.origin_verify_cert,
        None,
    )
    .map_err(|e| anyhow::anyhow!("failed to init upstreams: {}", e))?;
    try_init_locations(&config.locations)
        .map_err(|e| anyhow::anyhow!("failed to init locations: {}", e))?;
    try_init_server_locations(&config.servers, &config.locations).map_err(
        |e| anyhow::anyhow!("failed to init server locations: {}", e),
    )?;

    // Activate the WAF plugin: without it the data plane forwards traffic
    // uninspected and no access/security events are ever emitted.
    let (updated_plugins, plugin_errors) = try_init_plugins(&config.plugins);
    if !updated_plugins.is_empty() {
        info!(target: LOG_TARGET,
            plugins = updated_plugins.join(","),
            "data plane: plugins initialized"
        );
    }
    if !plugin_errors.is_empty() {
        error!(target: LOG_TARGET, error = plugin_errors, "data plane: plugin init errors");
    }

    // Initialize certificates
    let cert_provider = new_certificate_provider();
    if !config.certificates.is_empty() {
        let (updated, errors) = try_update_certificates(&config.certificates);
        if !updated.is_empty() {
            info!(target: LOG_TARGET, certs = updated.join(","), "data plane: certificates loaded");
        }
        if !errors.is_empty() {
            error!(target: LOG_TARGET, error = errors, "data plane: certificate parse errors");
        }
    }

    // Let the agent report certificate state: the ACME task writes issued PEMs
    // into the provider below, and without this the control plane keeps showing
    // the certificate as pending forever. Certificates generated from site
    // config are named `{site_id}_cert`, which is how a status is attributed
    // back to its site.
    {
        let provider = cert_provider.clone();
        pingwaf_agent::cert_status::set_snapshot(Some(Arc::new(move || {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs() as i64)
                .unwrap_or_default();
            let mut statuses = HashMap::new();
            for cert in provider.list().values() {
                let Some(site_id) = cert
                    .name
                    .as_deref()
                    .and_then(|name| name.strip_suffix("_cert"))
                else {
                    continue;
                };
                let Some(info) = cert.info.as_ref() else {
                    continue;
                };
                if info.not_after == 0 {
                    continue;
                }
                let remaining = info.not_after - now;
                let status = if remaining <= 0 {
                    "expired"
                } else if remaining <= 2 * 24 * 3600 {
                    "expiring_soon"
                } else {
                    "valid"
                };
                // One certificate is listed under every domain it serves; the
                // entries agree, so the first one wins.
                statuses.entry(site_id.to_string()).or_insert(
                    pingwaf_agent::cert_status::CertStatus {
                        status,
                        expires_at: info.not_after,
                    },
                );
            }
            statuses
        })));
    }
    Ok(cert_provider)
}

fn register_maintenance(
    my_server: &mut server::Server,
    config_manager: &Arc<ConfigManager>,
    cert_provider: &Arc<dyn CertificateProvider>,
) -> bool {
    // ACME (Let's Encrypt): issue and renew certificates for sites whose
    // SSL config carries no uploaded PEM. The task shares the config manager
    // with the proxy — the HTTP-01 challenge handler reads tokens from it,
    // and a renewed PEM lands in both the config and the certificate
    // provider below. PINGAP_DISABLE_ACME opts out entirely.
    //
    // Do not derive this from the certificates present at boot: the first
    // certificate is usually requested after the data plane is already
    // running, and a hot-reloaded certificate would otherwise never start
    // the issuance task or the port-80 challenge handler.
    let acme_enabled =
        !env_flag_is_true(std::env::var("PINGAP_DISABLE_ACME").ok().as_deref());
    info!(target: LOG_TARGET, enabled = acme_enabled, "data plane: ACME task state");
    let mut background_tasks = BackgroundTaskService::new(
        "data_plane_background_tasks",
        Duration::from_secs(60),
        vec![],
    );
    background_tasks.set_immediately(true);
    background_tasks.set_initial_delay(Some(Duration::from_secs(3)));
    // A stalled ACME cycle is mirrored onto the `pingap::acme` target, which
    // the agent's certificate-event capture ships to the control plane — so
    // an issuance that hangs shows up in the panel's certificate log instead
    // of only in the data plane's own log file.
    background_tasks.set_on_stalled(Some(Box::new(|name, tasks, elapsed| {
        warn!(
            target: "pingap::acme",
            name,
            tasks,
            elapsed,
            "background tasks still running past the interval"
        );
    })));
    if acme_enabled {
        background_tasks.add_task(
            "lets_encrypt",
            new_lets_encrypt_service(
                config_manager.clone(),
                cert_provider.clone(),
                None,
            ),
        );
        info!(target: LOG_TARGET, "data plane: ACME certificate management enabled");
    }
    // Expired cache files have no other reclaimer on this entry point: the
    // periodic `storage_clear` service was registered only by the pingap
    // entry point, so all-in-one/agent deployments kept expired cache
    // files on disk forever (2026-10-18 audit).
    if let Some(task) = new_storage_clear_service() {
        background_tasks.add_task("storage_clear", task);
    }
    let background_tasks_name = background_tasks.name().to_string();
    my_server.add_service(background_service(
        &background_tasks_name,
        background_tasks,
    ));
    acme_enabled
}

fn start_proxy(
    config: PingapConfig,
    config_manager: &Arc<ConfigManager>,
    cert_provider: Arc<dyn CertificateProvider>,
) -> anyhow::Result<()> {
    // Create the Pingora server
    let opt = Opt::default();
    let mut my_server = server::Server::new(Some(opt))?;
    let bootstrap_handle = my_server.bootstrap_as_a_service();
    let acme_enabled =
        register_maintenance(&mut my_server, config_manager, &cert_provider);
    // Parse server configs and start proxy servers
    let server_conf_list: Vec<ServerConf> = parse_from_conf(config.clone());

    // One-shot startup warning for listeners without downstream timeouts:
    // pingora keeps a connection alive while the peer trickles bytes, so an
    // unset read/write timeout lets slow clients (or stalled uploads) occupy
    // connections indefinitely (2026-10-18 audit).
    let no_timeouts: Vec<&str> = server_conf_list
        .iter()
        .filter(|conf| {
            conf.downstream_read_timeout.is_none()
                || conf.downstream_write_timeout.is_none()
        })
        .map(|conf| conf.addr.as_str())
        .collect();
    if !no_timeouts.is_empty() {
        warn!(target: LOG_TARGET,
            listeners = %no_timeouts.join(" | "),
            "downstream read/write timeouts are not configured; a slow client \
             can hold a connection open indefinitely (set downstream_read_timeout \
             / downstream_write_timeout in conf/config.toml)"
        );
    }

    for server_conf in server_conf_list {
        let ctx = AppContext {
            server_locations_provider: new_server_locations_provider(),
            location_provider: new_location_provider(),
            upstream_provider: new_upstream_provider(),
            plugin_provider: new_plugin_provider(),
            certificate_provider: cert_provider.clone(),
            config_manager: config_manager.clone(),
            logger: None,
        };
        let mut ps = ProxyServer::new(&server_conf, ctx)?;
        ps.site_api_route = Some(pingap_plugin::is_llm_gateway_request);
        // The site's trust policy decides the WAF/rate-limit identity and the
        // `$proxy_client_*` values; it must apply whether or not the origin
        // receives the forwarded headers, so it is no longer gated by the
        // legacy env flag.
        {
            ps.site_proxy_trust = Some(|host| {
                let Some(site) = pingwaf_agent::PingWafAgent::instance()
                    .and_then(|agent| agent.get_rules_for_domain(host))
                else {
                    return pingap_core::ProxyTrust::default();
                };
                let trust = &site.proxy_trust;
                // Most sites do not configure a trust boundary. Return the
                // disabled policy without parsing CIDR strings and allocating
                // a header name on every request.
                if !trust.enabled {
                    return pingap_core::ProxyTrust::default();
                }
                pingap_core::ProxyTrust::new(
                    trust.enabled,
                    trust.effective_header(),
                    trust.last_hop_only,
                    &trust.trusted_ranges,
                )
            });
        }
        // The HTTP-01 challenge must be reachable on port 80, so every
        // data-plane server whose address list includes :80 intercepts
        // /.well-known/acme-challenge before proxying.
        if acme_enabled
            && server_conf
                .addr
                .split(',')
                .any(|addr| addr.trim().ends_with(":80"))
        {
            ps.enable_lets_encrypt();
        }
        let services = ps.run(my_server.configuration.clone())?;
        my_server
            .add_service(services.lb)
            .add_dependency(&bootstrap_handle);
    }

    info!(target: LOG_TARGET,
        addrs = %config
            .servers
            .values()
            .map(|s| s.addr.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        "data plane: proxy server is running"
    );

    // Start the upstream health check background task.
    // This also drives periodic DNS discovery updates — without it,
    // DNS-based backends are never resolved and requests get 503.
    let upstream_health_check_task = new_upstream_health_check_task(
        new_upstream_provider(),
        Duration::from_secs(10),
        None,
    );
    let hc_name = upstream_health_check_task.name().to_string();
    info!(target: LOG_TARGET,
        service_name = %hc_name,
        "data plane: registering upstream health check background service"
    );
    my_server
        .add_service(background_service(&hc_name, upstream_health_check_task));

    // Run Pingora in a dedicated OS thread. Do NOT join it here —
    // joining would block the tokio worker thread permanently and starve
    // the control-plane REST/gRPC servers (especially on small machines).
    // The thread exits when the process shuts down.
    std::thread::spawn(move || {
        my_server.run_forever();
    });
    Ok(())
}

fn spawn_access_sweeper() {
    // Access log entries are held until the response body completes so the
    // log can carry the response payload. A client that disconnects mid-body
    // never fires the end-of-stream callback, so stale entries are swept
    // periodically: they are still emitted (flagged truncated) so the request
    // never vanishes from the log, and the map cannot grow without bound.
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let swept = pingap_plugin::sweep_stale_access(
                pingap_plugin::PENDING_ACCESS_SWEEP_TTL,
            );
            if swept > 0 {
                info!(target: LOG_TARGET,
                    count = swept,
                    "data plane: swept stale pending access entries"
                );
            }
        }
    });
}
