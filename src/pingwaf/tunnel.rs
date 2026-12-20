//! Tunnel listener, bridge lookup and policy reconciliation.

use pingwaf_agent::cache::CachedRules;
use std::sync::Arc;
use tracing::{error, info};

use crate::pingwaf::LOG_TARGET;

/// The loopback address a tunnel target is reached at, when a session is live.
pub(super) fn tunnel_bridge_addr(
    tunnel_id: &str,
    target: &str,
) -> Option<std::net::SocketAddr> {
    pingwaf_tunnel::installed_registry()
        .and_then(|registry| registry.bridge_addr(tunnel_id, target))
}

/// Reconciles the tunnel registry with the policy in the rule cache.
///
/// Called before every configuration build: the registry is what the address
/// substitution reads, so it has to reflect the cache the build is about to
/// use.
pub(super) fn apply_tunnel_policies(cached: &CachedRules) {
    let Some(registry) = pingwaf_tunnel::installed_registry() else {
        return;
    };
    let settings = cached
        .tunnel_settings
        .map(|settings| pingwaf_tunnel::TunnelSettings {
            max_streams: settings.max_streams.max(1),
            idle_timeout_secs: settings.idle_timeout_secs.max(10),
            heartbeat_secs: settings.heartbeat_secs.max(5),
        })
        .unwrap_or_default();
    let policies: Vec<pingwaf_tunnel::TunnelPolicy> = cached
        .tunnels
        .iter()
        .map(|tunnel| pingwaf_tunnel::TunnelPolicy {
            tunnel_id: tunnel.tunnel_id.clone(),
            name: tunnel.name.clone(),
            enabled: tunnel.enabled,
            session_public_key: tunnel.session_public_key.clone(),
            targets: tunnel.targets.clone(),
            settings: settings.clone(),
        })
        .collect();
    registry.apply_policies(policies);
}

/// Starts the tunnel listener when the agent was configured for one.
///
/// Returns the registry so the caller can keep it alive; the process-wide
/// handle is what the heartbeat and the configuration generator read.
pub(super) async fn start_tunnel_listener(
    addr: &str,
    cache_dir: &str,
) -> Option<Arc<pingwaf_tunnel::TunnelRegistry>> {
    let dir = std::path::Path::new(cache_dir).join("tunnel");
    let names = tunnel_certificate_names();
    let cert = match pingwaf_tunnel::TunnelCertificate::load_or_generate(
        &dir, &names,
    ) {
        Ok(cert) => cert,
        Err(error) => {
            error!(target: LOG_TARGET, error = %error, "cannot prepare the tunnel certificate");
            return None;
        },
    };
    let registry = pingwaf_tunnel::TunnelRegistry::new();
    let acceptor = match pingwaf_tunnel::TunnelAcceptor::bind(
        addr,
        &cert,
        Arc::clone(&registry),
    )
    .await
    {
        Ok(acceptor) => acceptor,
        Err(error) => {
            error!(target: LOG_TARGET, addr, error = %error, "cannot start the tunnel listener");
            // Report the failure instead of looking like "never configured":
            // the console can then say why no edge is offering an ingress.
            pingwaf_tunnel::install_runtime(pingwaf_tunnel::TunnelRuntime {
                registry: Arc::clone(&registry),
                listener_addr: None,
                cert_fingerprint: cert.fingerprint_sha256.clone(),
                listener_error: Some(error.to_string()),
            });
            return Some(registry);
        },
    };
    let listener_addr = acceptor.local_addr();
    let fingerprint = cert.fingerprint_sha256.clone();
    drop(acceptor.spawn());
    pingwaf_tunnel::install_runtime(pingwaf_tunnel::TunnelRuntime {
        registry: Arc::clone(&registry),
        listener_addr: Some(listener_addr),
        cert_fingerprint: fingerprint.clone(),
        listener_error: None,
    });
    info!(target: LOG_TARGET,
        addr = %listener_addr,
        fingerprint = %fingerprint,
        "tunnel listener started"
    );
    Some(registry)
}

/// Subject alternative names for the tunnel certificate.
///
/// Cosmetic only: connectors pin the leaf's SHA-256, they do not check a name.
/// The host name makes `openssl s_client` output explain what the listener is.
fn tunnel_certificate_names() -> Vec<String> {
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    // sysinfo 0.40 returns a Result here; a host without a readable name just
    // keeps the two loopback names.
    if let Ok(host) = sysinfo::System::host_name()
        && !host.trim().is_empty()
    {
        names.push(host);
    }
    names
}
