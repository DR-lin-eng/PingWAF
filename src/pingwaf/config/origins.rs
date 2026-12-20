//! Resolve origin pools, tunnel bridges, health checks and TLS policy.

use pingap_config::UpstreamConf;
use pingwaf_agent::cache::HealthCheckConfig;
use std::collections::HashMap;
use std::time::Duration;
use tracing::debug;

use crate::pingwaf::LOG_TARGET;
use crate::pingwaf::tunnel::tunnel_bridge_addr;
use pingwaf_agent::cache::SiteRules;

/// Sanitize a control-plane LB algorithm into a pingap `algo` value.
///
/// pingap accepts `round_robin` (its default), `random`,
/// `least_connections` and `hash:<type>[:<key>]` with type in {ip, url,
/// path, header, cookie, query}; anything else — including legacy enum
/// Debug names such as `lbconsistenthash` — is a hard error at upstream
/// construction, so it must collapse to the default here.
pub(super) fn sanitize_algo(algo: &str) -> Option<String> {
    let algo = algo.trim();
    if algo.is_empty() || algo == "round_robin" {
        return None;
    }
    if matches!(algo, "random" | "least_connections") {
        return Some(algo.to_string());
    }
    let spec = algo.strip_prefix("hash:")?;
    let hash_type = spec.split(':').next().unwrap_or_default();
    if matches!(
        hash_type,
        "ip" | "url" | "path" | "header" | "cookie" | "query"
    ) {
        Some(algo.to_string())
    } else {
        None
    }
}

/// Synthesizes the data-plane health check URL from the control plane's
/// per-pool [`HealthCheckConfig`]. The URL host is the upstream (pool) name —
/// pingap only uses it as the probe request's Host header, nothing resolves
/// it — and the query carries the tunables `pingap-health` understands
/// (`check_frequency`, `connection_timeout`/`read_timeout`, `failure`,
/// `success`). Values are clamped so a corrupt cache entry can never produce
/// a zero-timeout or zero-frequency probe.
pub(super) fn health_check_url(
    upstream_name: &str,
    hc: &HealthCheckConfig,
) -> String {
    let path = if hc.path.is_empty() {
        "/".to_string()
    } else if hc.path.starts_with('/') {
        hc.path.clone()
    } else {
        format!("/{}", hc.path)
    };
    format!(
        "http://{upstream_name}{path}?check_frequency={}s&\
         connection_timeout={}ms&read_timeout={}ms&failure={}&success={}",
        hc.interval_seconds.max(1),
        hc.timeout_ms.max(1),
        hc.timeout_ms.max(1),
        hc.unhealthy_threshold.max(1),
        hc.healthy_threshold.max(1),
    )
}

/// The TLS 1.3 group order an origin pool should advertise.
///
/// `inherit` (and any older value) keeps the backend default, which is
/// PQ-first on a capable build; the explicit modes pin the order.
pub(super) fn pq_curves(mode: &str, global: &str) -> Option<String> {
    // `inherit` (and an empty value from an older control plane) follows the
    // deployment-wide upstream policy; an unknown global keeps the backend
    // default.
    let mode = if mode.is_empty() || mode == "inherit" {
        global
    } else {
        mode
    };
    match mode {
        "prefer" => Some("X25519MLKEM768:X25519:P-256".to_string()),
        "require" => Some("X25519MLKEM768".to_string()),
        "off" => Some("X25519:P-256".to_string()),
        _ => None,
    }
}

pub(super) struct Pools {
    pub keys: Vec<String>,
    pub default: Option<String>,
}

pub(super) fn build_pools(
    site_id: &str,
    site: &SiteRules,
    upstream_pq_mode: &str,
    upstreams: &mut HashMap<String, UpstreamConf>,
) -> Pools {
    // One upstream per origin pool. Pools without peers are skipped:
    // an address-less upstream cannot be constructed.
    let mut pool_keys: Vec<String> = Vec::new();
    let mut default_key: Option<String> = None;
    for (i, up) in site.upstreams.iter().enumerate() {
        if up.peers.is_empty() {
            continue;
        }
        let name = if up.pool_id.is_empty() {
            if site.upstreams.len() == 1 {
                format!("{site_id}_upstream")
            } else {
                format!("{site_id}_upstream_{i}")
            }
        } else {
            up.pool_id.clone()
        };

        // A pool bound to a tunnel is reached through the loopback bridge
        // the tunnel registry owns; a pool with no live session on this
        // edge has no upstream at all, which is what makes a probe report
        // the truth instead of "port open, backend dead".
        let addrs: Vec<String> = up
            .peers
            .iter()
            .filter_map(|p| {
                let addr = p
                    .address
                    .strip_prefix("https://")
                    .or_else(|| p.address.strip_prefix("http://"))
                    .unwrap_or(&p.address);
                let addr = if up.tunnel_id.is_empty() {
                    addr.to_string()
                } else {
                    // Same normalization the control plane used to derive
                    // the target list: a bare host gets the default port of
                    // its TLS flag, or the lookup could never match.
                    let target =
                        pingwaf_tunnel::protocol::normalize_pool_target(
                            addr, p.tls,
                        )?;
                    match tunnel_bridge_addr(&up.tunnel_id, &target) {
                        Some(bridge) => bridge.to_string(),
                        None => return None,
                    }
                };
                Some(if p.weight > 1 {
                    format!("{} {}", addr, p.weight)
                } else {
                    addr
                })
            })
            .collect();
        if addrs.is_empty() {
            debug!(target: LOG_TARGET,
                tunnel = %up.tunnel_id,
                pool = %name,
                "tunnel has no session on this edge, pool has no upstream"
            );
            continue;
        }

        // Multi-node pools get request-level protection by default:
        // without backend stats the circuit breaker can never observe
        // failures, and the control plane exposes no knobs for either.
        // Single-node pools are left untouched — with no alternative
        // backend an open breaker only short-circuits into 503.
        let multi_peer = up.peers.len() > 1;
        let conf = UpstreamConf {
            addrs,
            algo: sanitize_algo(&up.algo),
            sni: if up.sni.is_empty() {
                None
            } else {
                Some(up.sni.clone())
            },
            // Passed through untouched on purpose: `null` means "follow
            // the deployment default", which `basic.origin_verify_cert`
            // below always states (the managed control plane's default is
            // "do not verify"). Resolving it here would erase the
            // distinction between "this pool opted out" and "this pool
            // never said", and the global switch could no longer reach a
            // pool that was created before it existed.
            verify_cert: up.verify_cert,
            curves: pq_curves(&up.pq_mode, upstream_pq_mode),
            // The pool's address family, in the only spelling
            // `UpstreamConf` has: `ipv4` pins IPv4, while `auto` and
            // `ipv6` leave it unset. `auto` then prefers IPv4 in the data
            // plane - which is what fixes the 503 on a host without an
            // IPv6 route. A true IPv6-only pin needs its own
            // `UpstreamConf` field; see the delivery note.
            ipv4_only: (up.address_family == "ipv4").then_some(true),
            // Keep the three-value spelling too: `ipv6` must reach the
            // data plane as a pin, and `auto` stays auto.
            address_family: Some(up.address_family.clone()),
            connection_timeout: if up.connection_timeout_ms > 0 {
                Some(Duration::from_millis(up.connection_timeout_ms as u64))
            } else {
                None
            },
            read_timeout: if up.read_timeout_ms > 0 {
                Some(Duration::from_millis(up.read_timeout_ms as u64))
            } else {
                None
            },
            write_timeout: if up.write_timeout_ms > 0 {
                Some(Duration::from_millis(up.write_timeout_ms as u64))
            } else {
                None
            },
            health_check: up
                .health_check
                .as_ref()
                .filter(|h| h.enabled)
                .map(|h| health_check_url(&name, h)),
            enable_backend_stats: multi_peer.then_some(true),
            circuit_break_max_consecutive_failures: multi_peer.then_some(5),
            circuit_break_max_failure_percent: multi_peer.then_some(50),
            circuit_break_min_requests_threshold: multi_peer.then_some(10),
            circuit_break_open_duration: multi_peer
                .then_some(Duration::from_secs(10)),
            // With several origins, a misjudged health check or an
            // all-open breaker should degrade to the least-bad backend
            // instead of failing the site with instant 503s.
            enable_unhealthy_fallback: multi_peer.then_some(true),
            ..Default::default()
        };
        if up.is_default {
            default_key = Some(name.clone());
        }
        pool_keys.push(name.clone());
        upstreams.insert(name, conf);
    }

    Pools {
        keys: pool_keys,
        default: default_key,
    }
}
