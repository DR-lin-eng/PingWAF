//! Translate pools, health checks and route matching.

use super::*;

/// Turns origin pools into one `UpstreamConfig` per pool.
///
/// Pools without nodes are skipped: an empty upstream would make the agent
/// build a proxy with no peers to send traffic to.
pub(super) fn pools_to_proto(
    pools: &[site_upstream_pools::Model],
    upstreams: &[site_upstreams::Model],
    site_default: Option<bool>,
) -> Vec<UpstreamConfig> {
    let mut configs = Vec::with_capacity(pools.len());
    for pool in pools {
        let peers: Vec<UpstreamPeer> = upstreams
            .iter()
            .filter(|row| row.pool_id == pool.id)
            .map(|row| UpstreamPeer {
                address: row.address.clone(),
                weight: row.weight.max(0) as u32,
                tls: row.tls,
            })
            .collect();
        if peers.is_empty() {
            continue;
        }
        // The agent synthesizes the data-plane probe URL from this message;
        // stored values are clamped so a bad row can never produce a
        // zero-frequency or zero-timeout probe.
        let health_check = if pool.health_check_enabled {
            Some(HealthCheckConfig {
                enabled: true,
                path: if pool.health_check_path.starts_with('/') {
                    pool.health_check_path.clone()
                } else {
                    "/".to_string()
                },
                interval_seconds: pool.health_check_interval_seconds.max(1)
                    as u32,
                timeout_ms: pool.health_check_timeout_ms.max(1) as u32,
                unhealthy_threshold: pool
                    .health_check_unhealthy_threshold
                    .max(1) as u32,
                healthy_threshold: pool.health_check_healthy_threshold.max(1)
                    as u32,
            })
        } else {
            None
        };
        configs.push(UpstreamConfig {
            name: pool.name.clone(),
            peers,
            // LB_ROUND_ROBIN — the legacy enum, superseded by `algo`.
            algorithm: 0,
            health_check,
            connection_timeout_ms: 0,
            read_timeout_ms: 0,
            write_timeout_ms: 0,
            pool_id: pool.id.to_string(),
            algo: pool.lb_algorithm.clone(),
            sni: pool.sni.clone().unwrap_or_default(),
            // Three-level cascade, resolved top-down: the pool's own pin
            // wins; a pool without one takes the site-wide default; when
            // both are unset the wire value stays `NULL` and the agent
            // fills in the deployment-wide default from
            // `RuleBundle.origin_verify_cert`.
            verify_cert: pool.verify_cert.or(site_default),
            is_default: pool.is_default,
            // Passed through verbatim: the column carries the same three
            // values the data plane parses, and the CHECK constraint keeps
            // anything else out of the row.
            address_family: pool.address_family.clone(),
            // Empty for a direct origin. When set, the data plane resolves
            // the peers through the tunnel connector instead of dialing them.
            tunnel_id: pool
                .tunnel_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            pq_mode: pool.pq_mode.clone(),
        });
    }
    configs
}

/// Names the pools that dial a `$host` SNI while certificate verification is
/// off, so the config builder can log the combination once per build.
///
/// `effective_verify` is what a pool without its own pin runs with — the
/// site-level default, or the deployment-wide value when the site row leaves
/// it unset. A pool that pins `Some(false)` counts the same way; a pin of
/// `Some(true)` or a `None` wire value under a strict effective default does
/// not. Not part of the wire format: purely an observability aid.
pub(super) fn host_sni_without_verification(
    pools: &[site_upstream_pools::Model],
    effective_verify: Option<bool>,
) -> Vec<String> {
    pools
        .iter()
        .filter(|pool| {
            pool.sni.as_deref() == Some("$host")
                && pool.verify_cert.or(effective_verify) == Some(false)
        })
        .map(|pool| pool.name.clone())
        .collect()
}

/// Turns stored routes into their protocol representation, dropping routes
/// that are disabled or point at a pool without nodes (the agent would have
/// no upstream to serve them with). The path is passed through verbatim; the
/// data plane adds the `=`/`~` marker pingap's location syntax expects.
///
/// A route gated on an IP group carries the group's ranges; a gate that no
/// longer resolves (group deleted or disabled behind the API's back) drops the
/// route rather than turning it into a match-everything location.
pub(super) fn routes_to_proto(
    routes: &[site_routes::Model],
    pools: &[site_upstream_pools::Model],
    upstreams: &[site_upstreams::Model],
    groups: &HashMap<Uuid, ip_groups::Model>,
) -> Vec<RouteConfig> {
    let served: HashSet<Uuid> = pools
        .iter()
        .filter(|pool| upstreams.iter().any(|row| row.pool_id == pool.id))
        .map(|pool| pool.id)
        .collect();
    routes
        .iter()
        .filter(|route| route.enabled && served.contains(&route.pool_id))
        .filter_map(|route| {
            let ip_ranges = match route.ip_group_id {
                Some(group_id) => match groups.get(&group_id) {
                    Some(group) => group.ip_ranges.clone(),
                    None => {
                        tracing::warn!(
                            route = %route.id,
                            group = %group_id,
                            "route IP group is missing or disabled; route dropped",
                        );
                        return None;
                    },
                },
                None => Vec::new(),
            };
            Some(RouteConfig {
                id: route.id.to_string(),
                name: route.name.clone(),
                match_type: route.match_type.clone(),
                path: route.path.clone(),
                priority: route.priority,
                enabled: route.enabled,
                pool_id: route.pool_id.to_string(),
                ip_ranges,
                strip_prefix: route.strip_prefix,
                rewrite_path: route.rewrite_path.clone().unwrap_or_default(),
                upstream_host: route.upstream_host.clone().unwrap_or_default(),
            })
        })
        .collect()
}
