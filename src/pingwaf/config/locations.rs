//! Route selection and location priorities, including unmatched hosts.

use pingap_config::{LocationConf, PluginConf};
use pingap_core::ForwardedHeadersMode;
use pingwaf_agent::cache::{CachedRules, CustomErrorPage};
use std::collections::{BTreeMap, HashMap};
use tracing::warn;

use super::origins::Pools;
use crate::pingwaf::LOG_TARGET;
use pingwaf_agent::cache::SiteRules;

/// Name of the generated location that answers hosts no site matches, and
/// of the plugin behind it. It only exists when at least one enabled error
/// page carries the `unmatched_host` scope; without one, unmatched hosts
/// keep hitting pingap's plain 404 (`pingap-core/src/http_response.rs`).
const UNMATCHED_HOST_LOCATION_NAME: &str = "pingwaf_unmatched_host";
const FALLBACK_PLUGIN_NAME: &str = "pingwaf:fallback_page";

/// The site's explicit outbound forwarding mode.
///
/// `None` means the bundle predates the field: keep the legacy behaviour,
/// where `PINGWAF_ENABLE_REVERSE_PROXY_HEADERS` decides. The agent cache
/// already resolved the proto enum.
fn site_forwarded_headers(
    site: &pingwaf_agent::cache::SiteRules,
) -> Option<ForwardedHeadersMode> {
    site.forwarded_headers
}

pub(super) fn site_domains(site: &SiteRules) -> String {
    if site.alternate_domains.is_empty() {
        site.domain.to_string()
    } else {
        let mut hosts = vec![site.domain.to_string()];
        hosts.extend(
            site.alternate_domains
                .iter()
                .map(|domain| domain.to_string()),
        );
        hosts.join(",")
    }
}

#[derive(Default)]
pub(super) struct Locations {
    entries: HashMap<String, LocationConf>,
    names: Vec<String>,
}

impl Locations {
    pub(super) fn add_site(
        &mut self,
        site_id: &str,
        site: &SiteRules,
        host: String,
        pools: Pools,
        site_plugins: Vec<String>,
        enable_reverse_proxy_headers: bool,
    ) {
        let Pools {
            keys: pool_keys,
            default: default_key,
        } = pools;
        let site_downstream_timeout_secs = if site.downstream_timeout_secs == 0
        {
            60
        } else {
            site.downstream_timeout_secs.min(3600)
        };

        // The `/` fallback location points at the default pool. Caches
        // written before pools existed mark nothing default, so the only
        // pool serves when no routes exist.
        let fallback_key = default_key.clone().or_else(|| {
            if site.routes.is_empty() {
                pool_keys.first().cloned()
            } else {
                None
            }
        });

        // The site's own names, as the upstream SNI membership check wants
        // them: trimmed, lowercased and de-duplicated. Only the configured
        // domain and alternate domains are listed — never a derived spelling
        // — so the warning fires exactly when the request's Host is not a
        // name this site answers for.
        let site_hosts: Vec<String> = {
            let mut hosts =
                Vec::with_capacity(1 + site.alternate_domains.len());
            for host in
                std::iter::once(&site.domain).chain(&site.alternate_domains)
            {
                let host = host.trim().to_ascii_lowercase();
                if !host.is_empty() && !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
            hosts
        };

        if let Some(key) = fallback_key {
            let loc_name = format!("{site_id}_loc");
            self.entries.insert(
                loc_name.clone(),
                LocationConf {
                    upstream: Some(key),
                    host: Some(host.clone()),
                    path: Some("/".to_string()),
                    plugins: Some(site_plugins.clone()),
                    enable_reverse_proxy_headers: Some(
                        enable_reverse_proxy_headers,
                    ),
                    forwarded_headers: site_forwarded_headers(site),
                    // The fallback must sort behind every route: with the
                    // auto weight (128) any route whose priority was 127 or
                    // less ranked below this catch-all `/` location and
                    // never matched. Pin it to the floor instead.
                    weight: Some(0),
                    site_hosts: Some(site_hosts.clone()),
                    downstream_timeout_secs: Some(site_downstream_timeout_secs),
                    ..Default::default()
                },
            );
            self.names.push(loc_name);
        }

        for route in &site.routes {
            if !route.enabled {
                continue;
            }
            // Route only to pools this site actually built — an empty pool
            // has no upstream to receive traffic. Fall back to the site's
            // default pool instead of silently dropping the route.
            //
            // A *tunneled* pool is the exception: its absence means the
            // connector is offline, not that the pool is empty. Falling back
            // would send the request — Host, cookies, Authorization and all —
            // to a different origin, so the route keeps pointing at the
            // missing pool and answers 503 instead.
            let tunneled = site.upstreams.iter().any(|up| {
                up.pool_id == route.pool_id && !up.tunnel_id.is_empty()
            });
            let target = if pool_keys.contains(&route.pool_id) {
                route.pool_id.clone()
            } else if tunneled {
                warn!(target: LOG_TARGET,
                    site = %site.domain,
                    route = %route.id,
                    pool = %route.pool_id,
                    "route pool is bound to a tunnel with no live session; the route answers 503 instead of falling back"
                );
                route.pool_id.clone()
            } else {
                match default_key.clone().or_else(|| pool_keys.first().cloned())
                {
                    Some(fallback) => {
                        warn!(target: LOG_TARGET,
                            site = %site.domain,
                            route = %route.id,
                            pool = %route.pool_id,
                            "route pool has no peers; falling back to the site default pool"
                        );
                        fallback
                    },
                    None => {
                        warn!(target: LOG_TARGET,
                            site = %site.domain,
                            route = %route.id,
                            "route pool has no peers and the site has no usable upstream; route skipped"
                        );
                        continue;
                    },
                }
            };
            let path = match route.match_type.as_str() {
                "exact" => format!("={}", route.path),
                "regex" => format!("~{}", route.path),
                _ => route.path.clone(),
            };
            let loc_name = format!("{site_id}_route_{}", route.id);
            self.entries.insert(
                loc_name.clone(),
                LocationConf {
                    upstream: Some(target),
                    host: Some(host.clone()),
                    path: Some(path),
                    enable_reverse_proxy_headers: Some(
                        enable_reverse_proxy_headers,
                    ),
                    forwarded_headers: site_forwarded_headers(site),
                    weight: route
                        .priority
                        .map(|p| p.clamp(1, u16::MAX as i32) as u16),
                    // A route may be gated on an IP group; the location only
                    // matches clients inside those ranges.
                    match_ip_ranges: (!route.ip_ranges.is_empty())
                        .then(|| route.ip_ranges.clone()),
                    // What the origin receives, when the route rewrites the
                    // path: an empty `rewrite_path` on the wire means "unset".
                    strip_prefix: route.strip_prefix.then_some(true),
                    rewrite_path: (!route.rewrite_path.trim().is_empty())
                        .then(|| route.rewrite_path.trim().to_string()),
                    // The `Host` the origin receives. An empty value on the
                    // wire means "unset" — keep the client's Host, which is
                    // what a route proxying the site's own origin wants. A
                    // mirror route points this at the mirrored site's name so
                    // its virtual host answers instead of 404ing.
                    upstream_host: (!route.upstream_host.trim().is_empty())
                        .then(|| route.upstream_host.trim().to_string()),
                    // Only a location that still serves this site's own
                    // origin (no `upstream_host`) carries the site's host
                    // list: a mirror route points at another vhost, so every
                    // request would compare a foreign Host against this
                    // site's names and raise a constant false OutsideSite
                    // warning. An empty list means "no warning" there.
                    site_hosts: if route.upstream_host.trim().is_empty() {
                        Some(site_hosts.clone())
                    } else {
                        Some(Vec::new())
                    },
                    downstream_timeout_secs: Some(site_downstream_timeout_secs),
                    plugins: Some(site_plugins.clone()),
                    ..Default::default()
                },
            );
            self.names.push(loc_name);
        }
    }

    pub(super) fn add_unmatched_pages(
        &mut self,
        cached: &CachedRules,
        plugins: &mut HashMap<String, PluginConf>,
    ) {
        // Host fallback pages: only when at least one enabled error page carries
        // the `unmatched_host` scope does the edge serve a branded page for hosts
        // no site matches. The generated location is host-less, matches `/`,
        // weighs 0 and has no upstream — the plugin short-circuits in the request
        // phase, so no upstream is ever contacted. It is appended last, after
        // every site location, and the weight ordering is stable
        // (`try_init_server_locations` uses `sort_by_key`), so a host that does
        // match a site still resolves to that site's location.
        let mut unmatched_pages: BTreeMap<u16, &CustomErrorPage> =
            BTreeMap::new();
        for site in cached.sites.values() {
            for page in &site.error_pages {
                if page.scope == "unmatched_host" && page.enabled {
                    // Every site bundle carries the same global list and the
                    // control plane enforces `(scope, status_code)` uniqueness,
                    // so the first page per status is the only one.
                    unmatched_pages
                        .entry(page.status_code.min(u16::MAX as u32) as u16)
                        .or_insert(page);
                }
            }
        }
        if !unmatched_pages.is_empty() {
            let pages: Vec<toml::Value> = unmatched_pages
                .values()
                .map(|page| {
                    let mut item = toml::Table::new();
                    item.insert(
                        "status_code".to_string(),
                        toml::Value::Integer(i64::from(page.status_code)),
                    );
                    item.insert(
                        "content_type".to_string(),
                        toml::Value::String(page.content_type.clone()),
                    );
                    item.insert(
                        "template".to_string(),
                        toml::Value::String(page.body_template.clone()),
                    );
                    item.insert(
                        "name".to_string(),
                        toml::Value::String(page.name.clone()),
                    );
                    toml::Value::Table(item)
                })
                .collect();
            let mut fallback_conf = PluginConf::new();
            fallback_conf.insert(
                "category".to_string(),
                toml::Value::String("fallback_page".to_string()),
            );
            fallback_conf
                .insert("pages".to_string(), toml::Value::Array(pages));
            plugins.insert(FALLBACK_PLUGIN_NAME.to_string(), fallback_conf);
            self.entries.insert(
                UNMATCHED_HOST_LOCATION_NAME.to_string(),
                LocationConf {
                    // No upstream: the fallback_page plugin answers in the
                    // request phase, before any upstream selection.
                    upstream: None,
                    // No host restriction — this is the catch-all for hosts that
                    // matched no site.
                    host: None,
                    path: Some("/".to_string()),
                    plugins: Some(vec![FALLBACK_PLUGIN_NAME.to_string()]),
                    // Below every route and tied with (behind, by stable sort)
                    // the site `/` fallbacks.
                    weight: Some(0),
                    ..Default::default()
                },
            );
            self.names.push(UNMATCHED_HOST_LOCATION_NAME.to_string());
        }
    }

    pub(super) fn finish(
        mut self,
        cached: &CachedRules,
    ) -> (HashMap<String, LocationConf>, Vec<String>) {
        // A generated site must not accept an unbounded request body by default.
        // The deployment-wide setting is authoritative; `None` (an old control
        // plane that never sent the field) keeps the historical 16 MB cap.
        // Explicit per-location caps from the control plane still win.
        let body_limit = cached.client_max_body_size.unwrap_or(16_000_000);
        for location in self.entries.values_mut() {
            if location.client_max_body_size.is_none() {
                location.client_max_body_size =
                    (body_limit > 0).then(|| bytesize::ByteSize::b(body_limit));
            }
        }

        (self.entries, self.names)
    }
}
