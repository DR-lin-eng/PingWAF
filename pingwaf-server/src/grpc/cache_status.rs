//! Latest per-site edge cache usage, as reported by agent heartbeats.
//!
//! The control plane does not hold the edge cache: every agent accounts its own
//! disk usage against the per-domain quota ledger (`pingap_cache::DiskQuotaManager`)
//! and ships the counters in `AgentHeartbeat.site_statuses`. This registry keeps
//! the newest report per (site, agent) so `/api/v1/cache/status` answers from
//! memory instead of round-tripping every edge on each dashboard refresh.
//!
//! Reports are never removed: an agent that stops heartbeating leaves its last
//! known numbers behind, and `reported_at` tells the caller how stale they are.
//! That beats a status endpoint that silently reports zero usage for a site
//! whose edge is briefly unreachable.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use pingwaf_proto::control_plane::SiteStatus;
use serde::Serialize;
use tokio::sync::RwLock;
use uuid::Uuid;

/// Counts fresh reports only. No report must not be shown as full coverage.
#[derive(Debug, Default, Serialize, PartialEq)]
pub struct DefenseNodes {
    pub reporting: usize,
    pub supported: usize,
}

/// Actual switch values from recent heartbeats. Legacy agents have no value.
#[derive(Debug, Default, Serialize, PartialEq)]
pub struct GatewayNodes {
    pub reporting: usize,
    pub supported: usize,
    pub enabled: usize,
}

/// Aggregated cache usage of one site across every edge that reported it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SiteCacheStatus {
    pub site_id: Uuid,
    pub domain: String,
    /// Edges that reported this site.
    pub edges: usize,
    /// Sum of on-disk usage across those edges.
    pub disk_bytes: u64,
    /// Per-edge quota ceiling. The quota is per domain *per edge*, so a site on
    /// three edges may use three times this before evictions start.
    pub quota_bytes_per_edge: u64,
    /// `quota_bytes_per_edge * edges`, the budget the site actually has.
    pub quota_bytes_total: u64,
    /// Cache entries tracked across all edges.
    pub items: u64,
    /// Entries evicted to stay under quota, since the edges started.
    pub evictions_total: u64,
    /// `disk_bytes / quota_bytes_total * 100`, or `0` when unlimited.
    pub usage_percent: f64,
    /// Newest report time across the edges.
    pub reported_at: DateTime<Utc>,
}

/// One agent's last report for one site.
///
/// The protocol also carries `cache_hits`/`cache_misses`, but no edge component
/// counts them yet, so they are deliberately not folded in: serving a constant
/// zero as a hit ratio reads as "the cache never works" rather than "unknown".
/// Hit ratios belong to [`crate::api::analytics`], which derives them from the
/// access logs.
#[derive(Debug, Clone)]
struct Report {
    tls_client_hello: Option<String>,
    adaptive_cc: Option<pingwaf_proto::control_plane::AdaptiveCcStatus>,
    url_cc: Vec<pingwaf_proto::UrlCcStatus>,
    url_admission_supported: bool,
    http_defense_supported: bool,
    llm_gateway_enabled: Option<bool>,
    random_path_supported: bool,
    random_path: Option<pingwaf_proto::RandomPathStatus>,
    domain: String,
    disk_bytes: u64,
    quota_bytes: u64,
    items: u64,
    evictions: u64,
    reported_at: DateTime<Utc>,
}

#[derive(Default)]
struct Inner {
    /// site_id -> agent_id -> last report.
    sites: HashMap<Uuid, HashMap<Uuid, Report>>,
}

/// Cheap-to-clone handle to the reported cache usage.
#[derive(Clone, Default)]
pub struct CacheStatusRegistry {
    inner: Arc<RwLock<Inner>>,
}

impl CacheStatusRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Folds one heartbeat's site statuses into the registry.
    ///
    /// A malformed `site_id` is skipped rather than failing the heartbeat: the
    /// status feed is a dashboard convenience and must never take down the
    /// control channel.
    pub async fn record_heartbeat(
        &self,
        agent_id: Uuid,
        statuses: &[SiteStatus],
    ) {
        if statuses.is_empty() {
            return;
        }
        let now = Utc::now();
        let mut inner = self.inner.write().await;
        let mut recorded = 0usize;
        for status in statuses {
            let Ok(site_id) = Uuid::parse_str(&status.site_id) else {
                tracing::debug!(
                    site_id = %status.site_id,
                    "ignoring site status with an unparsable site id"
                );
                continue;
            };
            inner.sites.entry(site_id).or_default().insert(
                agent_id,
                Report {
                    domain: status.domain.clone(),
                    adaptive_cc: status.adaptive_cc,
                    url_admission_supported: status.url_admission_supported,
                    http_defense_supported: status.http_defense_supported,
                    llm_gateway_enabled: status.llm_gateway_enabled,
                    random_path_supported: status.random_path_supported,
                    random_path: status.random_path,
                    url_cc: status
                        .url_cc
                        .iter()
                        .take(pingwaf_proto::MAX_URL_CC_RULES)
                        .copied()
                        .collect(),
                    tls_client_hello: (status.tls_client_hello.len() == 64
                        && status
                            .tls_client_hello
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit()))
                    .then(|| status.tls_client_hello.clone()),
                    disk_bytes: status.cache_disk_bytes,
                    quota_bytes: status.cache_quota_bytes,
                    items: status.cache_items,
                    evictions: status.cache_evictions,
                    reported_at: now,
                },
            );
            recorded += 1;
        }
        if recorded > 0 {
            tracing::debug!(%agent_id, sites = recorded, "recorded cache status");
        }
    }

    pub async fn tls_samples(&self, site_id: Uuid) -> Vec<String> {
        let inner = self.inner.read().await;
        let cutoff = Utc::now() - chrono::Duration::minutes(3);
        let samples: std::collections::BTreeSet<_> = inner
            .sites
            .get(&site_id)
            .into_iter()
            .flatten()
            .filter(|(_, r)| r.reported_at >= cutoff)
            .filter_map(|(_, r)| r.tls_client_hello.clone())
            .take(64)
            .collect();
        samples.into_iter().collect()
    }

    /// The controller never sends unscoped adaptive reports to a tenant.
    pub async fn adaptive(&self, site_id: Uuid) -> Vec<serde_json::Value> {
        let inner = self.inner.read().await;
        let cutoff = Utc::now() - chrono::Duration::minutes(3);
        let mut reports: Vec<_> = inner
            .sites
            .get(&site_id)
            .into_iter()
            .flatten()
            .filter(|(_, r)| r.reported_at >= cutoff)
            .filter_map(|(id, r)| Some((*id, r.reported_at, r.adaptive_cc?)))
            .collect();
        reports.sort_by_key(|(id, _, _)| *id);
        reports.into_iter().map(|(id, reported_at, sample)| serde_json::json!({
            "agent_id": id, "reported_at": reported_at, "sample": sample,
            "signals": pingwaf_proto::cc_signal::labels(sample.signal_flags),
            "last_signals": pingwaf_proto::cc_signal::labels(sample.last_pressure_flags),
        })).collect()
    }

    /// A missing sample differs from a node running a zero-traffic policy.
    /// Return the revision with every sample so the console never attributes
    /// counters to a newly changed configuration.
    pub async fn random_path(&self, site_id: Uuid) -> Vec<serde_json::Value> {
        let cutoff = Utc::now() - chrono::Duration::minutes(3);
        let mut reports: Vec<_> = {
            let inner = self.inner.read().await;
            inner
                .sites
                .get(&site_id)
                .into_iter()
                .flatten()
                .filter(|(_, r)| r.reported_at >= cutoff)
                .map(|(id, r)| {
                    (*id, r.reported_at, r.random_path_supported, r.random_path)
                })
                .collect()
        };
        reports.sort_by_key(|r| r.0);
        reports.into_iter().map(|(id,reported_at,supported,sample)|{
            let last=sample.map_or(0, |s|s.last_signal_flags);
            let flags=sample.map_or(0, |s|s.signal_flags);
            serde_json::json!({
                "agent_id":id, "reported_at":reported_at,"supported":supported,"sample":sample,
                "signals":pingwaf_proto::random_path::labels(flags),
                "last_signals":pingwaf_proto::random_path::labels(last),
            })
        }).collect()
    }

    pub async fn defense_nodes(
        &self,
        site_id: Uuid,
    ) -> (DefenseNodes, GatewayNodes) {
        let cutoff = Utc::now() - chrono::Duration::minutes(3);
        let inner = self.inner.read().await;
        let mut nodes = DefenseNodes::default();
        let mut gateway = GatewayNodes::default();
        for (_, report) in inner.sites.get(&site_id).into_iter().flatten() {
            if report.reported_at >= cutoff {
                nodes.reporting += 1;
                nodes.supported += usize::from(report.http_defense_supported);
                if let Some(enabled) = report.llm_gateway_enabled {
                    gateway.supported += 1;
                    gateway.enabled += usize::from(enabled);
                }
            }
        }
        gateway.reporting = nodes.reporting;
        (nodes, gateway)
    }

    // Reports carry only bounded counters. Never attach an old row's
    // readings to a new rule that happens to have the same list position.
    pub async fn url_cc(
        &self,
        site_id: Uuid,
        policy: &pingwaf_proto::UrlCcPolicy,
    ) -> Vec<serde_json::Value> {
        let cutoff = Utc::now() - chrono::Duration::minutes(3);
        let needs_admission = policy
            .effective_rules()
            .iter()
            .any(|r| r.enabled && r.has_admission());
        let mut reports: Vec<_> = {
            let inner = self.inner.read().await;
            inner
                .sites
                .get(&site_id)
                .into_iter()
                .flatten()
                .filter(|(_, r)| {
                    r.reported_at >= cutoff
                        && (!r.url_cc.is_empty()
                            || (needs_admission && !r.url_admission_supported))
                })
                .map(|(id, r)| {
                    (
                        *id,
                        r.reported_at,
                        r.url_cc.clone(),
                        r.url_admission_supported,
                    )
                })
                .collect()
        };
        reports.sort_by_key(|(id, _, _, _)| *id);
        // Names come from the current saved policy rather than the wire.
        let keys: Vec<_> = policy
            .effective_rules()
            .iter()
            .map(|rule| {
                pingwaf_waf::url_cc_event_id(
                    &rule.method,
                    &rule.match_type,
                    &rule.path,
                )
            })
            .collect();
        let mut result = Vec::new();
        for (id, reported_at, rows, supported) in reports {
            let mut items = Vec::new();
            for row in rows {
                let i = row.rule_index as usize;
                let Some(rule) = policy.effective_rules().get(i) else {
                    continue;
                };
                if row.revision != policy.revision || !rule.enabled {
                    continue;
                }
                let Some(sample) = row.sample else { continue };
                let mut value = serde_json::json!(row);
                value["signals"] = serde_json::json!(
                    pingwaf_proto::cc_signal::labels(sample.signal_flags)
                );
                value["last_signals"] =
                    serde_json::json!(pingwaf_proto::cc_signal::labels(
                        sample.last_pressure_flags
                    ));
                value["rule_id"] = serde_json::json!(keys[i]);
                value["name"] = serde_json::json!(rule.name);
                value["method"] = serde_json::json!(rule.method);
                value["path"] = serde_json::json!(rule.path);
                value["match_type"] = serde_json::json!(rule.match_type);
                items.push(value);
            }
            if !items.is_empty() || (needs_admission && !supported) {
                result.push(serde_json::json!({
                    "agent_id":id,"reported_at":reported_at,"items":items,"admission_supported":supported
                }));
            }
        }
        result
    }

    /// Aggregated status of every site that has reported, ordered by domain.
    pub async fn all(&self) -> Vec<SiteCacheStatus> {
        let inner = self.inner.read().await;
        let mut out: Vec<SiteCacheStatus> = inner
            .sites
            .iter()
            .map(|(site_id, reports)| aggregate(*site_id, reports))
            .collect();
        out.sort_by(|a, b| {
            a.domain.cmp(&b.domain).then(a.site_id.cmp(&b.site_id))
        });
        out
    }

    /// Aggregated status of one site, `None` when no edge has reported it.
    pub async fn site(&self, site_id: Uuid) -> Option<SiteCacheStatus> {
        let inner = self.inner.read().await;
        inner
            .sites
            .get(&site_id)
            .map(|reports| aggregate(site_id, reports))
    }

    /// Sites that have reported at least once. Used by the status endpoint to
    /// tell "no data yet" from "no usage".
    pub async fn known_sites(&self) -> Vec<Uuid> {
        self.inner.read().await.sites.keys().copied().collect()
    }
}

/// Sums one site's reports. The ceiling is the *largest* reported rather than
/// the sum: every edge of a site runs the same rules, so a difference means one
/// of them has not picked up the latest config yet.
fn aggregate(
    site_id: Uuid,
    reports: &HashMap<Uuid, Report>,
) -> SiteCacheStatus {
    let mut domain = String::new();
    let mut disk_bytes = 0u64;
    let mut quota_bytes_per_edge = 0u64;
    let mut items = 0u64;
    let mut evictions_total = 0u64;
    let mut reported_at = None;

    for report in reports.values() {
        if !report.domain.is_empty() {
            domain.clone_from(&report.domain);
        }
        disk_bytes = disk_bytes.saturating_add(report.disk_bytes);
        quota_bytes_per_edge = quota_bytes_per_edge.max(report.quota_bytes);
        items = items.saturating_add(report.items);
        evictions_total = evictions_total.saturating_add(report.evictions);
        reported_at = Some(
            reported_at.map_or(report.reported_at, |latest: DateTime<Utc>| {
                latest.max(report.reported_at)
            }),
        );
    }

    let edges = reports.len();
    let quota_bytes_total = quota_bytes_per_edge.saturating_mul(edges as u64);

    SiteCacheStatus {
        site_id,
        domain,
        edges,
        disk_bytes,
        quota_bytes_per_edge,
        quota_bytes_total,
        items,
        evictions_total,
        usage_percent: if quota_bytes_total == 0 {
            0.0
        } else {
            (disk_bytes as f64 / quota_bytes_total as f64) * 100.0
        },
        reported_at: reported_at.unwrap_or_else(Utc::now),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(
        site_id: Uuid,
        domain: &str,
        disk: u64,
        quota: u64,
    ) -> SiteStatus {
        SiteStatus {
            site_id: site_id.to_string(),
            domain: domain.to_string(),
            requests_total: 0,
            requests_blocked: 0,
            cache_hits: 8,
            cache_misses: 2,
            ssl_status: String::new(),
            ssl_expires_at: None,
            cache_disk_bytes: disk,
            cache_items: 4,
            cache_evictions: 1,
            cache_quota_bytes: quota,
            certificate_id: String::new(),
            adaptive_cc: None,
            url_cc: Vec::new(),
            url_admission_supported: false,
            http_defense_supported: false,
            llm_gateway_enabled: None,
            random_path_supported: false,
            random_path: None,
            tls_client_hello: String::new(),
        }
    }

    #[tokio::test]
    async fn random_path_status_preserves_caps_revision_and_site_scope() {
        let cache = CacheStatusRegistry::new();
        let site = Uuid::new_v4();
        let legacy = Uuid::new_v4();
        let mut entry = status(site, "edge.test", 0, 0);
        cache.record_heartbeat(legacy, &[entry.clone()]).await;
        entry.random_path_supported = true;
        entry.random_path = Some(pingwaf_proto::RandomPathStatus {
            revision: 55,
            level: 3,
            last_new_rps: 36,
            throttled: 11,
            signal_flags: pingwaf_proto::random_path::DISTRIBUTED,
            last_signal_flags: pingwaf_proto::random_path::SLOW,
            ..Default::default()
        });
        cache.record_heartbeat(Uuid::new_v4(), &[entry]).await;
        assert!(cache.random_path(Uuid::new_v4()).await.is_empty());
        let reports = cache.random_path(site).await;
        assert_eq!(reports.len(), 2);
        let current = reports.iter().find(|n| n["supported"] == true).unwrap();
        assert_eq!(current["sample"]["revision"], 55);
        assert_eq!(current["signals"][0], "distributed");
        assert_eq!(current["last_signals"][0], "slow");
        assert!(reports
            .iter()
            .any(|n| n["supported"] == false && n["sample"].is_null()));
        cache
            .inner
            .write()
            .await
            .sites
            .get_mut(&site)
            .unwrap()
            .get_mut(&legacy)
            .unwrap()
            .reported_at = Utc::now() - chrono::Duration::minutes(4);
        assert_eq!(cache.random_path(site).await.len(), 1);
    }

    #[tokio::test]
    async fn defense_coverage_excludes_stale_and_unrelated_reports() {
        let cache = CacheStatusRegistry::new();
        let site = Uuid::new_v4();
        let legacy = Uuid::new_v4();
        let mut report = status(site, "a.test", 0, 0);
        assert_eq!(cache.defense_nodes(site).await, Default::default());
        cache.record_heartbeat(legacy, &[report.clone()]).await;
        report.http_defense_supported = true;
        report.llm_gateway_enabled = Some(true);
        cache.record_heartbeat(Uuid::new_v4(), &[report]).await;
        assert_eq!(
            cache.defense_nodes(site).await,
            (
                DefenseNodes {
                    reporting: 2,
                    supported: 1
                },
                GatewayNodes {
                    reporting: 2,
                    supported: 1,
                    enabled: 1
                }
            )
        );
        cache
            .inner
            .write()
            .await
            .sites
            .get_mut(&site)
            .unwrap()
            .get_mut(&legacy)
            .unwrap()
            .reported_at = Utc::now() - chrono::Duration::minutes(4);
        assert_eq!(
            cache.defense_nodes(site).await,
            (
                DefenseNodes {
                    reporting: 1,
                    supported: 1
                },
                GatewayNodes {
                    reporting: 1,
                    supported: 1,
                    enabled: 1
                }
            )
        );
        assert_eq!(
            cache.defense_nodes(Uuid::new_v4()).await,
            Default::default()
        );
    }

    #[tokio::test]
    async fn url_status_follows_site_revision_and_rule_visibility() {
        use pingwaf_proto::{
            AdaptiveCcStatus, UrlCcPolicy, UrlCcRule, UrlCcStatus,
        };
        let cache = CacheStatusRegistry::new();
        let site = Uuid::new_v4();
        let agent = Uuid::new_v4();
        let current = UrlCcStatus {
            rule_index: 0,
            revision: 3,
            sample: Some(AdaptiveCcStatus {
                level: 2,
                signal_flags: pingwaf_proto::cc_signal::PATH_SCAN,
                ..Default::default()
            }),
            ..Default::default()
        };
        let policy = UrlCcPolicy {
            revision: 3,
            rules: vec![
                UrlCcRule {
                    enabled: true,
                    name: "Search".into(),
                    method: "GET".into(),
                    match_type: "exact".into(),
                    path: "/q".into(),
                    ..Default::default()
                },
                UrlCcRule::default(),
            ],
            ..Default::default()
        };
        let mut message = status(site, "example.org", 0, 0);
        message.url_cc = vec![
            current,
            UrlCcStatus {
                rule_index: 1,
                ..current
            },
            UrlCcStatus {
                revision: 2,
                ..current
            },
            UrlCcStatus {
                rule_index: 99,
                ..current
            },
        ];
        cache.record_heartbeat(agent, &[message]).await;
        assert!(cache.url_cc(Uuid::new_v4(), &policy).await.is_empty());
        let result = cache.url_cc(site, &policy).await;
        assert_eq!(result.len(), 1);
        let items = result[0]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "Search");
        assert_eq!(items[0]["signals"][0], "path_scan");
        assert!(items[0]["rule_id"].as_str().unwrap().starts_with("url_cc:"));
        cache
            .inner
            .write()
            .await
            .sites
            .get_mut(&site)
            .unwrap()
            .get_mut(&agent)
            .unwrap()
            .reported_at = Utc::now() - chrono::Duration::minutes(4);
        assert!(cache.url_cc(site, &policy).await.is_empty());
    }

    #[tokio::test]
    async fn an_old_edge_is_visible_even_if_it_received_no_base_limits() {
        let cache = CacheStatusRegistry::new();
        let site = Uuid::new_v4();
        let agent = Uuid::new_v4();
        let policy = pingwaf_proto::UrlCcPolicy {
            rules: vec![pingwaf_proto::UrlCcRule {
                enabled: true,
                ip_burst: Some(pingwaf_proto::UrlCcBurst {
                    requests: 10,
                    window_secs: 5,
                    cooldown_secs: 10,
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut report = status(site, "example.com", 0, 0);
        cache.record_heartbeat(agent, &[report.clone()]).await;
        let unsupported = cache.url_cc(site, &policy).await;
        assert_eq!(unsupported.len(), 1);
        assert_eq!(unsupported[0]["admission_supported"], false);
        assert_eq!(unsupported[0]["items"], serde_json::json!([]));
        report.url_admission_supported = true;
        cache.record_heartbeat(agent, &[report]).await;
        assert!(cache.url_cc(site, &policy).await.is_empty());
    }

    #[tokio::test]
    async fn reports_from_several_edges_are_summed() {
        let registry = CacheStatusRegistry::new();
        let site = Uuid::new_v4();
        let one = Uuid::new_v4();
        let two = Uuid::new_v4();

        registry
            .record_heartbeat(one, &[status(site, "example.com", 100, 1024)])
            .await;
        registry
            .record_heartbeat(two, &[status(site, "example.com", 250, 1024)])
            .await;

        let view = registry.site(site).await.expect("reported");
        assert_eq!(2, view.edges);
        assert_eq!(350, view.disk_bytes);
        // The ceiling is per edge, so the site's real budget is twice that.
        assert_eq!(1024, view.quota_bytes_per_edge);
        assert_eq!(2048, view.quota_bytes_total);
        assert_eq!(8, view.items);
    }

    #[tokio::test]
    async fn a_new_heartbeat_replaces_the_previous_one() {
        let registry = CacheStatusRegistry::new();
        let site = Uuid::new_v4();
        let agent = Uuid::new_v4();

        registry
            .record_heartbeat(agent, &[status(site, "example.com", 100, 1024)])
            .await;
        registry
            .record_heartbeat(agent, &[status(site, "example.com", 900, 1024)])
            .await;

        let view = registry.site(site).await.expect("reported");
        assert_eq!(1, view.edges);
        assert_eq!(900, view.disk_bytes);
        // 900 of 1024 is just under 88%.
        assert!((87.89..87.90).contains(&view.usage_percent));
    }

    #[tokio::test]
    async fn unparsable_site_ids_are_skipped() {
        let registry = CacheStatusRegistry::new();
        let mut broken = status(Uuid::new_v4(), "example.com", 100, 1024);
        broken.site_id = "not-a-uuid".to_string();
        registry.record_heartbeat(Uuid::new_v4(), &[broken]).await;
        assert!(registry.all().await.is_empty());
    }

    #[tokio::test]
    async fn an_unlimited_domain_reports_zero_percent() {
        let registry = CacheStatusRegistry::new();
        let site = Uuid::new_v4();
        registry
            .record_heartbeat(
                Uuid::new_v4(),
                &[status(site, "example.com", 500, 0)],
            )
            .await;
        let view = registry.site(site).await.expect("reported");
        assert_eq!(0.0, view.usage_percent);
        assert_eq!(0, view.quota_bytes_total);
    }
}
