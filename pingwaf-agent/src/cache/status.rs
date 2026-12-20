//! Per-site quota application, CC and cache heartbeats, and purging.

use super::*;

impl RuleCache {
    /// Applies the `disk_quota_mb` of every enabled, cache-eligible rule to the
    /// edge's cache ledger, and drops the domains that are no longer
    /// configured.
    ///
    /// The ledger is the process-wide one the proxy's file cache writes
    /// through (`pingap_cache::global_disk_quota`), *not* a private copy: the
    /// cached objects live wherever the `cache` plugin's `directory` points,
    /// and a second ledger rooted elsewhere would only ever read zero and
    /// purge nothing. Because this runs as soon as the rules are known -
    /// possibly before the proxy has built that backend - the ceilings are
    /// parked and replayed by `pingap_cache::quota` once it exists.
    ///
    /// A site answers on several domains (primary plus alternates) while the
    /// rules are per site, so every domain of a site gets the largest ceiling
    /// configured for it. Several sites sharing a domain get the largest of
    /// theirs: the ledger accounts per domain, and the smaller ceiling would
    /// otherwise be unenforceable anyway.
    pub fn apply_cache_quotas(&self) {
        let rules = self.inner.load();
        // The global disk budget is the ceiling every site quota is clamped
        // against: an unlimited site (`0`) may use up to the budget, a
        // capped site is lowered to `min(site, global)`. No budget (`0`)
        // leaves the site quotas untouched.
        let global_space_mb = rules
            .global_cache
            .as_ref()
            .map(|g| u64::from(g.max_space_mb()))
            .unwrap_or(0);
        let mut tracked: HashMap<String, u64> = HashMap::new();
        for site in rules.sites.values() {
            let mut quota_mb = site
                .cache_rules
                .iter()
                .filter(|rule| rule.enabled && rule.cache_eligible)
                .map(|rule| u64::from(rule.disk_quota_mb))
                .max()
                .unwrap_or(0);
            if global_space_mb > 0 {
                quota_mb = if quota_mb == 0 {
                    global_space_mb
                } else {
                    quota_mb.min(global_space_mb)
                };
            }
            for domain in site.all_domains() {
                if domain.is_empty() {
                    continue;
                }
                let entry = tracked.entry(domain.to_string()).or_insert(0);
                *entry = (*entry).max(quota_mb);
            }
        }
        for (domain, quota_mb) in &tracked {
            quota::set_quota(domain, *quota_mb);
        }
        // Ceilings this agent set for a domain no rule names any more. Only
        // its own are swept: a `cache` plugin configured from the static file
        // keeps the ceiling it asked for, even when the control plane has
        // nothing to say about that namespace.
        let mut owned = self
            .quota_domains
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for domain in owned.iter() {
            if !tracked.contains_key(domain) {
                quota::forget_quota(domain);
            }
        }
        *owned = tracked.keys().cloned().collect();
        debug!(domains = owned.len(), "applied cache disk quotas");
    }

    /// One most recent fingerprint per enabled site. No raw ClientHello,
    /// client address or UA ever crosses the control channel in this sample.
    pub fn hello_sample(
        &self,
        id: &str,
    ) -> Arc<arc_swap::ArcSwapOption<[u8; 32]>> {
        self.hello
            .entry(id.to_owned())
            .or_insert_with(|| Arc::new(arc_swap::ArcSwapOption::const_empty()))
            .clone()
    }

    /// Per-site cache disk usage for the heartbeat, so the control plane can
    /// answer `/api/v1/cache/status` without polling every edge.
    ///
    /// `cache_hits`/`cache_misses` stay at zero: this agent holds the rules, not
    /// the data path, so it has nothing to count. The control plane derives hit
    /// ratios from the access logs instead of trusting a constant zero here.
    pub fn cache_statuses(&self) -> Vec<proto::SiteStatus> {
        let rules = self.inner.load();
        // Usage comes from the shared ledger; before the proxy has built a
        // file cache backend there is none, and nothing on disk to report.
        // The configured ceiling is still reported, so the control plane can
        // show "0 of 512 MB" rather than "unconfigured" for a site whose quota
        // simply has not started filling yet.
        let ledger = pingap_cache::global_disk_quota();
        // Certificate state comes from the hosting process, which owns the
        // provider the ACME task writes into; without one every site reports
        // an empty status and the control plane leaves its rows alone.
        let ssl = crate::cert_status::snapshot();
        if !ssl.is_empty() {
            tracing::debug!(
                sites = rules.sites.len(),
                certificate_sites = ssl.len(),
                "certificate status snapshot for heartbeat"
            );
        }
        self.hello.retain(|id, _| {
            rules.sites.get(id.as_str()).is_some_and(|s| {
                !s.proxy_trust.enabled
                    && s.bot_protection
                        .as_ref()
                        .is_some_and(|b| b.enabled && b.methods.tls_fingerprint)
            })
        });
        self.url_cc.retain(|id, _| {
            rules.sites.get(id.as_str()).is_some_and(|s| {
                s.challenge_config
                    .as_ref()
                    .is_some_and(|c| c.enabled && c.url_cc.is_some())
            })
        });
        self.adaptive.retain(|id, _| {
            rules.sites.get(id.as_str()).is_some_and(|s| {
                s.challenge_config
                    .as_ref()
                    .is_some_and(|c| c.enabled && c.adaptive_cc.is_some())
            })
        });
        let mut out = Vec::with_capacity(rules.sites.len());
        for (site_id, site) in rules.sites.iter() {
            // A site answers on its primary domain and every alias, and the
            // ledger accounts each one separately. The ceiling is the largest
            // rather than the sum: `apply_cache_quotas` gives every hostname of
            // a site the same budget, so adding them would inflate it.
            let mut disk_bytes = 0u64;
            let mut items = 0u64;
            let mut evictions = 0u64;
            let mut quota_mb = 0u64;
            for domain in site.all_domains() {
                if domain.is_empty() {
                    continue;
                }
                if let Some(usage) = ledger.and_then(|l| l.get_usage(domain)) {
                    disk_bytes = disk_bytes.saturating_add(usage.current_bytes);
                    items = items.saturating_add(usage.item_count);
                    evictions = evictions.saturating_add(usage.evictions_total);
                }
                quota_mb = quota_mb
                    .max(quota::configured_quota_mb(domain).unwrap_or(0));
            }
            let status = ssl.get(site_id.as_ref());
            let adaptive_cc = site
                .challenge_config
                .as_ref()
                .filter(|c| c.enabled)
                .and_then(|c| c.adaptive_cc)
                .map(|cfg| {
                    self.adaptive_meter(site_id)
                        .snapshot(cfg, site.observation_mode)
                });
            let url_cc = site
                .challenge_config
                .as_ref()
                .filter(|c| c.enabled)
                .and_then(|c| c.url_cc.as_ref())
                .map(|cfg| {
                    self.url_policies(site_id, cfg)
                        .snapshot(site.observation_mode)
                })
                .unwrap_or_default();
            out.push(proto::SiteStatus {
                url_admission_supported: true,
                http_defense_supported: true,
                random_path_supported: true,
                llm_gateway_enabled: Some(
                    site.waf_config
                        .as_ref()
                        .is_some_and(|w| w.llm_gateway_enabled),
                ),
                random_path: self.random_path_status(site),
                url_cc,
                tls_client_hello: self
                    .hello
                    .get(site_id.as_ref())
                    .and_then(|sample| sample.load_full())
                    .map(|bytes| hex::encode(*bytes))
                    .unwrap_or_default(),
                adaptive_cc,
                site_id: site_id.to_string(),
                domain: site.domain.to_string(),
                requests_total: 0,
                requests_blocked: 0,
                cache_hits: 0,
                cache_misses: 0,
                ssl_status: status
                    .map(|status| status.status.to_string())
                    .unwrap_or_default(),
                ssl_expires_at: status.map(|status| prost_types::Timestamp {
                    seconds: status.expires_at,
                    nanos: 0,
                }),
                cache_disk_bytes: disk_bytes,
                cache_items: items,
                cache_evictions: evictions,
                cache_quota_bytes: quota_mb.saturating_mul(quota::BYTES_PER_MB),
                // The ACME task locates its site's certificate row through
                // this id; empty when the site has none configured.
                certificate_id: site
                    .ssl_config
                    .as_ref()
                    .map(|ssl| ssl.certificate_id.clone())
                    .unwrap_or_default(),
            });
        }
        out
    }

    /// Purges this agent's edge cache for a site.
    ///
    /// An empty `urls` list purges the whole site (every domain it answers
    /// on); otherwise each entry is matched against the ledger keys. Returns
    /// the number of cache objects removed.
    pub async fn purge_site(
        &self,
        site_id: &str,
        urls: &[String],
    ) -> anyhow::Result<usize> {
        let domains: Vec<String> = {
            let rules = self.inner.load();
            match rules.sites.get(site_id) {
                Some(site) => site
                    .all_domains()
                    .filter(|domain| !domain.is_empty())
                    .map(str::to_string)
                    .collect(),
                None => Vec::new(),
            }
        };
        if domains.is_empty() {
            anyhow::bail!(
                "no cached rules for site {site_id}, nothing to purge"
            );
        }
        let Some(ledger) = pingap_cache::global_disk_quota() else {
            // Memory-only or not-yet-initialised edge: there is no disk cache
            // to delete from, which answers the purge rather than failing it.
            debug!(site_id, "no file cache backend, nothing to purge");
            return Ok(0);
        };
        let mut purged = 0;
        for domain in &domains {
            purged += if urls.is_empty() {
                ledger.purge_domain(domain).await.purged_count
            } else {
                ledger.purge_urls(domain, urls).await.purged_count
            };
        }
        info!(
            site_id,
            domains = domains.len(),
            purged,
            "purged edge cache for site"
        );
        Ok(purged)
    }
}
