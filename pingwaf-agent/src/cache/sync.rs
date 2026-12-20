//! Apply incremental and full rule updates, retaining unchanged site state.

use super::*;

impl RuleCache {
    /// Update the cache from a proto RuleBundle received from the control plane.
    pub fn update_from_bundle(
        &self,
        bundle: &proto::RuleBundle,
    ) -> anyhow::Result<()> {
        // Configuration sync is the agent's heaviest control-plane operation:
        // converting a bundle and rebuilding the domain index is accounted
        // separately from the proxy path.
        let _sync =
            pingwaf_profiler::timed_method(pingwaf_profiler::Method::AgentSync);
        let site_id = bundle.site_id.clone();
        let previous_timeout = self
            .inner
            .load()
            .sites
            .get(site_id.as_str())
            .map(|site| site.downstream_timeout_secs);
        let mut converted = Self::convert_bundle(bundle, &HashMap::new());
        // A rule bundle does not carry site-level fields. Preserve the value
        // learned from the full SiteConfig instead of resetting it to 60 on
        // every incremental rule sync.
        if let Some(timeout) = previous_timeout {
            converted.downstream_timeout_secs = timeout;
        }
        let site_rules = Arc::new(converted);
        let domain = site_rules.domain.clone();
        let alternate_domains = site_rules.alternate_domains.clone();

        // Capture the pre-sync enforcement state: leaving it (block mode,
        // observation off) invalidates the site's WAF auto-blocks.
        let previous = self
            .inner
            .load()
            .sites
            .get(site_id.as_str())
            .and_then(|s| effective_auto_ban(s));

        // Built once here and shared into the snapshot by pointer: the rcu
        // closure can retry on contention, and a bundle push must not
        // rebuild the registry (or re-convert the cache settings) on every
        // retry.
        let failover_registry =
            Arc::new(failover_registry_from(&bundle.site_policies));
        let global_cache = bundle
            .global_cache
            .as_ref()
            .map(|gc| Arc::new(Self::convert_global_cache(gc)));
        let server_header = server_header_policy(bundle.server_header.as_ref());

        // Swap in updated rules
        self.inner.rcu(|current| {
            let mut updated = (**current).clone();
            // Remove old domain index entries for this site. Removal keys
            // are normalised the same way as insertion keys below, so an
            // entry written as `EXAMPLE.com` is still findable for cleanup.
            if let Some(old_site) = updated.sites.get(site_id.as_str()) {
                // A domain can be shared by several sites; only drop the
                // index entry when it still points at *this* site, otherwise
                // updating one site silently unhooks the other.
                let domains = std::iter::once(&old_site.domain)
                    .chain(old_site.alternate_domains.iter());
                for domain in domains {
                    let key = normalize_host(domain);
                    if updated
                        .domain_index
                        .get(key.as_str())
                        .is_some_and(|id| id.as_ref() == site_id.as_str())
                    {
                        updated.domain_index.remove(key.as_str());
                    }
                }
            }
            // Insert new site. The site id is shared between the index
            // entries instead of duplicated per domain, and domain keys
            // are moved in from their Strings without a heap copy.
            let site_id_key: Arc<str> = Arc::from(site_id.as_str());
            updated.domain_index.insert(
                Arc::from(normalize_host(&domain)),
                Arc::clone(&site_id_key),
            );
            for alt in &alternate_domains {
                updated.domain_index.insert(
                    Arc::from(normalize_host(alt)),
                    Arc::clone(&site_id_key),
                );
            }
            updated
                .sites
                .insert(Arc::clone(&site_id_key), Arc::clone(&site_rules));
            // Every bundle carries the complete failover registry, so one
            // push refreshes it wholesale — including wholesale deletions
            // (an empty registry must replace a stale non-empty one).
            updated.failover_registry = Arc::clone(&failover_registry);
            if let Some(default_fail_open) = bundle.default_fail_open {
                updated.global_fail_open = Some(default_fail_open);
            }
            if let Some(cache) = &global_cache {
                updated.global_cache = Some(Arc::clone(cache));
            }
            if let Some(origin_verify_cert) = bundle.origin_verify_cert {
                updated.origin_verify_cert = Some(origin_verify_cert);
            }
            if let Some(limit) = bundle.client_max_body_size {
                updated.client_max_body_size = Some(limit);
            }
            // New control planes send an explicit mode, including default.
            updated.server_header = server_header.clone();
            // Log settings are sticky: a bundle without `log_settings` (an
            // old control plane, or a server that failed to read its
            // retention row) keeps the last known value instead of clearing
            // it. This deliberately trades instant fail-open degradation for
            // stability against transient server-side read errors; an agent
            // restart re-reads the snapshot and falls back to None (never
            // skip) if the server keeps omitting the field.
            if let Some(ls) = &bundle.log_settings {
                updated.log_settings =
                    Some(Arc::new(Self::convert_log_settings(ls)));
            }
            // The tunnel policy is complete in every bundle, exactly like the
            // failover registry: an empty list is authoritative and removes a
            // tunnel that was deleted.
            updated.tunnels = Arc::new(
                bundle
                    .tunnels
                    .iter()
                    .map(Self::convert_tunnel_config)
                    .collect(),
            );
            if let Some(settings) = &bundle.tunnel_settings {
                updated.tunnel_settings = Some(TunnelSettings {
                    max_streams: settings.max_streams,
                    idle_timeout_secs: settings.idle_timeout_secs,
                    heartbeat_secs: settings.heartbeat_secs,
                    session_token_ttl_secs: settings.session_token_ttl_secs,
                });
            }
            updated.config_hash = bundle.config_hash.as_str().into();
            updated.updated_at = Utc::now();
            Arc::new(updated)
        });

        self.sync_url_cc(&site_id, &site_rules);
        info!(site_id = %site_id, domain = %domain, "Updated rule cache from bundle");

        // The bundle may have changed a site's cache rules, so the per-domain
        // ceilings have to follow before the next write is accounted.
        self.apply_cache_quotas();

        // The site left enforcing mode: drop its stale WAF auto-blocks so
        // monitor/observation mode is not silently overridden by blocks the
        // engine issued under the previous configuration.
        let current = self
            .inner
            .load()
            .sites
            .get(site_id.as_str())
            .and_then(|s| effective_auto_ban(s));
        self.reconcile_auto_ban(&site_id, previous, current);

        // Persist (debounced: a full sync pushes one bundle per site).
        if let Err(e) = self.persist_after_update() {
            warn!(error = %e, "Failed to persist rule cache to disk");
        }

        self.last_policy_sync_at
            .store(Utc::now().timestamp(), Ordering::Relaxed);

        Ok(())
    }

    /// Update cache from a full SiteConfig (used on initial registration).
    ///
    /// The expensive part — converting every proto bundle into the local
    /// `SiteRules` mirror and building the domain index — happens **before**
    /// the RCU closure. `rcu` may retry under reader contention; doing the
    /// conversion inside it repeated every allocation and held two full
    /// generations of converted rules at once. The closure now only clones
    /// the prepared maps and swaps them in.
    pub fn update_from_site_config(
        &self,
        config: &proto::SiteConfig,
    ) -> anyhow::Result<()> {
        // Pre-sync enforcement state per site, so leaving enforcing mode
        // (block → monitor/off, observation on) drops the site's stale
        // WAF auto-blocks after the swap.
        let previous: HashMap<String, Option<proto::WafAutoBan>> = self
            .inner
            .load()
            .sites
            .iter()
            .map(|(id, s)| (id.to_string(), effective_auto_ban(s)))
            .collect();

        // The bundles embed the same registry in every site; one pass over
        // whichever bundle carries it is enough. Built once outside the
        // rcu closure so a retry under contention cannot rebuild the
        // registry or re-convert the cache settings. Replacement below is
        // unconditional so deleting the last policy also clears the
        // agent-side registry.
        let mut failover_registry = None;
        let mut global_fail_open = None;
        let mut global_cache = None;
        let mut origin_verify_cert = None;
        let mut client_max_body_size = None;
        let mut server_header = config
            .server_header
            .as_ref()
            .and_then(|value| server_header_policy(Some(value)));
        let mut log_settings = None;
        // The tunnel policy rides in every bundle exactly like the failover
        // registry, but it used to be merged only by `update_from_bundle`.
        // The registration path (`GetSiteConfig` → this function) therefore
        // left a brand-new agent with no tunnels at all, and the connector it
        // fronts was refused with `Unauthenticated` until some unrelated
        // per-site push happened to arrive.
        let mut tunnels: Option<Arc<Vec<TunnelConfig>>> = None;
        let mut tunnel_settings = None;
        // Compact bundles carry every group's ranges once; each site's
        // `ip_group_keys` resolves against this map.
        let top_level_groups: HashMap<String, Vec<String>> = config
            .ip_groups
            .iter()
            .map(|group| (group.group_key.clone(), group.ip_ranges.clone()))
            .collect();
        let mut prepared_sites: HashMap<Arc<str>, Arc<SiteRules>> =
            HashMap::with_capacity(config.sites.len());
        let mut prepared_domain_index: HashMap<Arc<str>, Arc<str>> =
            HashMap::with_capacity(config.sites.len() * 2);

        for site in &config.sites {
            let Some(ref bundle) = site.rules else {
                continue;
            };
            if failover_registry.is_none() {
                failover_registry = Some(Arc::new(failover_registry_from(
                    &bundle.site_policies,
                )));
                global_fail_open = bundle.default_fail_open;
                global_cache = bundle
                    .global_cache
                    .as_ref()
                    .map(|gc| Arc::new(Self::convert_global_cache(gc)));
                origin_verify_cert = bundle.origin_verify_cert;
                client_max_body_size = bundle.client_max_body_size;
                if config.server_header.is_none() {
                    server_header =
                        server_header_policy(bundle.server_header.as_ref());
                }
                log_settings = bundle
                    .log_settings
                    .as_ref()
                    .map(|ls| Arc::new(Self::convert_log_settings(ls)));
                tunnels = Some(Arc::new(
                    bundle
                        .tunnels
                        .iter()
                        .map(Self::convert_tunnel_config)
                        .collect(),
                ));
                tunnel_settings =
                    bundle.tunnel_settings.as_ref().map(|s| TunnelSettings {
                        max_streams: s.max_streams,
                        idle_timeout_secs: s.idle_timeout_secs,
                        heartbeat_secs: s.heartbeat_secs,
                        session_token_ttl_secs: s.session_token_ttl_secs,
                    });
            }

            let mut site_rules =
                Self::convert_bundle(bundle, &top_level_groups);
            // Override domain from site-level field
            if !site.domain.is_empty() {
                site_rules.domain = Arc::from(site.domain.as_str());
            }
            site_rules.site_id = Arc::from(site.id.as_str());
            site_rules.alternate_domains = site
                .alternate_domains
                .iter()
                .map(|domain| Arc::from(domain.as_str()))
                .collect();
            site_rules.status = SiteStatus::from_proto(site.status);
            site_rules.downstream_timeout_secs =
                if site.downstream_timeout_secs == 0 {
                    default_downstream_timeout_secs()
                } else {
                    site.downstream_timeout_secs
                };
            site_rules.proxy_trust = ProxyTrustConfig {
                enabled: site.trust_proxy_headers,
                header: site.trusted_header.clone(),
                last_hop_only: site.trust_last_hop,
                trusted_ranges: site.trusted_proxy_ranges.clone(),
            };
            site_rules.forwarded_headers = match site.forwarded_headers {
                1 => Some(ForwardedHeadersMode::Append),
                2 => Some(ForwardedHeadersMode::Replace),
                3 => Some(ForwardedHeadersMode::Off),
                // Unspecified: the bundle predates the field; keep the
                // legacy env-controlled behaviour.
                _ => None,
            };

            // The domain index shares the site id Arc across all of the
            // site's domains instead of duplicating it per entry.
            let site_id_key: Arc<str> = Arc::clone(&site_rules.site_id);
            prepared_domain_index.insert(
                domain_index_key(&site_rules.domain),
                Arc::clone(&site_id_key),
            );
            for alt in &site_rules.alternate_domains {
                prepared_domain_index
                    .insert(domain_index_key(alt), Arc::clone(&site_id_key));
            }
            prepared_sites
                .insert(Arc::clone(&site_rules.site_id), Arc::new(site_rules));
        }

        self.inner.rcu(|current| {
            let mut updated = (**current).clone();
            updated.config_hash = config.config_hash.as_str().into();
            updated.updated_at = Utc::now();

            if let Some(registry) = &failover_registry {
                updated.failover_registry = Arc::clone(registry);
            }
            if let Some(default_fail_open) = global_fail_open {
                updated.global_fail_open = Some(default_fail_open);
            }
            if let Some(cache) = &global_cache {
                updated.global_cache = Some(Arc::clone(cache));
            }
            if config.server_header.is_some() || !config.sites.is_empty() {
                updated.server_header = server_header.clone();
            }
            if let Some(verify_cert) = origin_verify_cert {
                updated.origin_verify_cert = Some(verify_cert);
            }
            if let Some(limit) = client_max_body_size {
                updated.client_max_body_size = Some(limit);
            }
            updated.upstream_pq_mode = config.upstream_pq_mode.clone();
            if let Some(ls) = &log_settings {
                updated.log_settings = Some(Arc::clone(ls));
            }
            if let Some(tunnels) = &tunnels {
                updated.tunnels = Arc::clone(tunnels);
            }
            if let Some(settings) = tunnel_settings {
                updated.tunnel_settings = Some(settings);
            }

            // A full site config is authoritative: replace both maps with
            // the prepared generation. Sites the control plane no longer
            // lists (and their domain index entries) disappear here.
            updated.sites = prepared_sites.clone();
            updated.domain_index = prepared_domain_index.clone();

            Arc::new(updated)
        });

        info!(
            sites = self.inner.load().sites.len(),
            "Updated rule cache from full site config"
        );

        self.apply_cache_quotas();

        // Sites the control plane deleted lose every dynamic block — the
        // entries would otherwise linger until expiry and reload from disk.
        let current = self.inner.load();
        self.url_cc
            .retain(|id, _| current.sites.contains_key(id.as_str()));
        for (id, site) in &current.sites {
            self.sync_url_cc(id, site);
        }
        for id in previous.keys() {
            if !current.sites.contains_key(id.as_str()) {
                self.clear_site_blocks(id);
            }
        }
        drop(current);

        // Sites that left enforcing mode lose their WAF auto-blocks, the
        // same way as on a single-bundle update.
        for site in config.sites.iter().filter(|s| !s.id.is_empty()) {
            let current = self
                .inner
                .load()
                .sites
                .get(site.id.as_str())
                .and_then(|s| effective_auto_ban(s));
            self.reconcile_auto_ban(
                &site.id,
                previous.get(&site.id).copied().flatten(),
                current,
            );
        }

        if let Err(e) = self.persist_after_update() {
            warn!(error = %e, "Failed to persist rule cache to disk");
        }

        self.last_config_sync_at
            .store(Utc::now().timestamp(), Ordering::Relaxed);

        Ok(())
    }
}
