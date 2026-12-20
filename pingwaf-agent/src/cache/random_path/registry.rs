//! The CC switch owns activation. Keep learned paths across unrelated rule
//! refreshes, never across a mode, policy, or global observation change.
use super::{Guard, RandomPathStatus};
use crate::cache::{RuleCache, SiteRules};
use pingwaf_proto::RandomPathConfig;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

fn settings(site: &SiteRules) -> Option<(&RandomPathConfig, i64, bool)> {
    if !site.challenge_config.as_ref()?.enabled {
        return None;
    }
    let policy = site.waf_config.as_ref()?.random_path_cc.as_ref()?;
    let cfg = policy.config.as_ref()?;
    (cfg.mode != "off" && policy.valid()).then_some((
        cfg,
        policy.revision,
        site.observation_mode || cfg.mode == "monitor",
    ))
}

impl RuleCache {
    pub(in crate::cache) fn sync_random_paths(&self, site: &SiteRules) {
        let id = site.site_id.as_ref();
        let Some((cfg, revision, observe)) = settings(site) else {
            if let Some((_, guard)) = self.random_paths.remove(id) {
                guard.enabled.store(false, Relaxed);
            }
            return;
        };
        let create = || Arc::new(Guard::new(cfg.clone(), revision, observe));
        let mut entry = self
            .random_paths
            .entry(id.to_owned())
            .or_insert_with(create);
        if entry.revision != revision
            || entry.config != *cfg
            || entry.observe != observe
        {
            entry.enabled.store(false, Relaxed);
            *entry = create();
        }
    }

    pub(in crate::cache) fn refresh_random_paths(&self) {
        let current = self.inner.load();
        self.random_paths.retain(|id, guard| {
            if current.sites.contains_key(id.as_str()) {
                return true;
            }
            guard.enabled.store(false, Relaxed);
            false
        });
        for site in current.sites.values() {
            self.sync_random_paths(site);
        }
    }

    /// The policy was validated when the bundle was compiled. Do not
    /// walk its templates a second time on the request path.
    pub fn random_path_for_request(
        &self,
        id: &str,
        revision: i64,
        observe: bool,
    ) -> Option<Arc<Guard>> {
        let value = self.random_paths.get(id)?;
        (value.revision == revision && (!observe || value.observe))
            .then(|| Arc::clone(&value))
    }

    pub fn random_path_guard(&self, site: &SiteRules) -> Option<Arc<Guard>> {
        let (cfg, revision, observe) = settings(site)?;
        let entry = self.random_paths.get(site.site_id.as_ref())?;
        (entry.revision == revision
            && entry.observe == observe
            && entry.config == *cfg)
            .then(|| Arc::clone(&entry))
    }

    pub(in crate::cache) fn random_path_status(
        &self,
        site: &SiteRules,
    ) -> Option<RandomPathStatus> {
        let guard = self.random_path_guard(site)?;
        Some(guard.snapshot_at(guard.ms()))
    }
}
