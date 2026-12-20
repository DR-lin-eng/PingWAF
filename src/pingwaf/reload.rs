//! Apply changes to a running edge and retry failed reloads.

use crate::certificates::try_update_certificates;
use crate::locations::try_init_locations;
use crate::plugin::try_init_plugins;
use crate::server_locations::try_init_server_locations;
use crate::upstreams::try_init_upstreams;
use pingap_config::PingapConfig;
use pingwaf_agent::cache::{CachedRules, RuleCache};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

use super::config::build_reload_config;
use super::config::certificates::merge_config_state;
use super::tunnel::apply_tunnel_policies;
use crate::pingwaf::LOG_TARGET;

// Hot-reload watcher: poll the rule cache config hash and re-init the
// ArcSwap providers when the control plane pushes new rules. The proxy
// reads these providers per request, so no restart is needed. The config
// manager itself is updated in place: on every reload the freshly
// converted config is merged with the previous document (preserving
// issued PEMs and ACME state such as challenge tokens and the account
// key) and set as current, so the ACME renewal task keeps working.
pub(super) fn spawn_reload_watcher(
    watcher_cache: Arc<RuleCache>,
    watcher_config_manager: Arc<pingap_config::ConfigManager>,
) {
    let mut tracker = ReloadTracker::new(reload_key(&watcher_cache));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(RELOAD_POLL_INTERVAL).await;
            let hash = reload_key(&watcher_cache);
            if !tracker.is_due(&hash, Instant::now()) {
                continue;
            }
            info!(target: LOG_TARGET,
                old = %tracker.applied,
                new = %hash,
                retry = tracker.failure.is_some(),
                "data plane: rule change detected, reloading"
            );
            // The tunnel registry decides which pools have an upstream at
            // all, so it is reconciled before the config is rebuilt: a
            // connector that just connected must be reflected in the build
            // this pass produces.
            apply_tunnel_policies(&watcher_cache.all_sites());
            let converted = build_reload_config(&watcher_cache);
            let errors = apply_reload(&watcher_config_manager, converted).await;
            if errors.is_empty() {
                tracker.succeeded(hash);
                watcher_cache.set_config_apply_error(None);
                continue;
            }
            // The hash is not adopted: the proxy now runs a mix of old and
            // new state, and adopting it would leave that in place until the
            // next unrelated push. The heartbeat reports the node degraded
            // with this detail until a retry goes through.
            let retry_in = tracker.failed(hash, Instant::now());
            let detail = errors.join("; ");
            error!(target: LOG_TARGET,
                error = %detail,
                retry_in_secs = retry_in.as_secs(),
                "data plane: reload did not apply in full, will retry"
            );
            watcher_cache.set_config_apply_error(Some(detail));
        }
    });
}

/// How often the hot-reload watcher looks at the rule cache.
const RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Longest wait between two attempts at a reload that keeps failing. A
/// failure that will not go away on its own (a certificate that does not
/// parse) then costs one reload every five minutes, not one every poll.
const RELOAD_RETRY_MAX: Duration = Duration::from_secs(300);

/// The key the hot-reload watcher compares.
///
/// The rule cache's hash alone is not enough once tunnels exist: a connector
/// connecting or dropping changes which pools have an upstream without
/// touching the cache, so the registry's generation is folded in.
fn reload_key(rule_cache: &RuleCache) -> Arc<str> {
    let hash = rule_cache.config_hash();
    match pingwaf_tunnel::installed_registry() {
        Some(registry) => Arc::from(format!(
            "{}#{}#{:016x}",
            hash,
            registry.generation(),
            tunnel_policy_fingerprint(&rule_cache.all_sites())
        )),
        None => hash,
    }
}

/// Fingerprint of the tunnel policy the edge holds.
///
/// The reload pass is the only place that reconciles the registry with the
/// cache, so a policy change that does not move the config hash (a credential
/// rotation, a disable, a new target list) must move the key too — otherwise a
/// revoked tunnel would keep its live session until some unrelated change
/// happened to trigger a reload, and the documented ≤5s convergence would be
/// a lie.
pub(super) fn tunnel_policy_fingerprint(cached: &CachedRules) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for tunnel in cached.tunnels.iter() {
        tunnel.tunnel_id.hash(&mut hasher);
        tunnel.enabled.hash(&mut hasher);
        tunnel.session_public_key.hash(&mut hasher);
        tunnel.targets.hash(&mut hasher);
    }
    if let Some(settings) = cached.tunnel_settings {
        (
            settings.max_streams,
            settings.idle_timeout_secs,
            settings.heartbeat_secs,
        )
            .hash(&mut hasher);
    }
    hasher.finish()
}

/// Decides when the hot-reload watcher applies the rule cache to the proxy.
///
/// A configuration counts as applied only once every reload step accepted
/// it. One that failed is attempted again with a growing delay, and a newer
/// one from the control plane is attempted at once.
struct ReloadTracker {
    /// Hash of the last configuration every reload step accepted.
    applied: Arc<str>,
    failure: Option<ReloadFailure>,
}

struct ReloadFailure {
    hash: Arc<str>,
    attempts: u32,
    retry_at: Instant,
}

impl ReloadTracker {
    fn new(applied: Arc<str>) -> Self {
        Self {
            applied,
            failure: None,
        }
    }

    /// Whether the cache at `hash` should be applied now. After a failure
    /// the proxy holds a partial reload, so even a cache that went back to
    /// the last applied hash has to be applied again.
    fn is_due(&self, hash: &str, now: Instant) -> bool {
        match &self.failure {
            None => *self.applied != *hash,
            Some(failure) => *failure.hash != *hash || now >= failure.retry_at,
        }
    }

    fn succeeded(&mut self, hash: Arc<str>) {
        self.applied = hash;
        self.failure = None;
    }

    /// Records a failed attempt and returns how long until the next one.
    fn failed(&mut self, hash: Arc<str>, now: Instant) -> Duration {
        let attempts = match &self.failure {
            Some(failure) if failure.hash == hash => {
                failure.attempts.saturating_add(1)
            },
            _ => 1,
        };
        let delay = reload_retry_delay(attempts);
        self.failure = Some(ReloadFailure {
            hash,
            attempts,
            retry_at: now + delay,
        });
        delay
    }
}

/// Delay before attempt `attempts + 1`: one poll interval, doubling up to
/// [`RELOAD_RETRY_MAX`].
fn reload_retry_delay(attempts: u32) -> Duration {
    let doublings = attempts.saturating_sub(1).min(16);
    RELOAD_POLL_INTERVAL
        .saturating_mul(1 << doublings)
        .min(RELOAD_RETRY_MAX)
}

/// Applies a converted configuration to the running proxy and returns what
/// went wrong, one entry per failed step; empty when all of it applied.
///
/// Every step is attempted even after an earlier one failed, as before: the
/// providers are independent, and a certificate that does not parse must not
/// keep a new upstream from loading.
async fn apply_reload(
    config_manager: &pingap_config::ConfigManager,
    converted: PingapConfig,
) -> Vec<String> {
    let mut errors = Vec::new();
    if converted.locations.is_empty() && converted.certificates.is_empty() {
        warn!(target: LOG_TARGET, "data plane: nothing left to serve, unloading every site");
    }
    let new_toml = match toml::to_string_pretty(&converted) {
        Ok(new_toml) => new_toml,
        Err(e) => {
            error!(target: LOG_TARGET,
                error = %e,
                "data plane: reload config serialization failed, keeping current"
            );
            return vec![format!("serialize config: {e}")];
        },
    };
    // Fetch-merge-save must be atomic with respect to ACME's own
    // read-modify-write: an issuance completing while the reload was
    // reading a PEM-less snapshot used to be clobbered by the reload
    // save, dropping the certificate from storage (and then from the
    // SNI table on the next provider rebuild).
    let config = match config_manager
        .update_raw(|prev_toml| merge_config_state(&new_toml, &prev_toml))
        .await
    {
        Ok(config) => config,
        Err(_) => {
            warn!(target: LOG_TARGET,
                "data plane: merged reload config failed, using freshly converted config"
            );
            errors.push("merge config failed".to_string());
            converted
        },
    };
    config_manager.set_current_config(config.clone());
    if let Err(e) = try_init_upstreams(
        &config.upstreams,
        config.basic.origin_verify_cert,
        None,
    ) {
        error!(target: LOG_TARGET, error = %e, "data plane: reload upstreams failed");
        errors.push(format!("upstreams: {e}"));
    }
    if let Err(e) = try_init_locations(&config.locations) {
        error!(target: LOG_TARGET, error = %e, "data plane: reload locations failed");
        errors.push(format!("locations: {e}"));
    }
    if let Err(e) =
        try_init_server_locations(&config.servers, &config.locations)
    {
        error!(target: LOG_TARGET, error = %e, "data plane: reload server locations failed");
        errors.push(format!("server locations: {e}"));
    }
    let (updated, cert_errors) = try_update_certificates(&config.certificates);
    if !updated.is_empty() {
        info!(target: LOG_TARGET,
            certs = updated.join(","),
            "data plane: certificates reloaded"
        );
    }
    if !cert_errors.is_empty() {
        error!(target: LOG_TARGET, error = cert_errors, "data plane: certificate reload errors");
        errors.push(format!("certificates: {cert_errors}"));
    }
    let (updated_plugins, plugin_errors) = try_init_plugins(&config.plugins);
    if !updated_plugins.is_empty() {
        info!(target: LOG_TARGET,
            plugins = updated_plugins.join(","),
            "data plane: plugins reloaded"
        );
    }
    if !plugin_errors.is_empty() {
        error!(target: LOG_TARGET, error = plugin_errors, "data plane: plugin reload errors");
        errors.push(format!("plugins: {plugin_errors}"));
    }
    errors
}

#[cfg(test)]
mod tests;
