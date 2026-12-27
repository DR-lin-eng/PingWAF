//! Per-site decision engines, proxy trust and persistent cookie secrets.

use super::*;

/// Process-wide fallback signing secret for standalone deployments with
/// neither an agent (whose cache dir persists a generated secret) nor a
/// configured `cookie_secret`. Random per process: clearance cookies simply
/// do not survive a restart, whereas the historical `"change-me"` fallback
/// was public knowledge and let anyone forge valid clearances.
pub(crate) static FALLBACK_COOKIE_SECRET: LazyLock<String> =
    LazyLock::new(|| {
        warn!(
            "no challenge cookie_secret configured and no agent cache dir; \
             using a per-process random key (clearances will not survive a \
             restart) — configure `cookie_secret` to persist them"
        );
        uuid::Uuid::new_v4().simple().to_string()
    });

/// Last-resort secret for a cache directory that exists but cannot be
/// written. It must stay stable for the process: callers on both sides of the
/// clearance contract (WAF verification and challenge signing) resolve it
/// independently, and a fresh UUID per call would make every cookie invalid.
static UNPERSISTED_COOKIE_SECRET: OnceLock<String> = OnceLock::new();

/// A cached per-site decision engine plus the guard configuration and the
/// agent config fingerprint it was built from.
pub(super) struct CachedChallengeEngine {
    /// Config fingerprint the engine was built from. An `Arc` so the per
    /// request fingerprint check stays allocation-free.
    fingerprint: Arc<str>,
    engine: Option<Arc<ChallengeEngine>>,
    limits: ChallengeLimits,
    /// Unix seconds of the last cache hit; feeds the host-cache TTL sweep
    /// (`host_cache`) — wildcard-matched scanner hosts would otherwise cache
    /// a compiled engine forever.
    last_used: AtomicU64,
}

/// Builds the decision engine for one site's challenge configuration. Every
/// engine shares the plugin's clearance-cookie secret so a cookie earned on
/// one site validates everywhere the plugin runs.
fn build_site_engine(
    cfg: &CacheChallengeConfig,
    cookie_secret: &str,
    cookie_name: &str,
    base_difficulty: u32,
) -> ChallengeEngine {
    let default_level = match cfg.default_level {
        CacheChallengeLevel::None => ClearanceLevel::None,
        CacheChallengeLevel::NonInteractive => ClearanceLevel::NonInteractive,
        CacheChallengeLevel::Managed => ClearanceLevel::Managed,
        CacheChallengeLevel::Interactive => ClearanceLevel::Interactive,
    };
    let clearance_duration_secs = if cfg.clearance_duration_seconds == 0 {
        1800
    } else {
        i64::from(cfg.clearance_duration_seconds)
    };
    ChallengeEngine::new(ChallengeConfig {
        enabled: true,
        under_attack_mode: cfg.under_attack_mode,
        default_level,
        clearance_duration_secs,
        exempt_paths: cfg.exempt_paths.clone(),
        exempt_user_agents: Vec::new(),
        // A zero threshold from the control plane means rate-based
        // challenging is disabled; the engine would otherwise challenge
        // everything above zero requests.
        rate_threshold: effective_rate_threshold(cfg),
        browser_integrity_check: cfg.browser_integrity_check,
        tls_fingerprint_check: cfg.tls_fingerprint_check,
        cookie_secret: cookie_secret.to_string(),
        cookie_name: cookie_name.to_string(),
        // The engine's static difficulty is the site's base; the plugin issues
        // pages with the adaptive value and records it in the pending entry,
        // so verification never depends on this field.
        pow_difficulty: base_difficulty,
        submission_max_age_secs: 300,
    })
}

/// Resolves the clearance-cookie signing secret.
///
/// Standalone deployments take it from the plugin config. Under the PingWaf
/// agent the generated config carries no secret: one is generated on first
/// boot and persisted in the agent cache dir so clearance cookies survive
/// config reloads and process restarts.
pub(crate) fn resolve_cookie_secret(configured: &str) -> String {
    if !configured.is_empty() && configured != "change-me" {
        return configured.to_string();
    }
    let Some(agent) = PingWafAgent::instance() else {
        // Standalone: never fall back to a publicly-known key.
        return FALLBACK_COOKIE_SECRET.clone();
    };
    let dir = Path::new(&agent.config.cache_dir);
    let path = dir.join("challenge_cookie_secret");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let secret = uuid::Uuid::new_v4().simple().to_string();
    if std::fs::create_dir_all(dir).is_ok()
        && std::fs::write(&path, secret.as_bytes()).is_ok()
    {
        secret
    } else {
        // Keep the clearance system working even on a read-only cache dir;
        // cookies merely do not survive a restart. The value is process-wide
        // so the WAF and the challenge plugin agree on it.
        UNPERSISTED_COOKIE_SECRET
            .get_or_init(|| uuid::Uuid::new_v4().simple().to_string())
            .clone()
    }
}

/// Resolves the site-level proxy trust for `host` from the agent cache.
///
/// `None` when the site is not behind a trusted proxy, in which case the
/// default client-IP resolution applies.
pub(super) fn site_proxy_trust(host: &str) -> Option<ProxyTrust> {
    let agent = PingWafAgent::instance()?;
    let site_rules = agent.get_rules_for_domain(host)?;
    proxy_trust_for(&site_rules)
}

pub(super) fn proxy_trust_for(
    site_rules: &pingwaf_agent::cache::SiteRules,
) -> Option<ProxyTrust> {
    let trust = &site_rules.proxy_trust;
    trust.enabled.then(|| {
        ProxyTrust::new(
            trust.enabled,
            trust.effective_header(),
            trust.last_hop_only,
            &trust.trusted_ranges,
        )
    })
}

impl ChallengePlugin {
    /// Resolves the decision engine and guards for `host`: the per-site pair
    /// built from agent rules in control-plane mode, the statically
    /// configured pair in standalone mode. `None` means pass everything
    /// through.
    pub(super) fn site_challenge(
        &self,
        host: &str,
    ) -> Option<(Arc<ChallengeEngine>, ChallengeLimits)> {
        self.site_engine(host, false)
    }

    /// Verification of an independently issued Bot/WAF challenge still
    /// needs the site's integrity, TTL and attempt settings when CC is off.
    pub(super) fn site_engine(
        &self,
        host: &str,
        verifying: bool,
    ) -> Option<(Arc<ChallengeEngine>, ChallengeLimits)> {
        if PingWafAgent::instance().is_none() {
            return Some((Arc::clone(&self.engine), self.standalone_limits));
        }
        if host.is_empty() {
            return None;
        }
        let agent = PingWafAgent::instance()?;
        let now = crate::host_cache::unix_now();
        self.engine_sweep.prune(&self.site_engines, now, |cached| {
            cached.last_used.load(std::sync::atomic::Ordering::Relaxed)
        });
        let Some(site_rules) = agent.get_rules_for_domain(host) else {
            // The host no longer resolves in the cache (deleted or renamed
            // site): drop the compiled engine so the per-domain cache
            // cannot grow without bound across config churn.
            self.site_engines.remove(host);
            return None;
        };
        if !verifying && site_rules.observation_mode {
            return None;
        }
        let cfg = site_rules.challenge_config.as_ref().filter(|cfg| {
            cfg.enabled || (verifying && cfg.clearance_duration_seconds > 0)
        })?;

        let fingerprint = agent.config_hash();
        if let Some(cached) = self.site_engines.get(host)
            && cached.fingerprint == fingerprint
        {
            touch(&cached.last_used, now);
            return cached.engine.clone().map(|engine| (engine, cached.limits));
        }
        let limits = site_limits(cfg);
        let engine = Arc::new(build_site_engine(
            cfg,
            &self.cookie_secret,
            &self.cookie_name,
            limits.adaptive.base(),
        ));
        self.site_engines.insert(
            host.to_string(),
            CachedChallengeEngine {
                fingerprint,
                engine: Some(Arc::clone(&engine)),
                limits,
                last_used: AtomicU64::new(now),
            },
        );
        Some((engine, limits))
    }
}
