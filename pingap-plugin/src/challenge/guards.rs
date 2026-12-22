//! Challenge issuance, verification budgets and pressure-based difficulty.

use super::*;
use pingwaf_agent::cache::DefenseSignal;

static LAST_PRESSURE_SWEEP: AtomicU64 = AtomicU64::new(0);

/// Challenge pages issued per host+IP per 60-second window when neither the
/// site nor the plugin states a limit.
pub(crate) const DEFAULT_ISSUE_LIMIT_PER_MIN: u32 = 120;

/// Solution submissions accepted per host+IP per 60-second window by default.
pub(crate) const DEFAULT_VERIFY_LIMIT_PER_MIN: u32 = 300;

/// Hard ceiling on tracked host+IP pressure entries. Reaching it only loses
/// the adaptive raise for new keys (they stay at the site's base difficulty),
/// never the challenge itself.
const PRESSURE_MAX_ENTRIES: usize = 8192;

/// The per-site guards the request path applies on top of the decision engine.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChallengeLimits {
    /// Base/max proof-of-work difficulty and the pressure signals feeding it.
    pub(crate) adaptive: AdaptiveDifficulty,
    /// Challenge pages issued per host+IP per minute.
    pub(crate) issue_limit: u32,
    /// Solution submissions accepted per host+IP per minute.
    pub(crate) verify_limit: u32,
}

impl ChallengeLimits {
    /// Guards for a caller that has only its own configuration: standalone
    /// mode, or a site whose challenge settings row is absent.
    pub(crate) fn standalone(
        base: u32,
        max: u32,
        issue_limit: u32,
        verify_limit: u32,
    ) -> Self {
        Self {
            adaptive: AdaptiveDifficulty::new(base, max),
            issue_limit,
            verify_limit,
        }
    }
}

/// Request rate the engine and the adaptive difficulty use for a site, with
/// the control plane's "0 means rate-based challenging is off" mapped onto the
/// sentinel the engine understands.
pub(super) fn effective_rate_threshold(cfg: &CacheChallengeConfig) -> u32 {
    if cfg.request_threshold == 0 {
        u32::MAX
    } else {
        cfg.request_threshold
    }
}

// ─────────────────────────────────────────────────────────────
// Process-wide guards shared by every challenge minting path
// ─────────────────────────────────────────────────────────────

/// Issuance budget shared by the CC gate in this module and the WAF plugin's
/// `Challenge` verdicts, keyed by host+IP. A page minted by either path costs
/// the same budget, so a rule challenge cannot be used to bypass the per-IP
/// limit the site configured.
pub(super) static ISSUE_LIMITER: LazyLock<FixedWindowLimiter> =
    LazyLock::new(|| {
        FixedWindowLimiter::new(LIMIT_WINDOW_SECS, DEFAULT_MAX_TRACKED_KEYS)
    });

/// Verification budget, keyed the same way.
pub(super) static VERIFY_LIMITER: LazyLock<FixedWindowLimiter> =
    LazyLock::new(|| {
        FixedWindowLimiter::new(LIMIT_WINDOW_SECS, DEFAULT_MAX_TRACKED_KEYS)
    });

/// Verification-failure pressure feeding adaptive difficulty, per host+IP.
pub(super) static DIFFICULTY_PRESSURE: LazyLock<
    DashMap<String, DifficultyState>,
> = LazyLock::new(DashMap::new);

/// Key for the per-site, per-address guards. Shared by the rate window, the
/// issuance budget and the difficulty pressure so one request's decision,
/// budget and difficulty all describe the same client.
pub(super) fn guard_key(host: &str, client_ip: &str) -> String {
    if host.is_empty() {
        client_ip.to_string()
    } else {
        format!("{host}:{client_ip}")
    }
}

/// Current verification-failure pressure for `key`.
fn pressure_state(key: &str) -> DifficultyState {
    DIFFICULTY_PRESSURE
        .get(key)
        .map(|state| *state)
        .unwrap_or_default()
}

/// Records the outcome of one verification attempt for `key`.
///
/// A success clears the record outright; a failure adds one (decayed) step,
/// bounded by the table ceiling. Reaching the ceiling only means new keys stay
/// at the base difficulty — the challenge itself still runs.
pub(super) fn note_verification(
    key: &str,
    adaptive: AdaptiveDifficulty,
    success: bool,
    now: i64,
) {
    if success {
        DIFFICULTY_PRESSURE.remove(key);
        return;
    }
    if !DIFFICULTY_PRESSURE.contains_key(key)
        && DIFFICULTY_PRESSURE.len() >= PRESSURE_MAX_ENTRIES
    {
        return;
    }
    let mut entry = DIFFICULTY_PRESSURE.entry(key.to_string()).or_default();
    *entry = adaptive.record_failure(*entry, now);
}

/// Drops pressure records whose failure steps have fully decayed, so the map
/// cannot accumulate one entry per address that ever failed once. Throttled
/// like the pending-challenge sweep: a full scan per request would be a CPU
/// amplifier under the flood this exists to survive.
fn sweep_pressure(now: i64) {
    if !sweep_due(&LAST_PRESSURE_SWEEP, now) {
        return;
    }
    let ttl =
        DIFFICULTY_DECAY_SECS.saturating_mul(i64::from(MAX_FAILURE_STEPS));
    DIFFICULTY_PRESSURE
        .retain(|_, state| now.saturating_sub(state.updated_at) < ttl);
}

/// The site's mint configuration from the agent cache: its guards and the rate
/// threshold request pressure is measured against.
///
/// Unlike the challenge plugin's `site_challenge` this does **not** require the
/// site's CC gate to be enabled: a WAF rule (or an IP/geo/rate-limit rule) may
/// answer with a challenge on a site whose passive CC gate is off, and that
/// page must still honour the site's difficulty and per-IP budget. `None` means
/// "no site configuration" (standalone, or no row), so the caller's own
/// configuration applies.
fn site_mint_config(host: &str) -> Option<(ChallengeLimits, u32)> {
    let agent = PingWafAgent::instance()?;
    let rules = agent.get_rules_for_domain(host)?;
    let cfg = rules.challenge_config.as_ref()?;
    Some((site_limits(cfg), effective_rate_threshold(cfg)))
}

/// Everything one challenge mint needs from the caller.
pub(crate) struct MintRequest<'a> {
    pub(crate) method: &'a str,
    /// Request id the page is built with (and the pending entry is keyed by).
    pub(crate) request_id: &'a str,
    /// Path (and query) the visitor is redirected to after solving.
    pub(crate) original_url: &'a str,
    /// Host the challenge is bound to; also the site id in the cookie.
    pub(crate) site_id: &'a str,
    pub(crate) client_ip: &'a str,
    pub(crate) user_agent: &'a str,
    /// Requests from this client in the current window when the caller tracks
    /// one; `0` means "not measured" and contributes no rate pressure.
    pub(crate) request_rate: u32,
    pub(crate) kind: ChallengeKind,
    /// Guards to use when the site carries no challenge configuration.
    pub(crate) fallback: ChallengeLimits,
    /// Rate threshold paired with `fallback` for request pressure.
    pub(crate) fallback_rate_threshold: u32,
}

/// What one guarded mint produced.
pub(crate) enum MintOutcome {
    /// Send this challenge page (503).
    Challenge(HttpResponse),
    /// The client is over its issuance budget: send this 429 page instead.
    RateLimited(HttpResponse),
}

impl MintOutcome {
    /// Whether the response is a challenge page (as opposed to a rate-limit
    /// refusal), which decides the `x-pingwaf-mitigated` value.
    pub(crate) fn is_challenge(&self) -> bool {
        matches!(self, Self::Challenge(_))
    }

    pub(crate) fn into_response(self) -> HttpResponse {
        match self {
            Self::Challenge(response) | Self::RateLimited(response) => response,
        }
    }
}

/// Mints a challenge page through the single guarded path every issuer uses
/// (this plugin's CC gate and the WAF plugin's rule/access/rate-limit
/// challenges).
///
/// It resolves the site's guards, charges the shared per-host+IP issuance
/// budget and derives the adaptive difficulty from the shared pressure, then
/// records the difficulty in the pending entry so verification checks exactly
/// what the page was told.
///
/// Budget semantics follow [`FixedWindowLimiter`]: `Deny` is the only outcome
/// that refuses the page. `Saturated` — the table is full of *other* clients —
/// still mints, without a budget entry, because locking every new visitor out
/// after an attacker fills the table would turn a burst guard into an outage.
pub(crate) fn mint_challenge(request: MintRequest<'_>) -> MintOutcome {
    let difficulty = match issue_difficulty(&request) {
        Ok(difficulty) => difficulty,
        Err(response) => return MintOutcome::RateLimited(response),
    };
    let response = build_challenge_response(
        request.request_id,
        request.original_url,
        request.site_id,
        request.client_ip,
        request.user_agent,
        difficulty,
        request.kind,
    );
    if response.status == StatusCode::TOO_MANY_REQUESTS {
        MintOutcome::RateLimited(response)
    } else if let Some(seconds) = crate::waf::challenge_signal(
        request.site_id,
        request.client_ip,
        request.request_id,
        request.original_url,
        request.method,
        DefenseSignal::Issued,
        503,
    ) {
        // This page was never delivered. Release its pending slot and bytes.
        if let Some(pending) = peek_pending(request.request_id) {
            consume_pending(request.request_id, &pending);
        }
        MintOutcome::RateLimited(rate_limit_page(
            request.request_id,
            "Too many unanswered challenges",
            seconds.into(),
        ))
    } else {
        MintOutcome::Challenge(response)
    }
}

/// The initial page and a change of address spend the destination's
/// issuance budget and use its adaptive pressure.
pub(super) fn issue_difficulty(
    request: &MintRequest<'_>,
) -> Result<u32, HttpResponse> {
    let (limits, rate_threshold) = site_mint_config(request.site_id)
        .unwrap_or((request.fallback, request.fallback_rate_threshold));
    let key = guard_key(request.site_id, request.client_ip);
    let now = now_secs();
    match ISSUE_LIMITER.allow(&key, limits.issue_limit, now) {
        LimitDecision::Deny => {
            warn!(
                request_id = %request.request_id,
                site = %request.site_id,
                "challenge issuance rate limit exceeded"
            );
            let duration = crate::waf::challenge_signal(
                request.site_id,
                request.client_ip,
                request.request_id,
                request.original_url,
                request.method,
                DefenseSignal::IssueLimited,
                429,
            );
            return Err(rate_limit_page(
                request.request_id,
                "too many challenges issued to this client; retry shortly",
                duration.map(u64::from).unwrap_or(LIMIT_WINDOW_SECS as u64),
            ));
        },
        LimitDecision::Saturated => {
            // Table full of other clients: mint without counting rather than
            // refuse a legitimate visitor. Logged at debug so a many-source
            // flood cannot turn this into a log amplifier.
            debug!(
                site = %request.site_id,
                "challenge issuance table saturated; issuing without a budget entry"
            );
        },
        LimitDecision::Allow => {},
    }

    sweep_pressure(now);
    Ok(limits.adaptive.difficulty(
        pressure_state(&key),
        now,
        request.request_rate,
        rate_threshold,
    ))
}

/// Resolves a site's guards from its cached challenge configuration.
///
/// A zero in the cache means "field absent": either the control plane predates
/// the setting or the snapshot was written before the column existed. Falling
/// back to the documented defaults keeps such a site on the historical
/// behaviour (difficulty 20) instead of issuing difficulty-0 challenges.
pub(super) fn site_limits(cfg: &CacheChallengeConfig) -> ChallengeLimits {
    let base = if cfg.base_difficulty == 0 {
        pingwaf_challenge::DEFAULT_BASE_DIFFICULTY
    } else {
        cfg.base_difficulty
    };
    let max = if cfg.max_difficulty == 0 {
        pingwaf_challenge::DEFAULT_MAX_DIFFICULTY
    } else {
        cfg.max_difficulty
    };
    ChallengeLimits {
        adaptive: AdaptiveDifficulty::new(base, max),
        issue_limit: if cfg.issue_limit_per_minute == 0 {
            DEFAULT_ISSUE_LIMIT_PER_MIN
        } else {
            cfg.issue_limit_per_minute
        },
        verify_limit: if cfg.verify_limit_per_minute == 0 {
            DEFAULT_VERIFY_LIMIT_PER_MIN
        } else {
            cfg.verify_limit_per_minute
        },
    }
}
