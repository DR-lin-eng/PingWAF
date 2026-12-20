//! Per-site URL guard. A rule is compiled once, shared by all host aliases
//! and workers and retained when unrelated configuration changes. Every
//! untrusted dimension has a fixed memory budget.
use super::adaptive::{Baseline, Evidence, InFlight, Meter};
use super::{proto, RuleCache};
use pingwaf_proto::{
    cc_signal, AdaptiveCcConfig, UrlCcPolicy, UrlCcRule, UrlCcStatus,
};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

mod clients;
mod errors;
pub use errors::Origin;
#[cfg(test)]
mod tests;
mod waiting_room;

use waiting_room::WaitingRoom;
static NEXT_SCOPE: AtomicU64 = AtomicU64::new(1);
static START: LazyLock<Instant> = LazyLock::new(Instant::now);

fn millis() -> u64 {
    START.elapsed().as_millis() as u64
}

#[derive(Default)]
struct Rate(AtomicU64);

impl Rate {
    // Atomic window + count. A delayed worker must never reopen a past
    // window, even when different CPU cores cross a second boundary.
    fn allow(&self, now: u64, limit: u32) -> bool {
        if limit == 0 {
            return true;
        }
        self.0
            .try_update(Relaxed, Relaxed, |word| {
                let tick = word >> 32;
                let count = if now > tick { 0 } else { word as u32 };
                (count < limit)
                    .then(|| (now.max(tick) << 32) | (count as u64 + 1))
            })
            .is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    Ip,
    Burst,
    Cooldown,
    Errors,
    Waiting,
    QueueFull,
    Rate,
    Inflight,
    Adaptive,
}

impl Cause {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ip => "per-IP quota",
            Self::Burst => "per-IP burst",
            Self::Errors => "repeated client errors",
            Self::Cooldown => "per-IP cooldown",
            Self::Waiting => "waiting room",
            Self::QueueFull => "waiting room full",
            Self::Rate => "URL request rate",
            Self::Inflight => "in-flight limit",
            Self::Adaptive => "adaptive URL pressure",
        }
    }
}

pub struct Decision {
    pub cause: Cause,
    pub retry_after: u64,
    pub challenge: bool,
    pub observe: bool,
}

pub struct Admission {
    pub decision: Option<Decision>,
    pub guard: Option<Origin>,
}

pub struct Route {
    pub rule: UrlCcRule,
    pub event_id: String,
    pub meter: Arc<Meter>,
    scope: u64,
    health: AdaptiveCcConfig,
    rate: Rate,
    room: Option<Arc<WaitingRoom>>,
    errors: Option<Arc<errors::Policy>>,
    error_hits: AtomicU64,
    burst_hits: AtomicU64,
    cooldown_hits: AtomicU64,
    waiting_hits: AtomicU64,
    queue_full_hits: AtomicU64,
    ip_hits: AtomicU64,
    rate_hits: AtomicU64,
    inflight_hits: AtomicU64,
    adaptive_hits: AtomicU64,
    last_hit_at: AtomicU64,
}

impl Route {
    fn new(rule: UrlCcRule, policy: &UrlCcPolicy) -> Self {
        Self {
            scope: NEXT_SCOPE.fetch_add(1, Relaxed),
            event_id: pingwaf_waf::url_cc_event_id(
                &rule.method,
                &rule.match_type,
                &rule.path,
            ),
            health: AdaptiveCcConfig {
                // URL rules have their own explicit observation mode.
                enforce_extra_signals: true,
                min_rps: if rule.min_rps == 0 {
                    u32::MAX
                } else {
                    rule.min_rps
                },
                latency_ms: policy.latency_ms.clamp(20, 60000),
                error_percent: policy.error_percent.clamp(1, 100),
            },
            room: WaitingRoom::new(&rule),
            errors: errors::Policy::build(&rule),
            error_hits: AtomicU64::default(),
            burst_hits: AtomicU64::new(0),
            cooldown_hits: AtomicU64::new(0),
            waiting_hits: AtomicU64::new(0),
            queue_full_hits: AtomicU64::new(0),
            rule,
            meter: Arc::new(Meter::new(Baseline::default())),
            rate: Rate::default(),
            ip_hits: AtomicU64::new(0),
            rate_hits: AtomicU64::new(0),
            inflight_hits: AtomicU64::new(0),
            adaptive_hits: AtomicU64::new(0),
            last_hit_at: AtomicU64::new(0),
        }
    }

    fn source_scope(&self, monitor: bool) -> u64 {
        self.scope | (u64::from(monitor && self.rule.has_admission()) << 63)
    }

    /// Basic auth runs before the normal CC gate. Check a live cooldown
    /// without spending a request token or reserving a waiting-room seat.
    pub fn basic_cooldown(&self, ip: u64, observe: bool) -> Option<u64> {
        let policy = self.errors.as_ref().filter(|p| p.basic_enabled())?;
        let monitor = observe || self.rule.mode == "monitor";
        let remaining =
            policy.remaining(self.source_scope(monitor), ip, millis())?;
        if !monitor {
            self.note(Cause::Errors, ip, false);
        }
        Some(remaining)
    }

    pub fn observe_basic_limit(&self, ip: u64) {
        self.note(Cause::Errors, ip, true);
    }

    pub fn basic_rejected(&self, ip: u64, observe: bool) {
        if let Some(policy) = self.errors.as_ref().filter(|p| p.basic_enabled())
        {
            let monitor = observe || self.rule.mode == "monitor";
            policy.rejected(self.source_scope(monitor), ip, millis());
        }
    }

    pub fn admit(
        &self,
        ev: Evidence,
        document: bool,
        read: bool,
        cleared: bool,
        observe: bool,
    ) -> Admission {
        self.admit_at(ev, document, read, cleared, observe, millis())
    }

    fn admit_at(
        &self,
        mut ev: Evidence,
        document: bool,
        read: bool,
        cleared: bool,
        observe: bool,
        now_ms: u64,
    ) -> Admission {
        let now = now_ms / 1000;
        let rule = &self.rule;
        let monitor = observe || rule.mode == "monitor";
        let solved = rule.mode == "challenge" && cleared;
        // Simulation and enforcement have distinct identities so an
        // observation-only cooldown cannot become a live refusal.
        let scope = self.source_scope(monitor);
        let burst = rule.ip_burst.filter(|b| b.valid() && !solved);
        let (client, burst_hit) = ev
            .source
            .filter(|_| {
                rule.ip_rpm != 0 || rule.min_rps != 0 || burst.is_some()
            })
            .map(|source| {
                let (c, hit) = clients::record(scope, source, now_ms, burst);
                (Some(c), hit)
            })
            .unwrap_or_default();
        ev.repeated = client.is_some_and(|c| c.burst >= 12);
        let level = self.meter.record(self.health, ev);
        let key = ev.source.unwrap_or(ev.route);
        let ip_hit = client
            .filter(|c| !solved && rule.ip_rpm > 0 && c.hits > rule.ip_rpm)
            .map(|c| {
                (
                    Cause::Ip,
                    60_u64.saturating_sub(now.saturating_sub(c.start)).max(1),
                )
            });

        // Source limits run before the waiting room. Only a visitor who can
        // enter the room should occupy aggregate QPS or an in-flight slot.
        let mut guard = None;
        let mut seat = None;
        let error_hit = self
            .errors
            .as_ref()
            .zip(ev.source)
            .and_then(|(policy, ip)| policy.remaining(scope, ip, now_ms))
            .map(|remaining| (Cause::Errors, remaining));
        let hit = error_hit.or(burst_hit).or(ip_hit).or_else(|| {
            let mut reserve = || {
                guard = self.meter.try_track(
                    key,
                    self.health.latency_ms,
                    if monitor { 0 } else { rule.max_inflight },
                );
                if rule.max_inflight > 0
                    && guard
                        .as_ref()
                        .is_none_or(|g| g.active > rule.max_inflight)
                {
                    return Some((Cause::Inflight, 1));
                }
                if !self.rate.allow(now, rule.max_rps) {
                    return Some((Cause::Rate, 1));
                }
                if rule.min_rps == 0 || level < 2 || cleared {
                    return None;
                }
                let flags = self.meter.flags();
                let scan_or_auth = flags
                    & (cc_signal::PATH_SCAN | cc_signal::AUTH_REJECTS)
                    != 0
                    && flags & cc_signal::DISTRIBUTED != 0;
                let hot = level >= 3 && self.meter.hot(ev.route);
                let repeat = client.is_some_and(|c| {
                    c.burst >= if level >= 3 { 12 } else { 20 }
                });
                (repeat
                    || (read
                        && (hot || scan_or_auth)
                        && (document || self.meter.shed_read())))
                .then_some((Cause::Adaptive, 5))
            };
            if let Some(room) = &self.room {
                match room.check(ev.source, now_ms, monitor, reserve) {
                    Ok(claim) => {
                        seat = Some(claim);
                        None
                    },
                    Err(hit) => Some(hit),
                }
            } else {
                reserve()
            }
        });
        if monitor && guard.is_none() {
            guard = Some(self.meter.track(key, self.health.latency_ms));
        }
        let decision = hit.map(|(cause, retry_after)| {
            self.note(cause, key, monitor);
            Decision {
                cause,
                retry_after,
                challenge: rule.mode == "challenge"
                    && document
                    && !cleared
                    && !matches!(
                        cause,
                        Cause::Waiting | Cause::QueueFull | Cause::Errors
                    ),
                observe: monitor,
            }
        });
        let guard =
            guard
                .filter(|_| monitor || decision.is_none())
                .map(|guard| {
                    Origin::new(
                        guard,
                        self.errors.as_ref(),
                        scope,
                        ev.source,
                        seat,
                    )
                });
        Admission { decision, guard }
    }

    fn note(&self, cause: Cause, key: u64, monitor: bool) {
        let counter = match cause {
            Cause::Errors => &self.error_hits,
            Cause::Ip => &self.ip_hits,
            Cause::Burst => &self.burst_hits,
            Cause::Cooldown => &self.cooldown_hits,
            Cause::Waiting => &self.waiting_hits,
            Cause::QueueFull => &self.queue_full_hits,
            Cause::Rate => &self.rate_hits,
            Cause::Inflight => &self.inflight_hits,
            Cause::Adaptive => &self.adaptive_hits,
        };
        counter.fetch_add(1, Relaxed);
        self.meter.limited(key);
        let second = chrono::Utc::now().timestamp().max(0) as u64;
        if second > self.last_hit_at.load(Relaxed) {
            self.last_hit_at.fetch_max(second, Relaxed);
        }
        if monitor {
            self.meter.observed();
        } else {
            self.meter.mitigated();
        }
    }
}

/// The original list index is retained for the matching policy revision.
pub struct Policies {
    policy: UrlCcPolicy,
    entries: Vec<(u32, Arc<Route>)>,
}

impl Policies {
    fn compile(policy: &UrlCcPolicy, old: Option<&Self>) -> Self {
        let mut entries: Vec<_> = policy
            .effective_rules()
            .iter()
            .take(pingwaf_proto::MAX_URL_CC_RULES)
            .enumerate()
            .filter(|(_, r)| {
                r.enabled
                    && r.path.starts_with('/')
                    && matches!(r.match_type.as_str(), "exact" | "prefix")
                    && matches!(
                        r.mode.as_str(),
                        "monitor" | "challenge" | "throttle"
                    )
            })
            .map(|(index, rule)| {
                let retained = old
                    .filter(|o| {
                        o.policy.latency_ms == policy.latency_ms
                            && o.policy.error_percent == policy.error_percent
                    })
                    .and_then(|o| {
                        o.entries.iter().find(|(_, r)| r.rule == *rule)
                    })
                    .map(|(_, r)| Arc::clone(r));
                (
                    index as u32,
                    retained.unwrap_or_else(|| {
                        Arc::new(Route::new(rule.clone(), policy))
                    }),
                )
            })
            .collect();
        entries.sort_by_key(|(_, r)| std::cmp::Reverse(r.rule.precedence()));
        Self {
            policy: policy.clone(),
            entries,
        }
    }

    pub fn revision(&self) -> i64 {
        self.policy.revision
    }

    pub fn find(&self, method: &str, path: &str) -> Option<&Route> {
        let path = pingwaf_waf::normalize::canonical_scope_path(path)?;
        self.entries.iter().find_map(|(_, route)| {
            let rule = &route.rule;
            if rule.method != "*" && rule.method != method {
                return None;
            }
            let matches = path.as_ref() == rule.path
                || (rule.match_type == "prefix"
                    && (rule.path == "/"
                        || path
                            .strip_prefix(rule.path.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))));
            matches.then_some(route.as_ref())
        })
    }

    pub(crate) fn claim_bootstrap(&self) -> bool {
        // One shared history query per site. Mark all cold scopes in this
        // pass, even when the first one already requested a bootstrap.
        let mut needed = false;
        for (_, route) in &self.entries {
            needed |= route.rule.min_rps > 0 && route.meter.claim_bootstrap();
        }
        needed
    }

    pub(crate) fn seed(&self, data: &proto::CcBaselineReply) {
        if self.revision() != data.url_policy_revision {
            return;
        }
        for reading in &data.urls {
            if let Some((_, route)) = self.entries.iter().find(|(idx, r)| {
                *idx == reading.rule_index && r.rule.min_rps > 0
            }) {
                route.meter.seed(&proto::CcBaselineReply {
                    rps: reading.rps,
                    latency_ms: reading.latency_ms,
                    minutes: reading.minutes,
                    ..Default::default()
                });
            }
        }
    }

    pub(super) fn snapshot(&self, observe: bool) -> Vec<UrlCcStatus> {
        self.entries
            .iter()
            .map(|(index, route)| {
                let observing = observe || route.rule.mode == "monitor";
                let (active_ips, waiting_ips, admitted_from_queue) = route
                    .room
                    .as_ref()
                    .map(|r| r.snapshot(millis(), observing))
                    .unwrap_or_default();
                UrlCcStatus {
                    error_hits: route.error_hits.load(Relaxed),
                    origin_errors: route
                        .errors
                        .as_ref()
                        .map_or(0, |p| p.origin.load(Relaxed)),
                    basic_auth_failures: route
                        .errors
                        .as_ref()
                        .map_or(0, |p| p.basic.load(Relaxed)),
                    error_cooldowns: route
                        .errors
                        .as_ref()
                        .map_or(0, |p| p.cooldowns.load(Relaxed)),
                    active_ips,
                    waiting_ips,
                    admitted_from_queue,
                    burst_hits: route.burst_hits.load(Relaxed),
                    cooldown_hits: route.cooldown_hits.load(Relaxed),
                    waiting_hits: route.waiting_hits.load(Relaxed),
                    queue_full_hits: route.queue_full_hits.load(Relaxed),
                    rule_index: *index,
                    revision: self.revision(),
                    sample: Some(route.meter.snapshot(route.health, observing)),
                    ip_hits: route.ip_hits.load(Relaxed),
                    rate_hits: route.rate_hits.load(Relaxed),
                    inflight_hits: route.inflight_hits.load(Relaxed),
                    adaptive_hits: route.adaptive_hits.load(Relaxed),
                    last_hit_at: route.last_hit_at.load(Relaxed) as i64,
                }
            })
            .collect()
    }
}

impl RuleCache {
    pub(super) fn sync_url_cc(&self, id: &str, site: &super::SiteRules) {
        match site
            .challenge_config
            .as_ref()
            .filter(|c| c.enabled)
            .and_then(|c| c.url_cc.as_ref())
        {
            Some(policy) => {
                self.url_policies(id, policy);
            },
            None => {
                self.url_cc.remove(id);
            },
        }
    }

    pub fn url_policies(
        &self,
        id: &str,
        policy: &proto::UrlCcPolicy,
    ) -> Arc<Policies> {
        let mut entry = self
            .url_cc
            .entry(id.to_owned())
            .or_insert_with(|| Arc::new(Policies::compile(policy, None)));
        if entry.policy != *policy {
            *entry = Arc::new(Policies::compile(policy, Some(entry.value())));
        }
        Arc::clone(entry.value())
    }
}
