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

const CLIENT_SETS: usize = 16_384;
static NEXT_SCOPE: AtomicU64 = AtomicU64::new(1);
static CLIENTS: LazyLock<Box<[Mutex<[Client; 4]>]>> =
    LazyLock::new(|| (0..CLIENT_SETS).map(|_| Mutex::default()).collect());
static START: LazyLock<Instant> = LazyLock::new(Instant::now);

#[derive(Clone, Copy, Default)]
struct Client {
    scope: u64,
    source: u64,
    start: u64,
    burst_start: u64,
    last: u64,
    hits: u32,
    burst: u32,
}

// Four independent ways, matching the full (rule, source) pair. Churn can
// evict stale evidence, but cannot charge another visitor's quota.
fn visit(slots: &mut [Client; 4], scope: u64, source: u64, now: u64) -> Client {
    let index = slots
        .iter()
        .position(|c| c.scope == scope && c.source == source)
        .or_else(|| {
            slots
                .iter()
                .position(|c| c.scope == 0 || now.saturating_sub(c.last) >= 60)
        })
        .unwrap_or_else(|| (0..4).min_by_key(|i| slots[*i].last).unwrap_or(0));
    let c = &mut slots[index];
    if c.scope != scope || c.source != source {
        *c = Client {
            scope,
            source,
            start: now,
            burst_start: now,
            ..Default::default()
        };
    }
    if now.saturating_sub(c.start) >= 60 {
        c.start = now;
        c.hits = 0;
    }
    if now.saturating_sub(c.burst_start) >= 10 {
        c.burst_start = now;
        c.burst = 0;
    }
    c.last = now;
    c.hits = c.hits.saturating_add(1);
    c.burst = c.burst.saturating_add(1);
    *c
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
    Rate,
    Inflight,
    Adaptive,
}

impl Cause {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ip => "per-IP quota",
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
    pub guard: Option<InFlight>,
}

pub struct Route {
    pub rule: UrlCcRule,
    pub event_id: String,
    pub meter: Arc<Meter>,
    scope: u64,
    health: AdaptiveCcConfig,
    rate: Rate,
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

    pub fn admit(
        &self,
        mut ev: Evidence,
        document: bool,
        read: bool,
        cleared: bool,
        observe: bool,
    ) -> Admission {
        let now = START.elapsed().as_secs();
        let rule = &self.rule;
        let monitor = observe || rule.mode == "monitor";
        let client = ev
            .source
            .filter(|_| rule.ip_rpm != 0 || rule.min_rps != 0)
            .map(|source| {
                let idx = (source ^ self.scope.wrapping_mul(0x9e3779b9))
                    as usize
                    % CLIENT_SETS;
                let mut slots =
                    CLIENTS[idx].lock().unwrap_or_else(|e| e.into_inner());
                visit(&mut slots, self.scope, source, now)
            });
        // Scope-specific repetition. Activity on /images must never make
        // the first visit to /checkout look like a repeated request.
        ev.repeated = client.is_some_and(|c| c.burst >= 12);
        let level = self.meter.record(self.health, ev);
        let key = ev.source.unwrap_or(ev.route);
        let solved = rule.mode == "challenge" && cleared;
        let ip_exceeded = client
            .filter(|c| !solved && rule.ip_rpm > 0 && c.hits > rule.ip_rpm);
        // A request that already exceeded its IP budget cannot occupy
        // an in-flight slot. The monitor still tracks the real workload.
        let guard = if monitor || ip_exceeded.is_none() {
            self.meter.try_track(
                key,
                self.health.latency_ms,
                if monitor { 0 } else { rule.max_inflight },
            )
        } else {
            None
        };
        let hit = if let Some(c) = ip_exceeded {
            Some((
                Cause::Ip,
                60_u64.saturating_sub(now.saturating_sub(c.start)).max(1),
            ))
        } else if rule.max_inflight > 0
            && guard.as_ref().is_none_or(|g| g.active > rule.max_inflight)
        {
            Some((Cause::Inflight, 1))
        } else if !self.rate.allow(now, rule.max_rps) {
            Some((Cause::Rate, 1))
        } else if rule.min_rps > 0 && level >= 2 && !cleared {
            // At an explicitly protected URL, distributed failures may
            // warrant admission control even without a repeating source.
            let flags = self.meter.flags();
            let scan_or_auth =
                flags & (cc_signal::PATH_SCAN | cc_signal::AUTH_REJECTS) != 0
                    && flags & cc_signal::DISTRIBUTED != 0;
            let hot = level >= 3 && self.meter.hot(ev.route);
            let repeat = client
                .is_some_and(|c| c.burst >= if level >= 3 { 12 } else { 20 });
            (repeat
                || (read
                    && (hot || scan_or_auth)
                    && (document || self.meter.shed_read())))
            .then_some((Cause::Adaptive, 5))
        } else {
            None
        };
        let decision = hit.map(|(cause, retry_after)| {
            let counter = match cause {
                Cause::Ip => &self.ip_hits,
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
            Decision {
                cause,
                retry_after,
                challenge: rule.mode == "challenge" && document && !cleared,
                observe: monitor,
            }
        });
        let guard = guard.filter(|_| monitor || decision.is_none());
        Admission { decision, guard }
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
            .rules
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
            .map(|(index, route)| UrlCcStatus {
                rule_index: *index,
                revision: self.revision(),
                sample: Some(route.meter.snapshot(
                    route.health,
                    observe || route.rule.mode == "monitor",
                )),
                ip_hits: route.ip_hits.load(Relaxed),
                rate_hits: route.rate_hits.load(Relaxed),
                inflight_hits: route.inflight_hits.load(Relaxed),
                adaptive_hits: route.adaptive_hits.load(Relaxed),
                last_hit_at: route.last_hit_at.load(Relaxed) as i64,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str, method: &str, kind: &str) -> UrlCcRule {
        UrlCcRule {
            name: "sample".into(),
            enabled: true,
            method: method.into(),
            path: path.into(),
            match_type: kind.into(),
            mode: "throttle".into(),
            ip_rpm: 2,
            ..Default::default()
        }
    }
    fn config(rules: Vec<UrlCcRule>) -> UrlCcPolicy {
        UrlCcPolicy {
            rules,
            revision: 8,
            latency_ms: 500,
            error_percent: 15,
        }
    }
    fn visit_from(ip: u64) -> Evidence {
        Evidence {
            source: Some(ip),
            route: 42,
            ..Default::default()
        }
    }

    #[test]
    fn specific_scopes_win_without_matching_siblings() {
        let group = Policies::compile(
            &config(vec![
                rule("/api", "*", "prefix"),
                rule("/api/items", "*", "exact"),
                rule("/api/items", "*", "prefix"),
                rule("/api/items", "POST", "exact"),
                UrlCcRule {
                    enabled: false,
                    ..rule("/api/items/1", "GET", "exact")
                },
            ]),
            None,
        );
        assert_eq!(
            group.find("POST", "/api/items").unwrap().rule.method,
            "POST"
        );
        assert_eq!(
            group.find("GET", "/api/items").unwrap().rule.match_type,
            "exact"
        );
        assert_eq!(
            group.find("GET", "/api/items/1").unwrap().rule.path,
            "/api/items"
        );
        assert!(group.find("GET", "/api-other").is_none());
        assert_eq!(
            group.find("GET", "/api//items").unwrap().rule.match_type,
            "exact"
        );
        assert_eq!(group.find("GET", "/api").unwrap().rule.path, "/api");
    }

    #[test]
    fn counters_isolate_rules_visitors_and_sites_and_survive_unrelated_sync() {
        let mut cfg = config(vec![rule("/api", "*", "prefix")]);
        let first = Policies::compile(&cfg, None);
        let second = Policies::compile(&cfg, None);
        let r = first.find("POST", "/api/a").unwrap();
        for _ in 0..2 {
            assert!(r
                .admit(visit_from(1), false, false, false, false)
                .decision
                .is_none());
        }
        assert!(r
            .admit(visit_from(2), false, false, false, false)
            .decision
            .is_none());
        assert!(second
            .find("GET", "/api")
            .unwrap()
            .admit(visit_from(1), false, true, false, false)
            .decision
            .is_none());
        cfg.revision += 1;
        cfg.rules.insert(0, rule("/elsewhere", "GET", "exact"));
        let third = Policies::compile(&cfg, Some(&first));
        let hit = third.find("GET", "/api/b").unwrap().admit(
            visit_from(1),
            false,
            true,
            false,
            false,
        );
        assert!(hit.guard.is_none());
        assert_eq!(hit.decision.unwrap().cause, Cause::Ip);
        let status = third
            .snapshot(false)
            .into_iter()
            .find(|r| r.rule_index == 1)
            .unwrap();
        assert_eq!(status.revision, 9);
        assert_eq!(status.ip_hits, 1);
        assert_eq!(status.sample.unwrap().mitigated, 1);
        cfg.rules[1].ip_rpm = 1;
        let changed = Policies::compile(&cfg, Some(&third));
        assert!(changed
            .find("GET", "/api")
            .unwrap()
            .admit(visit_from(1), false, true, false, false)
            .decision
            .is_none());
    }

    #[test]
    fn observation_is_not_enforcement_and_api_writes_never_receive_js() {
        let mut r = rule("/x", "*", "exact");
        r.mode = "challenge".into();
        r.ip_rpm = 1;
        let group = Policies::compile(&config(vec![r]), None);
        let route = group.find("GET", "/x").unwrap();
        assert!(route
            .admit(visit_from(1), true, true, false, false)
            .decision
            .is_none());
        let seen = route.admit(visit_from(1), true, true, false, true);
        assert!(seen.guard.is_some());
        assert!(seen.decision.unwrap().observe);
        assert!(
            !route
                .admit(visit_from(1), false, false, false, false)
                .decision
                .unwrap()
                .challenge
        );
        assert!(
            route
                .admit(visit_from(1), true, true, false, false)
                .decision
                .unwrap()
                .challenge
        );
        assert!(route
            .admit(visit_from(1), true, true, true, false)
            .decision
            .is_none());
        let sample = group.snapshot(true)[0].sample.unwrap();
        assert_eq!((sample.observed, sample.mitigated), (1, 2));
    }

    #[test]
    fn inflight_release_and_aggregate_limits_apply_after_clearance() {
        let mut r = rule("/x", "*", "prefix");
        r.mode = "challenge".into();
        r.max_inflight = 1;
        let t = Policies::compile(&config(vec![r]), None);
        let route = t.find("GET", "/x").unwrap();
        let guard = route.admit(visit_from(1), true, true, false, false);
        assert!(guard.guard.is_some());
        let limit = route
            .admit(visit_from(2), true, true, true, false)
            .decision
            .unwrap();
        assert!(!limit.challenge);
        assert_eq!(limit.cause, Cause::Inflight);
        drop(guard);
        assert!(route
            .admit(visit_from(2), true, true, true, false)
            .guard
            .is_some());
    }

    #[test]
    fn fixed_table_and_time_windows_are_bounded() {
        let mut slots = [Client::default(); 4];
        for n in 1..=25 {
            assert_eq!(visit(&mut slots, 5, 1, 0).burst, n);
        }
        let next = visit(&mut slots, 5, 1, 11);
        assert_eq!((next.burst, next.hits), (1, 26));
        assert_eq!(visit(&mut slots, 5, 1, 60).hits, 1);
        for i in 2..10000 {
            assert_eq!(visit(&mut slots, 5, i, 60).hits, 1);
        }
        assert_eq!(visit(&mut slots, 6, 9999, 60).hits, 1);
    }

    #[test]
    fn multiple_workers_cannot_reserve_more_slots_than_configured() {
        let mut r = rule("/reports", "GET", "exact");
        r.ip_rpm = 0;
        r.max_inflight = 3;
        let p = Policies::compile(&config(vec![r]), None);
        let route = p.find("GET", "/reports").unwrap();
        let barrier = std::sync::Barrier::new(8);
        let total = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8)
                .map(|n| {
                    let b = &barrier;
                    s.spawn(move || {
                        let result = route.admit(
                            visit_from(n),
                            false,
                            true,
                            false,
                            false,
                        );
                        b.wait();
                        u32::from(result.guard.is_some())
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).sum::<u32>()
        });
        assert_eq!(total, 3);
        assert_eq!(p.snapshot(false)[0].inflight_hits, 5);
    }
    #[test]
    fn concurrent_workers_share_a_single_aggregate_budget() {
        let rate = Rate::default();
        let allowed = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| (0..100).filter(|_| rate.allow(10, 127)).count())
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .sum::<usize>()
        });
        assert_eq!(allowed, 127);
        assert!(!rate.allow(9, 127));
        assert!(rate.allow(11, 127));
    }

    #[test]
    fn stale_revisions_do_not_seed_reordered_url_baselines() {
        let mut r = rule("/home", "GET", "exact");
        r.min_rps = 1;
        let p = Policies::compile(&config(vec![r]), None);
        assert!(p.claim_bootstrap());
        assert!(!p.claim_bootstrap());
        let mut response = proto::CcBaselineReply {
            url_policy_revision: 7,
            urls: vec![proto::UrlCcBaseline {
                rule_index: 0,
                minutes: 6,
                rps: 12.0,
                latency_ms: 50.0,
            }],
            ..Default::default()
        };
        p.seed(&response);
        assert_eq!(p.snapshot(false)[0].sample.unwrap().healthy_windows, 0);
        response.url_policy_revision = 8;
        p.seed(&response);
        let sample = p.snapshot(false)[0].sample.unwrap();
        assert_eq!(sample.baseline_rps, 12.0);
        assert!(sample.seeded_from_logs);
    }
}
