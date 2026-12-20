//! Per-edge, per-site CC protection for traffic spread across unrelated
//! paths. Only actual upstream candidates enter the gate. Decisions are
//! made under one short per-site lock, with no I/O or rendering inside it.

mod budget;
mod history;
mod paths;
mod registry;
#[cfg(test)]
mod tests;
mod window;

use budget::Budget;
use history::History;
pub use paths::Path;
pub use pingwaf_proto::random_path::labels;
use pingwaf_proto::{random_path as flags, RandomPathConfig, RandomPathStatus};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use window::{Window, WINDOW};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Challenge,
    Rate,
    Concurrency,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Challenge => "browser verification",
            Self::Rate => "new-path origin rate",
            Self::Concurrency => "new-path origin concurrency",
        }
    }
}

pub struct Decision {
    pub reason: Reason,
    pub level: u32,
    pub signals: u32,
    pub observe: bool,
}

#[derive(Clone, Copy)]
pub struct Visit {
    pub path: Path,
    pub source: Option<u64>,
    pub document: bool,
    pub verified: bool,
    pub cache_miss: bool,
}

#[derive(Default)]
pub struct Admission {
    pub decision: Option<Decision>,
    pub origin: Option<Origin>,
}

#[derive(Default)]
struct State {
    epoch: u64,
    now: u64,
    streak: u32,
    quiet: u32,
    history: History,
    window: Window,
    budget: Budget,
    report: RandomPathStatus,
}

impl State {
    fn escalate(
        &mut self,
        level: u32,
        evidence: &window::Evidence,
        age_secs: u64,
    ) {
        self.report.level = self.report.level.max(level);
        self.report.last_level = self.report.level;
        self.window.record_pressure(evidence, &mut self.report);
        self.report.last_pressure_at = chrono::Utc::now()
            .timestamp()
            .saturating_sub(age_secs as i64);
    }

    fn rotate(&mut self, cfg: &RandomPathConfig, ms: u64) {
        self.now = self.now.max(ms);
        let epoch = self.now / (WINDOW * 1000);
        if epoch == self.epoch {
            return;
        }
        let elapsed = epoch - self.epoch;
        let evidence = self.window.assess(cfg, &self.history);
        self.window.report(&evidence, &mut self.report);
        if evidence.pressure {
            self.quiet = 0;
            self.streak = self.streak.saturating_add(1);
            let level = match self.streak {
                1 => 1,
                2 => 2,
                3 => 3,
                _ if evidence.severe => 4,
                _ => 3,
            };
            self.escalate(level, &evidence, (elapsed - 1) * WINDOW);
        } else {
            if self.report.level == 0 && evidence.healthy {
                self.history.train(
                    (self.epoch + 1) * WINDOW,
                    evidence.rps,
                    &self.window.success,
                );
            }
            self.relax(1);
        }
        self.window.reset();
        if elapsed > 1 {
            self.relax((elapsed - 1).min(12) as u32);
            let empty = self.window.assess(cfg, &self.history);
            self.window.report(&empty, &mut self.report);
        }
        if elapsed >= 6 {
            self.report.level = 0;
            self.streak = 0;
            self.quiet = 0;
        }
        self.epoch = epoch;
    }

    fn relax(&mut self, windows: u32) {
        self.streak = 0;
        self.quiet += windows;
        // Hysteresis ensures a momentary gap between two bursts does not
        // toggle the gate. Quiet traffic is never trained while defending.
        self.report.level = self.report.level.saturating_sub(self.quiet / 2);
        self.quiet %= 2;
    }
}

pub struct Guard {
    config: RandomPathConfig,
    revision: i64,
    observe: bool,
    start: Instant,
    enabled: AtomicBool,
    excluded: AtomicU64,
    state: Mutex<State>,
}

impl Guard {
    fn new(config: RandomPathConfig, revision: i64, observe: bool) -> Self {
        Self {
            config,
            revision,
            observe,
            start: Instant::now(),
            enabled: AtomicBool::new(true),
            excluded: AtomicU64::default(),
            state: Mutex::default(),
        }
    }

    pub fn classify(&self, path: &str) -> Option<Path> {
        if !self.enabled.load(Relaxed) {
            return None;
        }
        let result = paths::classify(path, &self.config.normal_paths);
        if result.is_none() {
            self.excluded.fetch_add(1, Relaxed);
        }
        result
    }

    fn ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn cache_hit(&self) {
        let mut s = self.lock();
        s.rotate(&self.config, self.ms());
        s.window.cache_hits += 1;
        s.report.cache_hits += 1;
    }

    pub fn admit(self: &Arc<Self>, visit: Visit) -> Admission {
        self.admit_at(visit, self.ms())
    }

    fn admit_at(self: &Arc<Self>, visit: Visit, ms: u64) -> Admission {
        if !self.enabled.load(Relaxed) {
            return Admission::default();
        }
        let cfg = &self.config;
        let mut s = self.lock();
        s.rotate(cfg, ms);
        let now = s.now;
        let fresh = !s.history.known(visit.path.key, now / 1000);
        let active = s.budget.active();
        s.window.attempt(
            visit.path,
            fresh,
            visit.source,
            visit.cache_miss,
            active,
        );
        s.report.attempts += 1;
        s.report.cache_misses += u64::from(visit.cache_miss);
        let mut reason = None;
        let mut reserved = false;
        if fresh {
            // A fast first burst can exhaust the origin before the second
            // interval completes. Escalate immediately only with independent
            // evidence of dispersion plus substantial demand or backlog.
            if s.report.level < 3
                && s.window.fresh >= u64::from(cfg.min_rps) * WINDOW
            {
                let ev = s.window.assess(cfg, &s.history);
                if ev.severe
                    && (ev.flags & flags::BACKLOG != 0
                        || (ev.flags
                            & (flags::RANDOM
                                | flags::DISTRIBUTED
                                | flags::MISS)
                            != 0
                            && ev.rps >= cfg.max_rps))
                {
                    s.escalate(3, &ev, 0);
                }
            }
            let level = s.report.level;
            if level >= 2
                && cfg.challenge_browsers
                && visit.document
                && !visit.verified
            {
                reason = Some(Reason::Challenge);
            } else {
                match s.budget.reserve(cfg, now, visit.verified, level) {
                    Ok(()) => reserved = true,
                    Err(why) => reason = Some(why),
                }
            }
        } else {
            s.report.known_requests += 1;
        }
        let decision = reason.map(|why| {
            if self.observe {
                s.report.observed += 1;
            } else if why == Reason::Challenge {
                s.report.challenged += 1;
            } else {
                s.report.throttled += 1;
            }
            Decision {
                reason: why,
                level: s.report.level,
                signals: s.report.last_signal_flags,
                observe: self.observe,
            }
        });
        let origin = if reason.is_none() || self.observe {
            s.report.admitted += 1;
            Some(Origin {
                guard: Arc::clone(self),
                reserved,
                verified: visit.verified,
                key: visit.path.key,
                epoch: s.epoch,
                started: Instant::now(),
                learn: reason.is_none() && s.report.level == 0,
            })
        } else {
            None
        };
        Admission { decision, origin }
    }

    /// The shared challenge issuer can return 429 instead of a page.
    pub fn issuance_limited(&self) {
        let mut s = self.lock();
        s.report.challenged = s.report.challenged.saturating_sub(1);
        s.report.throttled += 1;
    }

    fn snapshot_at(&self, ms: u64) -> RandomPathStatus {
        let mut s = self.lock();
        s.rotate(&self.config, ms);
        RandomPathStatus {
            revision: self.revision,
            observe: self.observe,
            inflight: s.budget.active(),
            known_paths: s.history.count(s.now / 1000),
            baseline_rps: s.history.baseline_rps,
            excluded: self.excluded.load(Relaxed),
            ..s.report
        }
    }
}

/// One guard spans retries for a logical request. Cancellation or connection
/// failure releases the reservation without manufacturing an origin result.
pub struct Origin {
    guard: Arc<Guard>,
    reserved: bool,
    verified: bool,
    key: u64,
    epoch: u64,
    started: Instant,
    learn: bool,
}

impl Origin {
    pub fn response(self, status: u16, latency_ms: Option<u64>) {
        let latency = latency_ms
            .unwrap_or_else(|| self.started.elapsed().as_millis() as u64);
        let now = self.guard.ms();
        self.complete(status, latency, now);
    }

    fn complete(mut self, status: u16, latency: u64, ms: u64) {
        let mut s = self.guard.lock();
        s.rotate(&self.guard.config, ms);
        if self.reserved {
            s.budget.release(self.verified);
            self.reserved = false;
        }
        let sec = s.now / 1000;
        let learn = self.learn && self.epoch == s.epoch && s.report.level == 0;
        s.window.result(
            self.key,
            status,
            latency >= u64::from(self.guard.config.latency_ms),
            sec,
            learn,
        );
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        if self.reserved {
            self.guard.lock().budget.release(self.verified);
        }
    }
}
