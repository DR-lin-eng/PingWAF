//! Per-site load and traffic history, shared by all workers and aliases.
//! A single worker rotates counters once every five seconds. No IP, URL or
//! request body is retained in the baseline. Only healthy windows train it.
use super::proto::{AdaptiveCcConfig, AdaptiveCcStatus};
use pingwaf_proto::cc_signal as signal;
pub use pingwaf_proto::cc_signal::labels;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const WINDOW: u64 = 5;
const WARM_WINDOWS: u32 = 6;

#[derive(Default)]
#[repr(align(64))]
struct Counters {
    requests: AtomicU64,
    suspicious: AtomicU64,
    responses: AtomicU64,
    errors: AtomicU64,
    millis: AtomicU64,
    missing: AtomicU64,
    denied: AtomicU64,
    upstream_limit: AtomicU64,
    slow: AtomicU64,
    queried: AtomicU64,
    limited: AtomicU64,
    // Merge per-worker sketches only at rotation. A collision can only
    // undercount diversity. No visitor IDs, queries or URLs are stored.
    sources: [AtomicU64; 4],
    paths: [AtomicU64; 4],
    queries: [AtomicU64; 4],
}

#[derive(Default)]
struct Sample {
    requests: u64,
    suspicious: u64,
    responses: u64,
    errors: u64,
    millis: u64,
    active: u32,
    hot: u64,
    missing: u64,
    denied: u64,
    upstream_limit: u64,
    slow: u64,
    queried: u64,
    limited: u64,
    sources: u32,
    paths: u32,
    queries: u32,
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub source: Option<u64>,
    pub route: u64,
    pub query: Option<u64>,
    pub repeated: bool,
}

fn mark(bitmap: &[AtomicU64; 4], hash: u64) {
    let word = &bitmap[((hash >> 6) & 3) as usize];
    let bit = 1u64 << (hash & 63);
    if word.load(Relaxed) & bit == 0 {
        word.fetch_or(bit, Relaxed);
    }
}

fn merge(bitmap: &[AtomicU64; 4], total: &mut [u64; 4]) {
    for (src, dest) in bitmap.iter().zip(total.iter_mut()) {
        *dest |= src.swap(0, Relaxed);
    }
}

fn occupied(words: [u64; 4]) -> u32 {
    words.into_iter().map(u64::count_ones).sum()
}

#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Baseline {
    rps: f64,
    latency: f64,
    windows: u32,
    #[serde(default)]
    from_logs: bool,
}

impl Baseline {
    pub(super) fn valid(self) -> bool {
        (1..=u32::MAX).contains(&self.windows)
            && (0.0..=1e9).contains(&self.rps)
            && (0.0..=60_000.0).contains(&self.latency)
    }
}

#[derive(Default)]
struct History {
    baseline: Baseline,
    pressure: u8,
    quiet: u8,
    last: AdaptiveCcStatus,
    relieved: u8,
}

fn percent(n: u64, total: u64) -> u32 {
    (n.saturating_mul(100) / total.max(1)).min(100) as u32
}

impl History {
    fn update(&mut self, cfg: AdaptiveCcConfig, s: Sample, seconds: u64) {
        let rps = s.requests as f64 / seconds.max(1) as f64;
        let latency = (s.millis / s.responses.max(1)).min(60_000) as u32;
        let errors = percent(s.errors, s.responses);
        let suspicious = percent(s.suspicious, s.requests);
        let normal = &mut self.baseline;
        let warm = normal.windows >= WARM_WINDOWS;
        let floor = f64::from(cfg.min_rps.max(1));
        let surge = rps >= floor && (!warm || rps >= normal.rps * 2.5);
        let pattern = suspicious >= 30 && s.suspicious >= 8;
        let slow = s.responses >= 5
            && latency >= cfg.latency_ms
            && (!warm || latency as f64 >= normal.latency * 1.5);
        let failed = s.responses >= 5 && errors >= cfg.error_percent;
        let queued = s.active >= 16
            && f64::from(s.active)
                >= (floor.max(normal.rps) * f64::from(cfg.latency_ms) / 1000.0)
                    .ceil();
        let slow_percent = percent(s.slow, s.responses);
        let missing_percent = percent(s.missing, s.responses);
        let auth_error_percent = percent(s.denied, s.responses);
        let upstream_throttle_percent = percent(s.upstream_limit, s.responses);
        let hot = percent(s.hot, s.requests);
        let tail = s.slow >= 5 && slow_percent >= 20;
        let limited = s.upstream_limit >= 5
            && upstream_throttle_percent >= cfg.error_percent;
        let original_impact = slow || failed || queued;
        let extra_impact = tail || limited;
        let impact =
            original_impact || (cfg.enforce_extra_signals && extra_impact);
        let diverse = |slots: u32| {
            slots >= 12 && u64::from(slots) * 2 >= s.requests.min(256)
        };
        let scan = s.missing >= 10 && missing_percent >= 60 && diverse(s.paths);
        let rejects = s.denied >= 10 && auth_error_percent >= 60;
        let churn = hot >= 50
            && percent(s.queried, s.requests) >= 75
            && diverse(s.queries);
        let spread = diverse(s.sources) && (hot >= 50 || scan || rejects);
        // A busy search page or a popular link can have high fan-out and
        // changing queries. Those signals never enforce on their own.
        let substantial = surge && (warm || rps >= 2.0 * floor);
        let original = rps >= floor
            && ((surge && pattern)
                || (original_impact && (pattern || substantial)));
        let additional = rps >= floor
            && (((original_impact || extra_impact)
                && (pattern || substantial || (churn && spread)))
                || ((scan || rejects) && (pattern || (substantial && spread))));
        // New signals cannot increase enforcement on existing policies.
        let stress = original || (cfg.enforce_extra_signals && additional);
        let mut flags = 0;
        for (matched, bit) in [
            (warm && surge, signal::SURGE),
            (pattern, signal::REPEATS),
            (
                spread && (surge || impact || extra_impact || scan || rejects),
                signal::DISTRIBUTED,
            ),
            (churn, signal::QUERY_CHURN),
            (scan, signal::PATH_SCAN),
            (rejects, signal::AUTH_REJECTS),
            (slow, signal::SLOW),
            (failed, signal::ERRORS),
            (queued, signal::QUEUED),
            (limited, signal::UPSTREAM_LIMIT),
            (tail, signal::SLOW_TAIL),
        ] {
            if matched {
                flags |= bit;
            }
        }
        let mut level = self.last.level;
        if !cfg.enforce_extra_signals && !self.last.extra_signals_observe {
            self.pressure = 0;
            self.relieved = 0;
            self.quiet = 0;
            level = 0;
        }
        if seconds >= WINDOW * 6 {
            // After a long idle period no request should inherit an old ban.
            self.pressure = 0;
            self.quiet = 0;
            level = 0;
            self.relieved = 0;
        } else if stress {
            self.quiet = 0;
            self.pressure = self.pressure.saturating_add(1);
            let next = if self.pressure >= 3 && impact {
                3
            } else if self.pressure >= 2 {
                2
            } else {
                1
            };
            level = level.max(next);
            // Throttling can leave too few responses to measure origin
            // health. Require positive evidence of relief before easing.
            self.relieved = if !impact && s.responses >= 5 {
                self.relieved.saturating_add(1)
            } else {
                0
            };
            if self.relieved >= 2 && level == 3 {
                level = 2;
            }
        } else {
            self.pressure = 0;
            self.quiet =
                self.quiet.saturating_add((seconds / WINDOW).max(1) as u8);
            if self.quiet >= 3 {
                level = level.saturating_sub(1);
                self.quiet = 0;
            }
        }
        // Bound how fast even an apparently healthy crowd can raise the
        // baseline. Never learn from our own throttles or active incidents.
        if level == 0
            && !stress
            && !impact
            && !pattern
            && !extra_impact
            && !scan
            && !rejects
            && s.limited == 0
            && s.requests > 0
            && seconds < WINDOW * 6
        {
            let alpha =
                1.0 / (normal.windows.saturating_add(1).min(120) as f64);
            let bounded = if warm {
                rps.min((normal.rps * 2.0).max(floor))
            } else {
                rps
            };
            normal.rps += alpha * (bounded - normal.rps);
            if s.responses > 0 {
                normal.latency += alpha * (latency as f64 - normal.latency);
            }
            normal.windows = normal.windows.saturating_add(1);
        }
        let pressure = (stress || additional) && seconds < WINDOW * 6;
        self.last = AdaptiveCcStatus {
            level,
            extra_signals_observe: !cfg.enforce_extra_signals,
            last_pressure_at: if pressure {
                chrono::Utc::now().timestamp()
            } else {
                self.last.last_pressure_at
            },
            // A successful intervention can leave too few origin samples
            // for the next window. Preserve the episode's evidence and peak.
            last_pressure_flags: match (pressure, self.last.level) {
                (true, 0) => flags,
                (true, _) => flags | self.last.last_pressure_flags,
                _ => self.last.last_pressure_flags,
            },
            last_pressure_level: match (pressure, self.last.level) {
                (true, 0) => level.max(1),
                (true, _) => level.max(self.last.last_pressure_level).max(1),
                _ => self.last.last_pressure_level,
            },
            requests_per_second: rps,
            baseline_rps: normal.rps,
            baseline_latency_ms: normal.latency.round() as u32,
            origin_latency_ms: latency,
            origin_error_percent: errors,
            hot_route_percent: hot,
            signal_flags: flags,
            slow_percent,
            missing_percent,
            auth_error_percent,
            upstream_throttle_percent,
            source_buckets: s.sources,
            query_buckets: s.queries,
            path_buckets: s.paths,
            origin_samples: s.responses.min(u32::MAX as u64) as u32,
            suspicious_percent: suspicious,
            active_requests: s.active,
            healthy_windows: normal.windows,
            seeded_from_logs: normal.from_logs,
            ..Default::default()
        };
    }
}

/// Small, constant-size state per enabled site. Stripes avoid a single hot
/// cache line across workers. Dropping a request also releases its gauge.
pub struct Meter {
    clock: Instant,
    rotated: AtomicU64,
    last_bootstrap: AtomicU64,
    level: AtomicU32,
    extra_enabled: AtomicBool,
    active: AtomicU32,
    mitigated: AtomicU64,
    observed: AtomicU64,
    flags: AtomicU32,
    stripes: [Counters; 16],
    // Bounded route heavy hitters. A slot only counts its own full hash,
    // and a collision can only lower the estimated concentration.
    routes: [Mutex<[(u64, u64); 8]>; 16],
    hot_route: AtomicU64,
    share: AtomicU32,
    admission: AtomicU64,
    history: Mutex<History>,
}

impl Meter {
    pub(super) fn new(baseline: Baseline) -> Self {
        Self {
            clock: Instant::now(),
            rotated: AtomicU64::default(),
            last_bootstrap: AtomicU64::new(0),
            level: AtomicU32::default(),
            extra_enabled: AtomicBool::default(),
            active: AtomicU32::default(),
            mitigated: AtomicU64::default(),
            observed: AtomicU64::default(),
            flags: AtomicU32::default(),
            stripes: Default::default(),
            routes: Default::default(),
            hot_route: AtomicU64::new(0),
            share: AtomicU32::new(0),
            admission: AtomicU64::new(0),
            history: Mutex::new(History {
                baseline,
                ..History::default()
            }),
        }
    }

    /// Request historical aggregates at most once per hour while cold.
    pub(crate) fn claim_bootstrap(&self) -> bool {
        if self.baseline().windows >= WARM_WINDOWS {
            return false;
        }
        let now = 1 + self.clock.elapsed().as_secs();
        let last = self.last_bootstrap.load(Relaxed);
        (last == 0 || now.saturating_sub(last) >= 3600)
            && self
                .last_bootstrap
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_ok()
    }

    pub(crate) fn seed(&self, data: &super::proto::CcBaselineReply) {
        let baseline = Baseline {
            rps: data.rps,
            latency: data.latency_ms,
            windows: data.minutes.saturating_mul(12).min(120),
            from_logs: true,
        };
        if data.minutes < 3 || !baseline.valid() || baseline.rps <= 0.0 {
            return;
        }
        let mut history =
            self.history.lock().unwrap_or_else(|e| e.into_inner());
        if history.baseline.windows < WARM_WINDOWS {
            history.baseline = baseline;
            history.last.seeded_from_logs = true;
            history.last.baseline_rps = baseline.rps;
            history.last.baseline_latency_ms = baseline.latency.round() as u32;
            history.last.healthy_windows = baseline.windows;
        }
    }

    fn rotate(&self, cfg: AdaptiveCcConfig) {
        self.rotate_at(cfg, self.clock.elapsed().as_secs());
    }

    fn rotate_at(&self, cfg: AdaptiveCcConfig, seconds: u64) {
        let last = self.rotated.load(Relaxed);
        if seconds.saturating_sub(last) < WINDOW {
            return;
        }
        let Ok(mut history) = self.history.try_lock() else {
            return;
        };
        if self
            .rotated
            .compare_exchange(last, seconds, Relaxed, Relaxed)
            .is_err()
        {
            return;
        }
        let mut sample = Sample {
            active: self.active.load(Relaxed),
            ..Default::default()
        };
        let (mut sources, mut paths, mut queries) = ([0; 4], [0; 4], [0; 4]);
        for stripe in &self.stripes {
            sample.requests += stripe.requests.swap(0, Relaxed);
            sample.suspicious += stripe.suspicious.swap(0, Relaxed);
            sample.responses += stripe.responses.swap(0, Relaxed);
            sample.errors += stripe.errors.swap(0, Relaxed);
            sample.millis += stripe.millis.swap(0, Relaxed);
            sample.missing += stripe.missing.swap(0, Relaxed);
            sample.denied += stripe.denied.swap(0, Relaxed);
            sample.upstream_limit += stripe.upstream_limit.swap(0, Relaxed);
            sample.slow += stripe.slow.swap(0, Relaxed);
            sample.queried += stripe.queried.swap(0, Relaxed);
            sample.limited += stripe.limited.swap(0, Relaxed);
            merge(&stripe.sources, &mut sources);
            merge(&stripe.paths, &mut paths);
            merge(&stripe.queries, &mut queries);
        }
        sample.sources = occupied(sources);
        sample.paths = occupied(paths);
        sample.queries = occupied(queries);
        // A bounded merge once per window keeps a single popular path
        // from serializing all visitors across CPU cores.
        let mut totals = std::collections::HashMap::new();
        let mut hot_route = 0;
        for stripe in &self.routes {
            let slots = std::mem::take(
                &mut *stripe.lock().unwrap_or_else(|e| e.into_inner()),
            );
            for (route, hits) in slots {
                if hits == 0 {
                    continue;
                }
                let count = totals.entry(route).or_insert(0u64);
                *count = count.saturating_add(hits);
                if *count > sample.hot {
                    sample.hot = *count;
                    hot_route = route;
                }
            }
        }
        let enough_hits = sample.hot >= 12;
        history.update(cfg, sample, seconds - last);
        // Level decays deliberately slowly. Do not move first-visit
        // throttling to the next quiet route merely because one visitor
        // generated 100% of an otherwise empty window.
        let admit_hot =
            enough_hits && history.pressure >= 3 && history.relieved == 0;
        self.share.store(0, Relaxed);
        self.hot_route.store(hot_route, Relaxed);
        if admit_hot {
            self.share.store(history.last.hot_route_percent, Relaxed);
        }
        self.flags.store(history.last.signal_flags, Relaxed);
        self.level.store(history.last.level, Relaxed);
        self.extra_enabled.store(cfg.enforce_extra_signals, Relaxed);
    }

    pub fn record(&self, cfg: AdaptiveCcConfig, evidence: Evidence) -> u32 {
        self.rotate(cfg);
        let key = evidence.source.unwrap_or(evidence.route);
        let route = evidence.route;
        let stripe = &self.stripes[key as usize % self.stripes.len()];
        stripe.requests.fetch_add(1, Relaxed);
        if let Some(ip) = evidence.source {
            mark(&stripe.sources, ip);
        }
        mark(&stripe.paths, route);
        if let Some(q) = evidence.query {
            stripe.queried.fetch_add(1, Relaxed);
            mark(&stripe.queries, q);
        }
        if evidence.repeated {
            stripe.suspicious.fetch_add(1, Relaxed);
        }
        let mut routes = self.routes[key as usize % self.routes.len()]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = &mut routes[route as usize % 8];
        if slot.1 == 0 || slot.0 == route {
            *slot = (route, slot.1.saturating_add(1));
        } else {
            slot.1 -= 1;
        }
        // A downgrade takes effect before the next window rotation.
        if !cfg.enforce_extra_signals && self.extra_enabled.load(Relaxed) {
            0
        } else {
            self.level.load(Relaxed)
        }
    }

    /// Only an overloaded edge may shed a share of first-time, idempotent
    /// requests to a single concentrated route. Other paths keep serving.
    pub fn hot(&self, route: u64) -> bool {
        self.share.load(Relaxed) >= 65 && self.hot_route.load(Relaxed) == route
    }

    pub fn shed_read(&self) -> bool {
        self.admission.fetch_add(1, Relaxed).is_multiple_of(2)
    }

    pub fn flags(&self) -> u32 {
        self.flags.load(Relaxed)
    }

    pub(super) fn limited(&self, key: u64) {
        self.stripes[key as usize % self.stripes.len()]
            .limited
            .fetch_add(1, Relaxed);
    }

    pub fn track(self: &Arc<Self>, key: u64, latency_ms: u32) -> InFlight {
        let active = self.active.fetch_add(1, Relaxed) + 1;
        self.guard(key, latency_ms, active)
    }

    pub(super) fn try_track(
        self: &Arc<Self>,
        key: u64,
        latency_ms: u32,
        limit: u32,
    ) -> Option<InFlight> {
        if limit == 0 {
            return Some(self.track(key, latency_ms));
        }
        let prev = self
            .active
            .try_update(Relaxed, Relaxed, |n| (n < limit).then(|| n + 1))
            .ok()?;
        Some(self.guard(key, latency_ms, prev + 1))
    }

    fn guard(
        self: &Arc<Self>,
        key: u64,
        latency_ms: u32,
        active: u32,
    ) -> InFlight {
        InFlight {
            meter: Arc::clone(self),
            stripe: key as usize % self.stripes.len(),
            started: Instant::now(),
            latency_ms,
            active,
        }
    }

    pub fn observed(&self) {
        self.observed.fetch_add(1, Relaxed);
    }

    pub fn mitigated(&self) {
        self.mitigated.fetch_add(1, Relaxed);
    }

    pub(super) fn snapshot(
        &self,
        cfg: AdaptiveCcConfig,
        observe: bool,
    ) -> AdaptiveCcStatus {
        self.rotate(cfg);
        let mut status =
            self.history.lock().unwrap_or_else(|e| e.into_inner()).last;
        status.observe = observe;
        status.extra_signals_observe = !cfg.enforce_extra_signals;
        status.mitigated = self.mitigated.load(Relaxed);
        status.observed = self.observed.load(Relaxed);
        status
    }

    pub(super) fn baseline(&self) -> Baseline {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .baseline
    }
}

pub struct InFlight {
    meter: Arc<Meter>,
    stripe: usize,
    started: Instant,
    latency_ms: u32,
    pub(super) active: u32,
}

impl InFlight {
    /// Only real upstream headers contribute latency/error samples. Neither
    /// cache hits nor locally issued challenges are origin failures.
    pub fn response(&self, status: u16, latency_ms: Option<u64>) {
        let stripe = &self.meter.stripes[self.stripe];
        let ms = latency_ms
            .unwrap_or_else(|| self.started.elapsed().as_millis() as u64);
        stripe.responses.fetch_add(1, Relaxed);
        stripe.millis.fetch_add(ms.min(60_000), Relaxed);
        if ms >= u64::from(self.latency_ms) {
            stripe.slow.fetch_add(1, Relaxed);
        }
        let counter = match status {
            401 | 403 => &stripe.denied,
            404 | 405 => &stripe.missing,
            429 => &stripe.upstream_limit,
            500.. => &stripe.errors,
            _ => return,
        };
        counter.fetch_add(1, Relaxed);
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.meter.active.fetch_sub(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(requests: u64, errors: u64, suspicious: u64) -> Sample {
        Sample {
            requests,
            responses: requests,
            suspicious,
            errors,
            millis: requests * 42,
            active: 1,
            hot: 0,
            ..Default::default()
        }
    }

    fn config() -> AdaptiveCcConfig {
        AdaptiveCcConfig {
            min_rps: 20,
            enforce_extra_signals: true,
            latency_ms: 800,
            error_percent: 15,
        }
    }

    #[test]
    fn learns_healthy_history_freezes_under_pressure_and_recovers() {
        let mut history = History::default();
        for _ in 0..12 {
            history.update(config(), sample(50, 0, 0), WINDOW);
        }
        assert_eq!(history.baseline.rps, 10.0);
        for expected in [1, 2, 3, 3] {
            history.update(config(), sample(600, 100, 0), WINDOW);
            assert_eq!(history.last.level, expected);
            assert_eq!(history.baseline.rps, 10.0);
        }
        for _ in 0..9 {
            history.update(config(), sample(50, 0, 0), WINDOW);
        }
        assert_eq!(history.last.level, 0);
    }

    #[test]
    fn healthy_crowd_outage_and_isolated_spikes_do_not_enforce() {
        let mut history = History::default();
        for _ in 0..10 {
            history.update(config(), sample(100, 0, 0), WINDOW);
        }
        for _ in 0..5 {
            history.update(config(), sample(1000, 0, 0), WINDOW);
            history.update(config(), sample(50, 40, 0), WINDOW);
            assert_eq!(history.last.level, 0);
        }
        history.update(config(), sample(1000, 500, 500), WINDOW);
        assert_eq!(history.last.level, 1);
        history.update(config(), Sample::default(), 60);
        assert_eq!(history.last.level, 0);
    }

    #[test]
    fn distributed_overload_targets_only_concentrated_route() {
        let meter = Arc::new(Meter::new(Baseline {
            rps: 10.0,
            latency: 42.0,
            windows: 20,
            from_logs: false,
        }));
        for window in 1..=3 {
            for client in 0..200 {
                let route = if client < 160 { 7 } else { 5 };
                meter.record(
                    config(),
                    Evidence {
                        source: Some(client),
                        route,
                        ..Default::default()
                    },
                );
                meter.track(client, 800).response(503, Some(15));
            }
            meter.rotate_at(config(), window * 5);
        }
        let report = meter.snapshot(config(), false);
        assert_eq!(report.level, 3);
        assert_eq!(report.hot_route_percent, 80);
        assert_eq!(report.suspicious_percent, 0);
        assert!(meter.hot(7));
        assert!(!meter.hot(5));
        assert_eq!((0..10).filter(|_| meter.shed_read()).count(), 5);
        // Recovery leaves the deployment at level 3 for a short time,
        // but five low-rate successful reads must never move the limit.
        for user in 0..5 {
            meter.record(
                config(),
                Evidence {
                    source: Some(user),
                    route: 9,
                    ..Default::default()
                },
            );
            meter.track(user, 800).response(200, Some(1));
        }
        meter.rotate_at(config(), 20);
        assert_eq!(meter.snapshot(config(), false).level, 3);
        assert_eq!(meter.snapshot(config(), false).hot_route_percent, 100);
        assert!(!meter.hot(9));
        assert!(!meter.hot(7));
        meter.rotate_at(config(), 60);
        assert_eq!(meter.snapshot(config(), false).level, 0);
    }

    #[test]
    fn a_healthy_distributed_search_or_an_outage_alone_never_enforces() {
        let mut h = History::default();
        for _ in 0..10 {
            h.update(config(), sample(50, 0, 0), WINDOW);
        }
        for _ in 0..6 {
            let mut search = sample(300, 0, 0);
            search.hot = 300;
            search.queries = 190;
            search.queried = 300;
            search.sources = 182;
            h.update(config(), search, WINDOW);
            assert_ne!(h.last.signal_flags & signal::QUERY_CHURN, 0);
            assert_eq!(h.last.level, 0);
        }
        for _ in 0..4 {
            let mut outage = sample(20, 20, 0);
            outage.slow = 20;
            h.update(config(), outage, WINDOW);
            assert_eq!(h.last.level, 0);
            assert_eq!(h.last.last_pressure_at, 0);
        }
    }

    #[test]
    fn distinct_paths_and_rejection_codes_expose_probing_without_raw_strings() {
        let meter = Arc::new(Meter::new(Baseline::default()));
        for window in 1..=2 {
            for n in 0..220 {
                meter.record(
                    config(),
                    Evidence {
                        source: Some(n),
                        route: n,
                        query: None,
                        repeated: false,
                    },
                );
                meter.track(n, 800).response(404, Some(10));
            }
            meter.rotate_at(config(), window * WINDOW);
        }
        let report = meter.snapshot(config(), true);
        assert_eq!(report.level, 2);
        assert_eq!(report.missing_percent, 100);
        assert_eq!(report.path_buckets, 220);
        assert_eq!(report.source_buckets, 220);
        assert_ne!(report.signal_flags & signal::PATH_SCAN, 0);
        assert_ne!(report.signal_flags & signal::DISTRIBUTED, 0);
        assert!(report.last_pressure_at > 0);
        meter.rotate_at(config(), 60);
        let quiet = meter.snapshot(config(), true);
        assert_eq!(
            (quiet.level, quiet.path_buckets, quiet.signal_flags),
            (0, 0, 0)
        );
        assert_eq!(quiet.last_pressure_flags, report.signal_flags);
        assert_eq!(quiet.last_pressure_level, 2);
    }

    #[test]
    fn upstream_backpressure_tail_latency_and_auth_failures_are_distinct() {
        let mut h = History::default();
        for _ in 0..6 {
            h.update(config(), sample(50, 0, 0), WINDOW);
        }
        for _ in 0..2 {
            let mut auth = sample(300, 0, 0);
            auth.sources = 212;
            auth.hot = 300;
            auth.denied = 280;
            h.update(config(), auth, WINDOW);
        }
        assert_eq!(h.last.level, 2);
        assert_ne!(h.last.signal_flags & signal::AUTH_REJECTS, 0);
        assert_eq!(h.last.origin_error_percent, 0);
        let mut pressure = sample(300, 0, 0);
        pressure.queried = 300;
        pressure.hot = 290;
        pressure.queries = 200;
        pressure.sources = 220;
        pressure.slow = 60;
        pressure.millis = 300 * 200;
        pressure.upstream_limit = 90;
        h.update(config(), pressure, WINDOW);
        assert_eq!(h.last.level, 3);
        let flags = h.last.signal_flags;
        assert_eq!(flags & signal::SLOW, 0);
        assert_ne!(flags & signal::SLOW_TAIL, 0);
        assert_ne!(flags & signal::UPSTREAM_LIMIT, 0);
        assert_ne!(flags & signal::QUERY_CHURN, 0);
        assert_eq!(h.last.upstream_throttle_percent, 30);
        assert_eq!(h.baseline.windows, 6);
    }

    #[test]
    fn only_valid_historical_data_can_warm_a_cold_edge() {
        let meter = Meter::new(Baseline::default());
        assert!(meter.claim_bootstrap());
        assert!(!meter.claim_bootstrap());
        let mut data = super::super::proto::CcBaselineReply {
            rps: 42.0,
            latency_ms: 60.0,
            minutes: 2,
            ..Default::default()
        };
        meter.seed(&data);
        assert_eq!(meter.baseline().windows, 0);
        data.minutes = 10;
        meter.seed(&data);
        data.rps = 1_000_000.0;
        meter.seed(&data);
        assert_eq!(meter.baseline().rps, 42.0);
        assert!(meter.snapshot(config(), true).seeded_from_logs);
    }

    #[test]
    fn legacy_site_observes_new_signals_until_explicitly_enabled() {
        let cfg: AdaptiveCcConfig = serde_json::from_str(
            r#"{"min_rps":20,"latency_ms":800,"error_percent":15}"#,
        )
        .unwrap();
        assert!(!cfg.enforce_extra_signals);
        let mut history = History::default();
        let overloaded = || Sample {
            sources: 180,
            upstream_limit: 100,
            hot: 300,
            ..sample(300, 0, 0)
        };
        for _ in 0..4 {
            history.update(cfg, overloaded(), WINDOW);
        }
        assert_eq!(history.last.level, 0);
        assert!(history.last.extra_signals_observe);
        assert_ne!(
            history.last.last_pressure_flags & signal::UPSTREAM_LIMIT,
            0
        );
        assert_eq!(history.last.last_pressure_level, 1);
        for _ in 0..3 {
            history.update(config(), overloaded(), WINDOW);
        }
        assert_eq!(history.last.level, 3);
        history.update(cfg, overloaded(), WINDOW);
        assert_eq!(history.last.level, 0);
        for _ in 0..3 {
            history.update(cfg, sample(300, 100, 0), WINDOW);
        }
        assert_eq!(history.last.level, 3, "existing 5xx policy still acts");
    }

    #[test]
    fn hard_limited_samples_do_not_train_the_baseline() {
        let meter = Arc::new(Meter::new(Baseline::default()));
        for client in 1..50 {
            meter.record(
                config(),
                Evidence {
                    source: Some(client),
                    route: 3,
                    ..Default::default()
                },
            );
            meter.limited(client);
        }
        meter.rotate_at(config(), 5);
        assert_eq!(meter.snapshot(config(), false).healthy_windows, 0);
        let guard = meter.try_track(11, 800, 1).unwrap();
        assert!(meter.try_track(13, 800, 1).is_none());
        assert_eq!(meter.active.load(Relaxed), 1);
        drop(guard);
        assert!(meter.try_track(13, 800, 1).is_some());
    }

    #[test]
    fn cold_repetition_latency_queue_and_cleanup() {
        let mut h = History::default();
        for _ in 0..3 {
            h.update(config(), sample(150, 0, 140), WINDOW);
        }
        assert_eq!(h.last.level, 2);
        let mut slow = sample(150, 0, 130);
        slow.millis = 150 * 1000;
        h.update(config(), slow, WINDOW);
        assert_eq!(h.last.level, 3);
        let meter = Arc::new(Meter::new(Baseline::default()));
        let guard = meter.track(0, 800);
        assert_eq!(meter.active.load(Relaxed), 1);
        drop(guard);
        assert_eq!(meter.active.load(Relaxed), 0);
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Snapshot {
    version: u8,
    saved: i64,
    entries: std::collections::BTreeMap<String, Baseline>,
}

const FILE: &str = "adaptive-history.json";
const MAX_BYTES: usize = 4 * 1024 * 1024;

impl super::RuleCache {
    /// Called during policy compilation, never per request. Aliases share
    /// one history even when the agent refreshes an unrelated rule.
    pub fn adaptive_meter(&self, id: &str) -> Arc<Meter> {
        if let Some(existing) = self.adaptive.get(id) {
            return existing.clone();
        }
        self.adaptive
            .entry(id.to_owned())
            .or_insert_with(|| Arc::new(Meter::new(Baseline::default())))
            .clone()
    }

    fn persist_baselines(&self) -> anyhow::Result<()> {
        let _guard =
            self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let entries = self
            .adaptive
            .iter()
            .filter_map(|entry| {
                let baseline = entry.baseline();
                baseline.valid().then(|| (entry.key().clone(), baseline))
            })
            .collect();
        let data = Snapshot {
            version: 1,
            saved: chrono::Utc::now().timestamp(),
            entries,
        };
        let mut bytes = serde_json::to_vec(&data)?;
        if bytes.len() + 4 > MAX_BYTES {
            anyhow::bail!("adaptive history exceeds size budget");
        }
        bytes.extend_from_slice(&crc32fast::hash(&bytes).to_le_bytes());
        super::write_atomic(&self.cache_dir.join(FILE), &bytes)
    }

    pub(crate) fn save_baselines(&self) {
        if self.adaptive.is_empty() && !self.cache_dir.join(FILE).exists() {
            return;
        }
        if let Err(error) = self.persist_baselines() {
            tracing::warn!(%error, "could not save CC history");
        }
    }

    pub(super) fn load_baselines(&self) {
        let path = self.cache_dir.join(FILE);
        if !std::fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_BYTES as u64)
        {
            return;
        }
        let Ok(data) = std::fs::read(&path) else {
            return;
        };
        let Some((bytes, checksum)) =
            data.split_at_checked(data.len().saturating_sub(4))
        else {
            return;
        };
        if crc32fast::hash(bytes).to_le_bytes() != checksum {
            return;
        }
        let Ok(snapshot) = serde_json::from_slice::<Snapshot>(bytes) else {
            return;
        };
        if snapshot.version != 1
            || !(0..=86400).contains(
                &chrono::Utc::now()
                    .timestamp()
                    .saturating_sub(snapshot.saved),
            )
        {
            return;
        }
        let rules = self.inner.load();
        for (id, baseline) in snapshot.entries {
            if baseline.valid() && rules.sites.contains_key(id.as_str()) {
                self.adaptive.insert(id, Arc::new(Meter::new(baseline)));
            }
        }
    }
}
