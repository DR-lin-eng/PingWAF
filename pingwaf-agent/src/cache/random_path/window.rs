//! One edge's evidence from a two-second interval. Distinctness is
//! measured in bounded batches. Rotating the batch avoids treating the
//! first 256 requests as representative of a much longer busy interval.
use super::{history::History, Path};
use pingwaf_proto::{
    random_path as signal, RandomPathConfig, RandomPathStatus,
};
use std::collections::{HashMap, HashSet};

pub(super) const WINDOW: u64 = 2;
const BATCH: u64 = 256;
const MIN_PATHS: u64 = 4;

#[derive(Default)]
pub(super) struct Window {
    pub(super) attempts: u64,
    pub(super) fresh: u64,
    distinct: u64,
    irregular: u64,
    paths: HashSet<u64>,
    sources: HashSet<u64>,
    pub(super) cache_hits: u64,
    misses: u64,
    responses: u64,
    slow: u64,
    missing: u64,
    errors: u64,
    pub(super) success: HashMap<u64, u64>,
    peak: u32,
}

#[derive(Default)]
pub(super) struct Evidence {
    pub(super) flags: u32,
    pub(super) pressure: bool,
    pub(super) severe: bool,
    pub(super) rps: u32,
    pub(super) healthy: bool,
}

fn percent(n: u64, total: u64) -> u32 {
    (n.saturating_mul(100) / total.max(1)).min(100) as u32
}

impl Window {
    pub(super) fn attempt(
        &mut self,
        path: Path,
        fresh: bool,
        source: Option<u64>,
        miss: bool,
        inflight: u32,
    ) {
        self.attempts += 1;
        self.misses += u64::from(miss);
        if !fresh {
            return;
        }
        if self.fresh > 0 && self.fresh.is_multiple_of(BATCH) {
            self.paths.clear()
        }
        self.fresh += 1;
        self.distinct += u64::from(self.paths.insert(path.key));
        self.irregular += u64::from(path.irregular);
        self.peak = self.peak.max(inflight);
        if let Some(key) = source {
            if self.sources.len() < 64 {
                self.sources.insert(key);
            }
        }
    }

    pub(super) fn result(
        &mut self,
        key: u64,
        status: u16,
        slow: bool,
        sec: u64,
        learn: bool,
    ) {
        self.responses += 1;
        self.missing += u64::from(matches!(status, 404 | 405));
        self.errors += u64::from(status == 429 || status >= 500);
        self.slow += u64::from(slow);
        if learn
            && !slow
            && (200..300).contains(&status)
            && self.success.len() < 512
        {
            self.success.insert(key, sec);
        }
    }

    pub(super) fn assess(
        &self,
        cfg: &RandomPathConfig,
        history: &History,
    ) -> Evidence {
        let rps = (self.fresh / WINDOW).min(u64::from(u32::MAX)) as u32;
        let floor = rps >= cfg.min_rps;
        let surge = floor
            && (history.healthy_windows < 6
                || rps >= history.baseline_rps.saturating_mul(2));
        let novel = percent(self.fresh, self.attempts) >= cfg.new_percent;
        let diverse = self.distinct >= MIN_PATHS
            && percent(self.distinct, self.fresh) >= 65;
        let random = percent(self.irregular, self.fresh) >= 45;
        let distributed = self.sources.len() >= cfg.min_sources as usize;
        let misses = self.misses >= MIN_PATHS
            && percent(self.misses, self.misses + self.cache_hits) >= 85;
        let slow = self.slow >= 3 && percent(self.slow, self.responses) >= 25;
        let errors =
            self.errors >= 3 && percent(self.errors, self.responses) >= 20;
        let missing =
            self.missing >= 4 && percent(self.missing, self.responses) >= 60;
        let backlog = self.peak >= cfg.max_inflight;
        let impact = slow || errors || backlog;
        let extreme = rps >= cfg.min_rps.saturating_mul(2);
        // A burst of uncached reads, high source fan-out, or lexical
        // randomness alone cannot enforce. An overloaded origin still gets
        // protection when busy, established paths dilute the new-path share.
        let pressure = floor
            && diverse
            && (novel || (impact && extreme))
            && (surge || impact || missing)
            && (distributed
                || random
                || missing
                || impact
                || (misses && extreme));
        let mut flags = 0;
        for (on, bit) in [
            (surge, signal::SURGE),
            (novel, signal::NOVEL),
            (diverse, signal::DIVERSE),
            (distributed, signal::DISTRIBUTED),
            (random, signal::RANDOM),
            (misses, signal::MISS),
            (slow, signal::SLOW),
            (errors, signal::ERRORS),
            (backlog, signal::BACKLOG),
            (missing, signal::MISSING),
        ] {
            if on {
                flags |= bit;
            }
        }
        Evidence {
            flags,
            pressure,
            severe: pressure && (impact || extreme),
            rps,
            healthy: !pressure
                && !impact
                && !missing
                && self.responses > 0
                && !self.success.is_empty(),
        }
    }

    pub(super) fn record_pressure(
        &self,
        evidence: &Evidence,
        out: &mut RandomPathStatus,
    ) {
        out.last_signal_flags = evidence.flags;
        out.last_new_rps = evidence.rps;
        out.last_sources = self.sources.len() as u32;
        out.last_distinct_percent = percent(self.distinct, self.fresh);
    }

    pub(super) fn report(
        &self,
        evidence: &Evidence,
        out: &mut RandomPathStatus,
    ) {
        out.signal_flags = evidence.flags;
        out.new_rps = evidence.rps;
        out.new_percent = percent(self.fresh, self.attempts);
        out.distinct_percent = percent(self.distinct, self.fresh);
        out.random_percent = percent(self.irregular, self.fresh);
        out.sources = self.sources.len() as u32;
        out.window_cache_lookups = self.misses + self.cache_hits;
        out.cache_miss_percent =
            percent(self.misses, self.misses + self.cache_hits);
        out.slow_percent = percent(self.slow, self.responses);
        out.error_percent = percent(self.errors, self.responses);
        out.missing_percent = percent(self.missing, self.responses);
    }

    pub(super) fn reset(&mut self) {
        // Retain bounded allocations across busy intervals.
        self.paths.clear();
        self.sources.clear();
        self.success.clear();
        *self = Self {
            paths: std::mem::take(&mut self.paths),
            sources: std::mem::take(&mut self.sources),
            success: std::mem::take(&mut self.success),
            ..Self::default()
        };
    }
}
