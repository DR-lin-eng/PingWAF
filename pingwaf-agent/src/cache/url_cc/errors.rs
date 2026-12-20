//! A source may hit many different missing paths behind one prefix, or
//! repeatedly fail authentication. Only completed, eligible responses
//! contribute. Edge throttles and failed connections cannot renew a penalty.

use pingwaf_proto::UrlCcErrors;
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc, LazyLock, Mutex,
};

use super::{millis, waiting_room::Seat, InFlight};

const SETS: usize = 8192;
static SOURCES: LazyLock<Box<[Mutex<[Window; 4]>]>> =
    LazyLock::new(|| (0..SETS).map(|_| Mutex::default()).collect());

#[derive(Clone, Copy, Default)]
struct Window {
    scope: u64,
    ip: u64,
    expires: u64,
    count: u32,
    cooling: bool,
}

#[derive(Clone, Copy)]
struct Source {
    scope: u64,
    ip: u64,
}

impl Source {
    fn entries(self) -> std::sync::MutexGuard<'static, [Window; 4]> {
        let idx =
            (self.ip ^ self.scope.wrapping_mul(0x9e3779b9)) as usize % SETS;
        SOURCES[idx].lock().unwrap_or_else(|e| e.into_inner())
    }

    fn matches(self, entry: &Window) -> bool {
        self.scope == entry.scope && self.ip == entry.ip
    }

    fn remaining(self, now: u64) -> Option<u64> {
        self.entries()
            .iter()
            .find(|w| self.matches(w) && w.cooling && now < w.expires)
            .map(|w| (w.expires - now).div_ceil(1000))
    }

    fn record(self, now: u64, cfg: &UrlCcErrors) -> bool {
        let mut entries = self.entries();
        let index = entries
            .iter()
            .position(|w| self.matches(w))
            .or_else(|| entries.iter().position(|w| w.expires <= now))
            .or_else(|| {
                (0..4)
                    .filter(|i| !entries[*i].cooling)
                    .min_by_key(|i| entries[*i].expires)
            });
        let Some(i) = index else { return false };
        let entry = &mut entries[i];
        if !self.matches(entry) || entry.expires <= now {
            *entry = Window {
                scope: self.scope,
                ip: self.ip,
                expires: now.saturating_add(u64::from(cfg.window_secs) * 1000),
                count: 0,
                cooling: false,
            };
        }
        if entry.cooling {
            return false;
        }
        entry.count += 1;
        if entry.count < cfg.threshold {
            return false;
        }
        entry.cooling = true;
        entry.expires = now.saturating_add(u64::from(cfg.cooldown_secs) * 1000);
        true
    }
}

pub(super) struct Policy {
    config: UrlCcErrors,
    pub(super) origin: AtomicU64,
    pub(super) basic: AtomicU64,
    pub(super) cooldowns: AtomicU64,
}

impl Policy {
    pub(super) fn build(rule: &super::UrlCcRule) -> Option<Arc<Self>> {
        let config = rule.error_limit.as_ref().filter(|cfg| cfg.valid())?;
        Some(Arc::new(Self {
            config: config.clone(),
            origin: AtomicU64::default(),
            basic: AtomicU64::default(),
            cooldowns: AtomicU64::default(),
        }))
    }

    pub(super) fn basic_enabled(&self) -> bool {
        self.config.include_basic_auth
    }

    pub(super) fn remaining(
        &self,
        scope: u64,
        ip: u64,
        now: u64,
    ) -> Option<u64> {
        Source { scope, ip }.remaining(now)
    }

    pub(super) fn rejected(&self, scope: u64, ip: u64, now: u64) {
        self.basic.fetch_add(1, Relaxed);
        self.record(Source { scope, ip }, now);
    }

    fn record(&self, source: Source, now: u64) {
        if source.record(now, &self.config) {
            self.cooldowns.fetch_add(1, Relaxed);
        }
    }
}

/// Holds the original policy revision until the first final upstream
/// headers. Dropping it releases the in-flight gauge with no error sample.
pub struct Origin {
    guard: InFlight,
    seat: Option<Seat>,
    errors: Option<(Arc<Policy>, Source)>,
}

impl Origin {
    pub(super) fn new(
        guard: InFlight,
        policy: Option<&Arc<Policy>>,
        scope: u64,
        ip: Option<u64>,
        seat: Option<Seat>,
    ) -> Self {
        let errors = policy
            .zip(ip)
            .map(|(p, ip)| (Arc::clone(p), Source { scope, ip }));
        Self {
            guard,
            errors,
            seat,
        }
    }

    /// Cached responses may renew a seat but never count as origin samples.
    pub fn served(&mut self, status: u16) {
        if (200..400).contains(&status) {
            if let Some(seat) = self.seat.take() {
                seat.served(millis());
            }
        }
    }

    pub fn response(mut self, status: u16, latency_ms: Option<u64>) {
        self.served(status);
        self.guard.response(status, latency_ms);
        if let Some((policy, source)) = self.errors {
            if policy.config.status_codes.contains(&u32::from(status)) {
                policy.origin.fetch_add(1, Relaxed);
                policy.record(source, millis());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_windows_expire_and_late_responses_do_not_extend_cooldowns() {
        let cfg = UrlCcErrors {
            status_codes: vec![401],
            threshold: 2,
            window_secs: 5,
            cooldown_secs: 3,
            include_basic_auth: true,
        };
        let source = Source {
            scope: u64::MAX,
            ip: 399,
        };
        assert!(!source.record(1000, &cfg));
        assert!(!source.record(6000, &cfg));
        assert!(source.record(6001, &cfg));
        assert_eq!(source.remaining(6002), Some(3));
        assert!(!source.record(8800, &cfg));
        assert_eq!(source.remaining(9000), Some(1));
        assert_eq!(source.remaining(9001), None);
        assert!(!source.record(9001, &cfg));
    }
}
