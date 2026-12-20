//! Bounded fixed-window counters and mitigation expiry.

use super::*;

/// Fixed-window counter state for one rate limit key.
#[derive(Debug)]
pub(in crate::waf) struct RateCounter {
    /// Current window index (`unix seconds / period`).
    pub(in crate::waf) window: u64,
    pub(in crate::waf) count: u32,
    /// Unix seconds until which the key stays blocked (0 = clear); only set
    /// while a mitigation timeout is running.
    pub(in crate::waf) blocked_until: u64,
    /// Unix seconds after which the entry becomes collectable.
    pub(in crate::waf) expires_at: u64,
}

/// Only pay for garbage collection above this many live counters.
pub(in crate::waf) const RATE_COUNTERS_GC_THRESHOLD: usize = 65_536;

/// Once the map passes `RATE_COUNTERS_GC_THRESHOLD`, a full `retain` sweep
/// runs at most this often (unix seconds between sweeps). An attacker pushing
/// unique counter keys past the threshold must not turn every request into an
/// O(N) walk; between sweeps the map may grow, but the sweep cadence bounds
/// the CPU cost on the hot path.
pub(in crate::waf) const RATE_COUNTERS_GC_INTERVAL_SECS: u64 = 30;

/// Hard cap on live counters, all sites together. Sweeping only removes
/// *expired* entries, so a flood of unique keys inside one window (a rule
/// keyed on the path or a query value needs no botnet for that) used to grow
/// the table for as long as the window lasted. At the cap a new key is only
/// admitted after [`RateCounters::shed`] made room for it; with 16-byte keys
/// the whole table then stays within a few tens of MiB.
pub(in crate::waf) const RATE_COUNTERS_MAX_ENTRIES: usize = 262_144;

/// Room one shed pass tries to free, so a table hovering at the cap is not
/// walked again a second later.
pub(in crate::waf) const RATE_COUNTERS_SHED_ROOM: usize =
    RATE_COUNTERS_MAX_ENTRIES / 8;

/// Below `RATE_COUNTERS_GC_THRESHOLD` the map still needs occasional pruning:
/// keys that stop receiving traffic (one-off scanner IP/path combinations)
/// would otherwise never expire and the map would only ever grow. The idle
/// interval is deliberately much longer than the above-threshold cadence —
/// at this size the map is cheap to keep, and the goal is bounded staleness,
/// not per-request freshness.
pub(in crate::waf) const RATE_COUNTERS_IDLE_GC_INTERVAL_SECS: u64 = 600;

/// Rate limit counters of every site, capped at
/// [`RATE_COUNTERS_MAX_ENTRIES`].
#[derive(Default)]
pub(in crate::waf) struct RateCounters {
    pub(in crate::waf) map: DashMap<RateKey, RateCounter>,
    /// Unix second of the last shed pass: at the cap the table is walked at
    /// most once a second, whatever the request rate.
    pub(in crate::waf) last_shed: AtomicU64,
    /// Requests a rule did not count because the table was full.
    pub(in crate::waf) uncounted: AtomicU64,
}

impl RateCounters {
    /// Check response-based mitigation without counting the request.
    pub(in crate::waf) fn response_mitigation(
        &self,
        key: RateKey,
        rule: &CompiledRateRule,
        now: u64,
    ) -> Option<u64> {
        let entry = self.map.get(&key)?;

        if now < entry.blocked_until {
            return Some(entry.blocked_until - now);
        }

        // With no explicit mitigation timeout, enforce until the
        // counting window expires.
        if rule.mitigation_secs == 0
            && entry.window == now / rule.period_secs
            && entry.count > rule.threshold
        {
            return Some((entry.window + 1) * rule.period_secs - now);
        }

        None
    }

    /// Count one eligible upstream response.
    /// Returns true when this response activates mitigation.
    pub(in crate::waf) fn count_response(
        &self,
        pending: &PendingResponseRate,
        status: u16,
        now: u64,
    ) -> bool {
        if !pending.status_codes.contains(&status) {
            return false;
        }

        let window = now / pending.period_secs;

        let mut entry = match self.map.get_mut(&pending.key) {
            Some(entry) => entry,
            None => {
                if !self.admit(now) {
                    return false;
                }

                self.map.entry(pending.key).or_insert(RateCounter {
                    window,
                    count: 0,
                    blocked_until: 0,
                    expires_at: 0,
                })
            },
        };

        // In-flight responses arriving during mitigation must not
        // continually extend the mitigation timeout.
        if now < entry.blocked_until {
            return false;
        }

        if entry.window != window {
            entry.window = window;
            entry.count = 0;
            entry.blocked_until = 0;
        } else if entry.blocked_until != 0 {
            // A timed mitigation has expired within the same window.
            // Start a fresh counting cycle.
            entry.count = 0;
            entry.blocked_until = 0;
        }

        let previous = entry.count;

        entry.count = entry.count.saturating_add(1);
        entry.expires_at = (window + 1) * pending.period_secs;

        if entry.count <= pending.threshold {
            return false;
        }

        if pending.mitigation_secs > 0 {
            entry.blocked_until = now + pending.mitigation_secs;
            entry.expires_at = entry.expires_at.max(entry.blocked_until);
        }

        if pending.mitigation_secs == 0 {
            entry.blocked_until = (window + 1) * pending.period_secs;
        }

        previous <= pending.threshold
    }

    pub(in crate::waf) fn len(&self) -> usize {
        self.map.len()
    }

    pub(in crate::waf) fn sweep_expired(&self, now: u64) {
        self.map.retain(|_, counter| now < counter.expires_at);
    }

    /// Whether a counter for a key not yet in the table may be created.
    ///
    /// `false` means the request goes uncounted for this rule: the table is
    /// full of counters that carry more state than a first hit would, and
    /// keeping those (the running bans above all) is worth more than
    /// starting one more.
    pub(in crate::waf) fn admit(&self, now: u64) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if self.map.len() < RATE_COUNTERS_MAX_ENTRIES {
            return true;
        }
        let last = self.last_shed.load(Relaxed);
        if now != last
            && self
                .last_shed
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_ok()
        {
            self.shed(now);
            if self.map.len() < RATE_COUNTERS_MAX_ENTRIES {
                return true;
            }
        }
        let uncounted = self.uncounted.fetch_add(1, Relaxed) + 1;
        // 1, 2, 4, 8, ... : enough to notice, never one line per request.
        if uncounted.is_power_of_two() {
            warn!(
                counters = self.map.len(),
                uncounted,
                "rate limit counter table is full; requests with new keys are not counted"
            );
        }
        false
    }

    /// Frees [`RATE_COUNTERS_SHED_ROOM`] entries: expired counters first,
    /// then the lowest counts. Keys under a running ban are never dropped —
    /// a flood of fresh keys must not be a way to lift one — and a counter
    /// that is close to its threshold outlives the single hits a unique-key
    /// flood consists of.
    pub(in crate::waf) fn shed(&self, now: u64) {
        // Live, unbanned counters by magnitude of their count.
        let mut magnitudes = [0usize; 33];
        self.map.retain(|_, counter| {
            if now >= counter.expires_at {
                return false;
            }
            if now >= counter.blocked_until {
                magnitudes[count_magnitude(counter.count)] += 1;
            }
            true
        });
        let keep = RATE_COUNTERS_MAX_ENTRIES - RATE_COUNTERS_SHED_ROOM;
        let excess = self.map.len().saturating_sub(keep);
        if excess == 0 {
            return;
        }
        let mut freed = 0;
        let mut cutoff = 0;
        for (magnitude, counters) in magnitudes.iter().enumerate() {
            if freed >= excess {
                break;
            }
            freed += counters;
            cutoff = magnitude + 1;
        }
        self.map.retain(|_, counter| {
            now < counter.blocked_until
                || count_magnitude(counter.count) >= cutoff
        });
    }
}

/// 0 for a count of 0, then one step per doubling: 1, 2-3, 4-7, ...
pub(in crate::waf) fn count_magnitude(count: u32) -> usize {
    (u32::BITS - count.leading_zeros()) as usize
}
