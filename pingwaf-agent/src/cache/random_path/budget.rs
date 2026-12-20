//! A site-wide origin budget, independent of source and of individual
//! URLs. Retain the leading partial time slice so a boundary cannot admit
//! a second full quota immediately. No per-request timestamp allocations.

use super::Reason;
use pingwaf_proto::RandomPathConfig;

const SLICES: usize = 11;

#[derive(Default, Clone, Copy)]
struct Counts {
    all: u32,
    unverified: u32,
}

impl Counts {
    fn add(&mut self, verified: bool) {
        self.all = self.all.saturating_add(1);
        self.unverified = self.unverified.saturating_add(u32::from(!verified));
    }

    fn remove(&mut self, other: Self) {
        self.all = self.all.saturating_sub(other.all);
        self.unverified = self.unverified.saturating_sub(other.unverified);
    }
}

#[derive(Default)]
pub(super) struct Budget {
    tick: u64,
    slices: [Counts; SLICES],
    recent: Counts,
    active: Counts,
}

impl Budget {
    fn advance(&mut self, now_ms: u64) {
        let tick = (now_ms / 100).max(self.tick);
        if tick - self.tick >= SLICES as u64 {
            self.slices = [Counts::default(); SLICES];
            self.recent = Counts::default();
        } else {
            for n in self.tick + 1..=tick {
                let slot = &mut self.slices[n as usize % SLICES];
                self.recent.remove(*slot);
                *slot = Counts::default();
            }
        }
        self.tick = tick;
    }

    pub(super) fn active(&self) -> u32 {
        self.active.all
    }

    pub(super) fn reserve(
        &mut self,
        cfg: &RandomPathConfig,
        now_ms: u64,
        verified: bool,
        level: u32,
    ) -> Result<(), Reason> {
        self.advance(now_ms);
        // Count early admissions as well. Escalation must not grant a new
        // budget to a burst that has already spent it.
        if level >= 3 {
            let reserve = level >= 4 && !verified;
            if self.active.all >= cfg.max_inflight
                || (reserve
                    && self.active.unverified >= cfg.max_inflight.div_ceil(4))
            {
                return Err(Reason::Concurrency);
            }
            if self.recent.all >= cfg.max_rps
                || (reserve
                    && self.recent.unverified >= cfg.max_rps.div_ceil(4))
            {
                return Err(Reason::Rate);
            }
        }
        self.active.add(verified);
        self.recent.add(verified);
        self.slices[self.tick as usize % SLICES].add(verified);
        Ok(())
    }

    pub(super) fn release(&mut self, verified: bool) {
        self.active.remove(Counts {
            all: 1,
            unverified: u32::from(!verified),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crosses_seconds_without_refilling_the_entire_budget() {
        let mut cfg = RandomPathConfig::disabled();
        cfg.max_rps = 2;
        let mut b = Budget::default();
        b.reserve(&cfg, 999, false, 1).unwrap();
        b.reserve(&cfg, 1000, false, 3).unwrap();
        assert_eq!(b.reserve(&cfg, 1010, true, 3), Err(Reason::Rate));
        assert_eq!(b.reserve(&cfg, 200, true, 3), Err(Reason::Rate));
        assert_eq!(b.reserve(&cfg, 1999, true, 3), Err(Reason::Rate));
        assert!(b.reserve(&cfg, 2000, true, 3).is_ok());
        assert!(b.reserve(&cfg, 2100, true, 3).is_ok());
        assert_eq!(b.reserve(&cfg, 2100, true, 3), Err(Reason::Rate));
    }

    #[test]
    fn last_stage_reserves_headroom_but_never_waives_the_total() {
        let mut cfg = RandomPathConfig::disabled();
        cfg.max_rps = 4;
        cfg.max_inflight = 4;
        let mut b = Budget::default();
        b.reserve(&cfg, 1, false, 4).unwrap();
        assert_eq!(b.reserve(&cfg, 1, false, 4), Err(Reason::Concurrency));
        b.release(false);
        assert_eq!(b.reserve(&cfg, 1, false, 4), Err(Reason::Rate));
        for _ in 0..3 {
            b.reserve(&cfg, 2, true, 4).unwrap();
        }
        assert_eq!(b.reserve(&cfg, 2, true, 4), Err(Reason::Rate));
        b.reserve(&cfg, 1200, true, 4).unwrap();
        assert_eq!(b.reserve(&cfg, 2300, true, 4), Err(Reason::Concurrency));
    }
}
