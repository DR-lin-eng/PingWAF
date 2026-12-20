//! A bounded two-window probation table for successful, healthy paths.
//! A single 200 (including an SPA fallback) cannot make a path trusted.
//! No raw URL, query, client identifier or response body is retained.

use std::collections::HashMap;

const SETS: usize = 512;
const WAYS: usize = 4;
const PROMOTION_SECS: u64 = 120;
const VALID_SECS: u64 = 900;

#[derive(Clone, Copy, Default)]
struct Entry {
    key: u64,
    expires: u64,
    known: bool,
}

#[derive(Default)]
pub(super) struct History {
    // Only allocate for a site with successful origin responses.
    slots: Vec<[Entry; WAYS]>,
    pub(super) healthy_windows: u32,
    pub(super) baseline_rps: u32,
}

impl History {
    pub(super) fn known(&self, key: u64, sec: u64) -> bool {
        self.slots.get(key as usize % SETS).is_some_and(|set| {
            set.iter()
                .any(|v| v.key == key && v.known && v.expires > sec)
        })
    }

    pub(super) fn count(&self, sec: u64) -> u32 {
        self.slots
            .iter()
            .flatten()
            .filter(|v| v.known && v.expires > sec)
            .count() as u32
    }

    pub(super) fn train(
        &mut self,
        sec: u64,
        rps: u32,
        success: &HashMap<u64, u64>,
    ) {
        self.baseline_rps = if self.healthy_windows == 0 {
            rps
        } else {
            ((u64::from(self.baseline_rps) * 7 + u64::from(rps) + 4) / 8) as u32
        };
        self.healthy_windows = self.healthy_windows.saturating_add(1);
        if success.is_empty() {
            return;
        }
        if self.slots.is_empty() {
            self.slots.resize(SETS, [Entry::default(); WAYS]);
        }
        for (&key, &at) in success {
            let set = &mut self.slots[key as usize % SETS];
            let current =
                set.iter().position(|v| v.key == key && v.expires > sec);
            if let Some(index) = current {
                set[index] = Entry {
                    key,
                    known: true,
                    expires: at + VALID_SECS,
                };
                continue;
            }
            // A rush of one-offs can evict probation entries but never a
            // live, learned route. Hash collisions only lose evidence.
            let slot = set
                .iter_mut()
                .filter(|v| v.expires <= sec || !v.known)
                .min_by_key(|v| v.expires);
            if let Some(slot) = slot {
                *slot = Entry {
                    key,
                    known: false,
                    expires: at + PROMOTION_SECS,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promotion_needs_two_windows_and_expires_without_new_success() {
        let mut h = History::default();
        h.train(2, 1, &HashMap::from([(17, 1)]));
        assert!(!h.known(17, 3));
        h.train(4, 1, &HashMap::from([(17, 3)]));
        assert!(h.known(17, 4));
        for i in 1..=40 {
            h.train(5 + i, 1, &HashMap::from([(17 + i * SETS as u64, 4 + i)]));
        }
        assert_eq!(h.count(50), 1);
        assert_eq!(h.count(904), 0);
        assert!(!h.known(17, 904));
    }
}
