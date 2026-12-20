//! Bounded per-source rolling evidence. No paths, query strings, headers,
//! proof values or visitor addresses are exported as samples.

use super::{DefenseKind, DefenseSignal, Policy};
use std::collections::{hash_map::RandomState, HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SHARDS: usize = 64;
const MAX_PER_SHARD: usize = 128;
const SOLVE_GRACE: Duration = Duration::from_secs(10);

#[derive(Eq, Hash, PartialEq)]
struct Key {
    site: Arc<str>,
    ip: IpAddr,
    kind: DefenseKind,
}

#[derive(Default)]
struct Window {
    signals: VecDeque<Instant>,
    // The last N distinct paths ordered by their most recent occurrence.
    // Duplicates move to the back without displacing a different path.
    paths: VecDeque<(Instant, u64)>,
    unanswered: VecDeque<Instant>,
}

fn expire(samples: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while samples
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= window)
    {
        samples.pop_front();
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Reached {
    pub(super) reason: &'static str,
    pub(super) threshold: u32,
}

impl Window {
    fn update(
        &mut self,
        signal: DefenseSignal,
        policy: Policy<'_>,
        now: Instant,
    ) -> Option<Reached> {
        let (threshold, window) = policy.limits();
        let window = Duration::from_secs(window.into());
        expire(&mut self.signals, now, window);
        let reason = match (signal, policy) {
            (
                DefenseSignal::Issued | DefenseSignal::IssueLimited,
                Policy::Challenge(c),
            ) => {
                if c.unanswered_threshold == 0 {
                    return None;
                }
                let queue = &mut self.unanswered;
                expire(queue, now, window);
                // Keep the oldest eligible page. Parallel tabs or quick
                // reloads while the browser solves its first page are not
                // enough to trigger a ban. A successful solve drops the lot.
                if matches!(signal, DefenseSignal::Issued)
                    && queue.len() < c.unanswered_threshold as usize
                {
                    queue.push_back(now);
                }
                return (queue.len() >= c.unanswered_threshold as usize
                    && queue.front().is_some_and(|t| {
                        now.saturating_duration_since(*t) >= SOLVE_GRACE
                    }))
                .then_some(Reached {
                    reason: "unanswered challenges",
                    threshold: c.unanswered_threshold,
                });
            },
            (DefenseSignal::Failed, Policy::Challenge(_)) => {
                "failed challenges"
            },
            (DefenseSignal::Missing(path), Policy::Directory(d)) => {
                let paths = &mut self.paths;
                while paths.front().is_some_and(|(at, _)| {
                    now.saturating_duration_since(*at) >= window
                }) {
                    paths.pop_front();
                }
                if let Some(i) =
                    paths.iter().position(|(_, hash)| *hash == path)
                {
                    paths.remove(i);
                } else if paths.len() >= d.distinct_paths as usize {
                    paths.pop_front();
                }
                paths.push_back((now, path));
                "directory scan"
            },
            _ => return None,
        };
        if self.signals.len() >= threshold as usize {
            self.signals.pop_front();
        }
        self.signals.push_back(now);
        if let Policy::Directory(d) = policy {
            if self.paths.len() < d.distinct_paths as usize {
                return None;
            }
        }
        (self.signals.len() >= threshold as usize)
            .then_some(Reached { reason, threshold })
    }
}

#[derive(Default)]
pub(super) struct Shard {
    entries: HashMap<Key, (Instant, Window)>,
    sweep: Option<Instant>,
}

impl Shard {
    pub(super) fn update(
        &mut self,
        site: &Arc<str>,
        ip: IpAddr,
        signal: DefenseSignal,
        policy: Policy<'_>,
        now: Instant,
    ) -> Option<Reached> {
        let key = Key {
            site: Arc::clone(site),
            ip,
            kind: signal.kind(),
        };
        if matches!(signal, DefenseSignal::Solved) {
            self.entries.remove(&key);
            return None;
        }
        if self.sweep.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(5)
        }) {
            self.entries.retain(|_, (expires, _)| *expires > now);
            self.sweep = Some(now);
        }
        if (self.entries.len() >= MAX_PER_SHARD
            || matches!(signal, DefenseSignal::IssueLimited))
            && !self.entries.contains_key(&key)
        {
            return None;
        }
        let (expires, state) = self
            .entries
            .entry(key)
            .or_insert_with(|| (now, Window::default()));
        *expires = now + Duration::from_secs(policy.limits().1.into());
        let result = state.update(signal, policy, now)?;
        *state = Window::default();
        Some(result)
    }
}

pub(in crate::cache) struct Counters {
    hasher: RandomState,
    shards: [Mutex<Shard>; SHARDS],
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::default()),
        }
    }
}

impl Counters {
    pub(super) fn shard(
        &self,
        site: &str,
        ip: IpAddr,
    ) -> std::sync::MutexGuard<'_, Shard> {
        let index = self.hasher.hash_one((site, ip)) as usize % SHARDS;
        self.shards[index].lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(in crate::cache) fn forget(&self, site: &str, ip: IpAddr) {
        self.shard(site, ip)
            .entries
            .retain(|k, _| k.ip != ip || &*k.site != site);
    }

    pub(in crate::cache) fn clear_site(
        &self,
        site: &str,
        kind: Option<DefenseKind>,
    ) {
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entries
                .retain(|k, _| {
                    &*k.site != site || kind.is_some_and(|v| v != k.kind)
                });
        }
    }
}
