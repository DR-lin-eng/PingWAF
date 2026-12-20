//! A FIFO of source addresses for one URL rule on one edge. The proxy
//! never holds open a connection while a client waits. There is no ticket
//! in a URL, no client-controlled priority and no identifier sent upstream.

use super::{Cause, UrlCcRule};
use pingwaf_proto::UrlCcWaitingRoom;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

type Hit = (Cause, u64);

// In addition to the per-rule and per-site limits, bound live reservations
// across all sites and old rule revisions awaiting their last request.
const MAX_ENTRIES: usize = 262_144;
static ENTRIES: AtomicUsize = AtomicUsize::new(0);
static NEXT_SEAT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
enum Place {
    Waiting(u64),
    // A seat released while the next visitor is between polls. A newcomer
    // cannot take it. An abandoned invitation consumes only a short lease.
    Invited,
    // Reserve while other protection layers and the origin handle the
    // request. A rejected request must not create or renew an active seat.
    Pending {
        id: u64,
        requests: u32,
        from_queue: bool,
    },
    Active(u64),
}

#[derive(Default)]
struct State {
    guests: HashMap<u64, (u64, Place)>,
    expires: BTreeSet<(u64, u64)>,
    line: BTreeMap<u64, u64>,
    next: u64,
    admitted: u64,
    observing: bool,
    now: u64,
}

impl Drop for State {
    fn drop(&mut self) {
        ENTRIES.fetch_sub(self.guests.len(), Relaxed);
    }
}

impl State {
    fn occupied(&self) -> usize {
        self.guests.len() - self.line.len()
    }

    // Exactly one expiry per source, even when an active IP refreshes
    // thousands of times a second. Caller holds the per-rule mutex.
    fn upsert(&mut self, ip: u64, ttl: u64, place: Place) -> bool {
        if !self.guests.contains_key(&ip)
            && ENTRIES
                .try_update(Relaxed, Relaxed, |n| {
                    (n < MAX_ENTRIES).then_some(n + 1)
                })
                .is_err()
        {
            return false;
        }
        let expiry = self.now.saturating_add(ttl * 1000);
        if let Some((old, _)) = self.guests.insert(ip, (expiry, place)) {
            self.expires.remove(&(old, ip));
        }
        self.expires.insert((expiry, ip));
        true
    }

    fn advance(&mut self, now: u64, capacity: usize, grace: u64) {
        self.now = self.now.max(now);
        while let Some(&(expiry, ip)) = self.expires.first() {
            if expiry > self.now {
                break;
            }
            self.expires.pop_first();
            if let Some((_, place)) = self.guests.remove(&ip) {
                ENTRIES.fetch_sub(1, Relaxed);
                if let Place::Waiting(ticket) = place {
                    self.line.remove(&ticket);
                }
            }
        }
        while self.occupied() < capacity {
            let Some((_, ip)) = self.line.pop_first() else {
                break;
            };
            self.upsert(ip, grace, Place::Invited);
        }
    }
}

pub(super) struct WaitingRoom {
    cfg: UrlCcWaitingRoom,
    poll_secs: u64,
    state: Mutex<State>,
}

impl WaitingRoom {
    pub(super) fn new(rule: &UrlCcRule) -> Option<Arc<Self>> {
        let cfg = rule
            .waiting_room
            .filter(|c| c.valid() && rule.method == "GET")?;
        // An automatic refresh alone must not exhaust a low per-IP limit.
        let mut poll_secs = 3;
        if rule.ip_rpm != 0 {
            poll_secs = poll_secs.max(60u64.div_ceil(u64::from(rule.ip_rpm)));
        }
        if let Some(burst) = rule.ip_burst.filter(|c| c.valid()) {
            poll_secs = poll_secs.max(
                u64::from(burst.window_secs)
                    .div_ceil(u64::from(burst.requests)),
            );
        }
        Some(Arc::new(Self {
            cfg,
            poll_secs,
            state: Mutex::default(),
        }))
    }

    fn state(
        &self,
        now: u64,
        observe: bool,
    ) -> std::sync::MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Never turn a simulation into a live queue.
        if state.observing != observe {
            *state = State::default();
            state.observing = observe;
        }
        state.advance(
            now,
            self.cfg.active_ips as usize,
            (self.poll_secs + 2) * 2,
        );
        state
    }

    /// The callback only reserves local, atomic URL budgets. No I/O or
    /// rendering under this lock. A queued poll must never spend origin
    /// QPS or a concurrency slot. A hard rejection cannot refresh a seat.
    pub(super) fn check(
        self: &Arc<Self>,
        source: Option<u64>,
        now: u64,
        observe: bool,
        reserve: impl FnOnce() -> Option<Hit>,
    ) -> Result<Seat, Hit> {
        let Some(ip) = source else {
            return Err((Cause::QueueFull, self.poll_secs));
        };
        let retry = self.poll_secs + ip % 3;
        let mut state = self.state(now, observe);
        let place = state.guests.get(&ip).map(|(_, place)| *place);
        let capacity = self.cfg.active_ips as usize;
        if matches!(place, Some(Place::Waiting(_)))
            || (place.is_none() && state.occupied() >= capacity)
        {
            let ticket = if let Some(Place::Waiting(ticket)) = place {
                ticket
            } else {
                if state.line.len() >= self.cfg.queue_size as usize {
                    return Err((Cause::QueueFull, retry));
                }
                state.next = state.next.wrapping_add(1);
                state.next
            };
            if !state.upsert(
                ip,
                (self.poll_secs + 2) * 4,
                Place::Waiting(ticket),
            ) {
                return Err((Cause::QueueFull, retry));
            }
            state.line.insert(ticket, ip);
            return Err((Cause::Waiting, retry));
        }
        if let Some(hit) = reserve() {
            return Err(hit);
        }
        let (id, pending) = match place {
            Some(Place::Active(id)) => (id, false),
            Some(Place::Pending { id, .. }) => {
                if let Some((_, Place::Pending { requests, .. })) =
                    state.guests.get_mut(&ip)
                {
                    *requests = requests.saturating_add(1);
                }
                (id, true)
            },
            Some(Place::Invited) | None => {
                let id = NEXT_SEAT.fetch_add(1, Relaxed);
                let claim = Place::Pending {
                    id,
                    requests: 1,
                    from_queue: place.is_some(),
                };
                if !state.upsert(ip, self.cfg.idle_secs.into(), claim) {
                    return Err((Cause::QueueFull, retry));
                }
                (id, true)
            },
            Some(Place::Waiting(_)) => unreachable!("queued above"),
        };
        Ok(Seat {
            room: Arc::clone(self),
            ip,
            id,
            pending,
        })
    }

    pub(super) fn snapshot(&self, now: u64, observe: bool) -> (u32, u32, u64) {
        let state = self.state(now, observe);
        (
            state.occupied() as u32,
            state.line.len() as u32,
            state.admitted,
        )
    }
}

/// A provisional admission survives only when a real response or cache hit
/// confirms service. Dropping all concurrent attempts cancels the claim.
/// Match a unique generation so a late response cannot renew a later seat.
pub(super) struct Seat {
    room: Arc<WaitingRoom>,
    ip: u64,
    id: u64,
    pending: bool,
}

impl Seat {
    pub(super) fn served(mut self, now: u64) {
        self.pending = false;
        let mut state =
            self.room.state.lock().unwrap_or_else(|e| e.into_inner());
        state.now = state.now.max(now);
        let Some(&(expiry, place)) = state.guests.get(&self.ip) else {
            return;
        };
        if expiry <= state.now {
            return;
        }
        let from_queue = match place {
            Place::Pending { id, from_queue, .. } if id == self.id => {
                from_queue
            },
            Place::Active(id) if id == self.id => false,
            _ => return,
        };
        if from_queue {
            state.admitted = state.admitted.saturating_add(1);
        }
        state.upsert(
            self.ip,
            self.room.cfg.idle_secs.into(),
            Place::Active(self.id),
        );
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        if !self.pending {
            return;
        }
        let mut state =
            self.room.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((expires, Place::Pending { id, requests, .. })) =
            state.guests.get_mut(&self.ip)
        {
            if *id != self.id {
                return;
            }
            if *requests > 1 {
                *requests -= 1;
                return;
            }
            let expiry = *expires;
            state.guests.remove(&self.ip);
            state.expires.remove(&(expiry, self.ip));
            ENTRIES.fetch_sub(1, Relaxed);
        }
    }
}
