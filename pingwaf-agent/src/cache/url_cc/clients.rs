//! Constant-space, per-route client counters. The two legacy windows
//! retain their original semantics. Burst limits refill continuously.
use super::{Cause, LazyLock, Mutex};
use pingwaf_proto::UrlCcBurst;

const CLIENT_SETS: usize = 16_384;
static CLIENTS: LazyLock<Box<[Mutex<[Client; 4]>]>> =
    LazyLock::new(|| (0..CLIENT_SETS).map(|_| Mutex::default()).collect());

#[derive(Clone, Copy, Default)]
struct Bucket {
    // Units: a request costs window_ms. Each ms restores requests units.
    // A negative balance is never created, even on a flood of retries.
    credit: u64,
    last_ms: u64,
    blocked_until: u64,
}

impl Bucket {
    fn take(&mut self, cfg: UrlCcBurst, now_ms: u64) -> Option<(Cause, u64)> {
        let now = now_ms.max(self.last_ms);
        if now < self.blocked_until {
            return Some((
                Cause::Cooldown,
                (self.blocked_until - now).div_ceil(1000),
            ));
        }
        let rate = u64::from(cfg.requests);
        let cost = u64::from(cfg.window_secs) * 1000;
        let capacity = rate * cost;
        let elapsed = now - self.last_ms;
        self.last_ms = now;
        self.credit = self
            .credit
            .saturating_add(elapsed.saturating_mul(rate))
            .min(capacity);
        if self.credit >= cost {
            self.credit -= cost;
            return None;
        }
        let wait = (cost - self.credit).div_ceil(rate);
        let delay = wait.max(u64::from(cfg.cooldown_secs) * 1000);
        // A zero cooldown reports the natural refill time. Early retries do
        // not move the deadline, and cannot borrow future quota.
        if cfg.cooldown_secs > 0 {
            self.blocked_until = now.saturating_add(delay);
        }
        Some((Cause::Burst, delay.div_ceil(1000)))
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Client {
    scope: u64,
    source: u64,
    pub(super) start: u64,
    burst_start: u64,
    last: u64,
    pub(super) hits: u32,
    pub(super) burst: u32,
    bucket: Bucket,
}

pub(super) fn record(
    scope: u64,
    source: u64,
    now_ms: u64,
    burst: Option<UrlCcBurst>,
) -> (Client, Option<(Cause, u64)>) {
    let idx = (source ^ scope.wrapping_mul(0x9e3779b9)) as usize % CLIENT_SETS;
    let mut slots = CLIENTS[idx].lock().unwrap_or_else(|e| e.into_inner());
    let c = visit(&mut slots, scope, source, now_ms / 1000);
    let hit = burst.and_then(|cfg| c.bucket.take(cfg, now_ms));
    (*c, hit)
}

// Four independent ways, matching the full (rule, source) pair. Churn can
// evict stale evidence, but cannot charge another visitor's quota.
pub(super) fn visit(
    slots: &mut [Client; 4],
    scope: u64,
    source: u64,
    now: u64,
) -> &mut Client {
    let index = slots
        .iter()
        .position(|c| c.scope == scope && c.source == source)
        .or_else(|| {
            slots.iter().position(|c| {
                c.scope == 0
                    || (now.saturating_sub(c.last) >= 60
                        && now >= c.bucket.blocked_until.div_ceil(1000))
            })
        })
        .unwrap_or_else(|| {
            (0..4)
                .min_by_key(|i| {
                    (
                        slots[*i].bucket.blocked_until
                            > now.saturating_mul(1000),
                        slots[*i].last,
                    )
                })
                .unwrap_or(0)
        });
    let c = &mut slots[index];
    if c.scope != scope || c.source != source {
        *c = Client {
            scope,
            source,
            start: now,
            burst_start: now,
            bucket: Bucket {
                credit: u64::MAX,
                ..Default::default()
            },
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
    c.last = c.last.max(now);
    c.hits = c.hits.saturating_add(1);
    c.burst = c.burst.saturating_add(1);
    c
}
