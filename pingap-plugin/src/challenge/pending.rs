//! Bounded in-memory challenges awaiting verification.

use super::*;

/// State kept server-side between issuing a challenge and verifying the
/// solution. The browser echoes back `{request_id, solution, fingerprint_json,
/// timestamp}`; the nonce is necessarily embedded in the page so the browser
/// can compute the proof-of-work, while the site id and the request context
/// (client IP / User-Agent) stay server-side.
#[derive(Clone)]
pub(crate) struct PendingChallenge {
    pub nonce: String,
    pub site_id: String,
    pub original_url: String,
    /// Proof-of-work difficulty this challenge was issued with. Adaptive
    /// difficulty changes the required work per challenge, so verification
    /// must use this value and not the site's current (or static) setting.
    pub difficulty: u32,
    /// Client IP observed when the challenge was issued. Verification must
    /// come from the same address.
    pub client_ip: String,
    /// Request User-Agent observed when the challenge was issued. The
    /// submitted fingerprint UA must match this and the live request.
    pub user_agent: String,
    /// A second proof shares this slot, expiry and single-use consumption.
    /// It can never replace the original visitor's binding.
    pub(super) retry: Option<OnceLock<Option<retry::Recovery>>>,
    pub(super) cloudflare_bot: bool,
    pub created_at: i64,
    /// Approximate heap size, used by the process-wide byte budget.
    pub(super) bytes: usize,
}

impl PendingChallenge {
    pub(super) fn original_address(&self, ip: &str) -> bool {
        self.client_ip.is_empty() || self.client_ip == ip
    }
}

/// Process-wide map of outstanding challenges, keyed by request id. Shared by
/// the WAF and Challenge plugins.
pub(crate) static PENDING_CHALLENGES: LazyLock<
    DashMap<String, Arc<PendingChallenge>>,
> = LazyLock::new(DashMap::new);

/// How long an unverified challenge stays resolvable (5 minutes).
const PENDING_TTL_SECS: i64 = 300;

/// Generate a random 32-hex-char nonce (the challenge crate keeps its own
/// generator private).
fn generate_nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Full queues return a short 429 instead of serving a challenge that
/// cannot be verified. The byte budget also limits retained long URLs.
const PENDING_CHALLENGE_MAX_ENTRIES: usize = 8192;

/// The request path/query is attacker-controlled. A challenge flood with
/// unique long URLs must not turn the pending map into an unbounded string
/// cache: longer targets fall back to `/` (the visitor still gets a working
/// verification, just not a redirect to the oversized URL).
pub(super) const PENDING_CHALLENGE_MAX_URL_BYTES: usize = 2048;

/// Total approximate heap budget for the pending map. The entry cap alone is
/// not enough when each original URL can be 2 KiB.
const PENDING_CHALLENGE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Approximate bytes currently held by `PENDING_CHALLENGES`.
static PENDING_CHALLENGE_BYTES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn pending_bytes(entry: &PendingChallenge) -> usize {
    // Reserve the deferred proof's three copied strings and 32-byte
    // fingerprint digest up front. A confirmation never grows the budget.
    let reserved = if entry.cloudflare_bot {
        entry.nonce.len() + entry.site_id.len() + 32 + confirm::MAX_ID_LEN
    } else {
        0
    };
    entry.nonce.len()
        + entry.site_id.len()
        + entry.original_url.len()
        + entry.client_ip.len()
        + entry.user_agent.len()
        + reserved
        + std::mem::size_of::<PendingChallenge>()
}

static PENDING_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static LAST_PENDING_SWEEP: AtomicU64 = AtomicU64::new(0);

pub(super) fn account_pending_removed(entry: &PendingChallenge) {
    use std::sync::atomic::Ordering::Relaxed;
    PENDING_COUNT.fetch_sub(1, Relaxed);
    PENDING_CHALLENGE_BYTES.fetch_sub(entry.bytes, Relaxed);
}

pub(super) fn sweep_due(last: &AtomicU64, now: i64) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    let now = now.max(0) as u64;
    let old = last.load(Relaxed);
    now.saturating_sub(old) >= 5
        && last.compare_exchange(old, now, Relaxed, Relaxed).is_ok()
}

fn sweep_pending(now: i64) {
    if !sweep_due(&LAST_PENDING_SWEEP, now) {
        return;
    }
    PENDING_CHALLENGES.retain(|_, entry| {
        let keep = now.saturating_sub(entry.created_at) < PENDING_TTL_SECS;
        if !keep {
            account_pending_removed(entry);
        }
        keep
    });
}

/// Record a freshly issued challenge, opportunistically dropping stale ones.
pub(crate) fn store_pending(
    request_id: &str,
    site_id: &str,
    original_url: &str,
    client_ip: &str,
    user_agent: &str,
    difficulty: u32,
    kind: ChallengeKind,
) -> Option<String> {
    use std::sync::atomic::Ordering::Relaxed;
    let now = now_secs();
    sweep_pending(now);
    if PENDING_COUNT.load(Relaxed) >= PENDING_CHALLENGE_MAX_ENTRIES {
        return None;
    }
    let truncated = original_url.len() > PENDING_CHALLENGE_MAX_URL_BYTES;
    let original_url = if truncated {
        "/".to_string()
    } else {
        original_url.to_string()
    };
    let nonce = generate_nonce();
    let entry = PendingChallenge {
        nonce: nonce.clone(),
        site_id: site_id.to_string(),
        original_url,
        difficulty,
        client_ip: client_ip.to_string(),
        user_agent: user_agent.to_string(),
        retry: matches!(
            kind,
            ChallengeKind::ProxiedBot | ChallengeKind::CloudflareBot
        )
        .then(OnceLock::new),
        cloudflare_bot: kind == ChallengeKind::CloudflareBot && !truncated,
        created_at: now,
        bytes: 0,
    };
    let bytes = pending_bytes(&entry);
    let dashmap::mapref::entry::Entry::Vacant(slot) =
        PENDING_CHALLENGES.entry(request_id.to_owned())
    else {
        return None;
    };
    PENDING_COUNT
        .try_update(Relaxed, Relaxed, |n| {
            (n < PENDING_CHALLENGE_MAX_ENTRIES).then_some(n + 1)
        })
        .ok()?;
    if PENDING_CHALLENGE_BYTES
        .try_update(Relaxed, Relaxed, |n| {
            n.checked_add(bytes)
                .filter(|sum| *sum <= PENDING_CHALLENGE_MAX_BYTES)
        })
        .is_err()
    {
        PENDING_COUNT.fetch_sub(1, Relaxed);
        return None;
    }
    slot.insert(Arc::new(PendingChallenge { bytes, ..entry }));
    Some(nonce)
}

/// Look up a pending challenge without consuming it.
///
/// The entry is removed only after the submission verifies. Taking it first
/// made every failed PoW/fingerprint attempt unrecoverable: the browser had
/// already lost the nonce by the time it tried to correct the answer.
pub(crate) fn peek_pending(request_id: &str) -> Option<Arc<PendingChallenge>> {
    let pending = PENDING_CHALLENGES
        .get(request_id)
        .map(|entry| entry.clone())?;
    if now_secs().saturating_sub(pending.created_at) >= PENDING_TTL_SECS {
        consume_pending(request_id, &pending);
        return None;
    }
    Some(pending)
}

/// Remove only the verified instance. A stale lookup racing a sweep or a
/// new challenge with the same request ID must never remove its successor.
pub(super) fn consume_pending(
    id: &str,
    pending: &Arc<PendingChallenge>,
) -> bool {
    let Some((_, removed)) = PENDING_CHALLENGES
        .remove_if(id, |_, current| Arc::ptr_eq(current, pending))
    else {
        return false;
    };
    account_pending_removed(&removed);
    now_secs().saturating_sub(removed.created_at) < PENDING_TTL_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_removal_cannot_consume_a_new_challenge_with_the_same_id() {
        let id = generate_request_id();
        let create = || {
            store_pending(
                &id,
                "app.example",
                "/",
                "192.0.2.20",
                "demo",
                5,
                ChallengeKind::Js,
            )
            .unwrap();
            peek_pending(&id).unwrap()
        };
        let first = create();
        assert!(consume_pending(&id, &first));
        let next = create();
        assert!(!consume_pending(&id, &first));
        assert!(consume_pending(&id, &next));
        assert!(!consume_pending(&id, &next));
    }
}
