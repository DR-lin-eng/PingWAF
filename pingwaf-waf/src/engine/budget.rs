//! Reserve a share of the global inspection budget before decoding.
use super::RequestData;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    OnceLock,
};

/// Process-wide ceiling for memory reserved by concurrent inspections.
///
/// The individual body caps (1 MiB decompressed, 64 KiB default staging)
/// bound one request; they do not bound 100 or 1,000 concurrent requests
/// building decoded/JSON structures at once. This budget is deliberately
/// generous for normal traffic but makes the tail explicit instead of
/// letting the allocator decide. Override with
/// `PINGWAF_MAX_TOTAL_SCAN_BYTES` for a smaller host.
const DEFAULT_MAX_TOTAL_SCAN_BYTES: usize = 128 * 1024 * 1024;
const MIN_TOTAL_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOTAL_SCAN_BYTES: usize = 1024 * 1024 * 1024;

static TOTAL_SCAN_BUDGET: OnceLock<usize> = OnceLock::new();
static TOTAL_SCAN_USED: AtomicUsize = AtomicUsize::new(0);

fn max_total_scan_bytes() -> usize {
    *TOTAL_SCAN_BUDGET.get_or_init(|| {
        std::env::var("PINGWAF_MAX_TOTAL_SCAN_BYTES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX_TOTAL_SCAN_BYTES)
            .clamp(MIN_TOTAL_SCAN_BYTES, MAX_TOTAL_SCAN_BYTES)
    })
}

/// Conservative pre-allocation estimate for one inspection. The decoder and
/// normalizer can expand a body several times; the multiplier keeps the
/// reservation ahead of that. A small body reserves only a few KiB — a 1 MiB
/// floor would let ~128 tiny POSTs exhaust the default budget.
pub(super) fn estimated_scan_bytes(request: &RequestData) -> usize {
    let header_bytes: usize = request
        .headers
        .iter()
        .map(|(name, value)| name.len() + value.len())
        .sum();
    let body_bytes = request.inspection_body().map_or(0, |body| {
        if body.is_empty() {
            return 0;
        }
        let mut compressed = false;
        let mut zstd = false;
        for (name, value) in &request.headers {
            if name.eq_ignore_ascii_case("content-encoding") {
                for token in value.split(',').map(str::trim) {
                    zstd |= token.eq_ignore_ascii_case("zstd");
                    compressed |= zstd
                        || ["gzip", "x-gzip", "deflate"]
                            .iter()
                            .any(|s| token.eq_ignore_ascii_case(s));
                }
            }
        }
        let decoded = if compressed {
            crate::normalize::body::decompression_cap(body.len())
        } else {
            body.len()
        };
        // One decoder is active at a time. Account for a Zstd history
        // window even if the compressed request itself is only a few bytes.
        let window = if zstd { 1 << 23 } else { 0 };
        window + decoded.saturating_mul(8).clamp(4 * 1024, 4 * 1024 * 1024)
    });
    request
        .path
        .len()
        .saturating_add(request.query.len())
        .saturating_add(header_bytes)
        .saturating_add(body_bytes)
}

pub(super) struct ScanBudgetGuard(usize);

impl ScanBudgetGuard {
    pub(super) fn try_acquire(bytes: usize) -> Option<Self> {
        let limit = max_total_scan_bytes();
        let bytes = bytes.min(limit);
        let mut used = TOTAL_SCAN_USED.load(Ordering::Relaxed);
        loop {
            if used.saturating_add(bytes) > limit {
                return None;
            }
            match TOTAL_SCAN_USED.compare_exchange_weak(
                used,
                used + bytes,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self(bytes)),
                Err(current) => used = current,
            }
        }
    }
}

impl Drop for ScanBudgetGuard {
    fn drop(&mut self) {
        TOTAL_SCAN_USED.fetch_sub(self.0, Ordering::AcqRel);
    }
}
