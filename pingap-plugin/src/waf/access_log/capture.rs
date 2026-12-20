//! Bounded header and body-prefix capture with a process-wide byte budget.

use super::*;

/// Hard ceiling for the configured per-entry body capture, so a bad value
/// cannot turn the log store into a bandwidth sink.
const MAX_LOG_BODY_LIMIT: usize = 64 * 1024;

/// Upper bounds for the header snapshot kept per access log entry.
pub(in crate::waf) const MAX_LOG_HEADERS: usize = 64;
pub(in crate::waf) const MAX_LOG_HEADERS_BYTES: usize = 8 * 1024;

/// Caps the header snapshot kept for logging so a pathological exchange
/// cannot bloat the log store: at most [`MAX_LOG_HEADERS`] entries totalling
/// at most [`MAX_LOG_HEADERS_BYTES`] bytes. Values are stored verbatim —
/// including cookies and credentials — because incident response needs to
/// replay traffic (see the security note in `docs/api.md`).
pub(in crate::waf) fn cap_headers<'a>(
    headers: impl Iterator<Item = (String, &'a str)>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for (name, value) in headers.take(MAX_LOG_HEADERS) {
        total += name.len() + value.len();
        if total > MAX_LOG_HEADERS_BYTES {
            break;
        }
        out.push((name, value.to_string()));
    }
    out
}

/// Cap a header vector in place to the access-log limits.
///
/// Same selection as [`cap_headers`] (first `MAX_LOG_HEADERS` entries while
/// the running size stays within `MAX_LOG_HEADERS_BYTES`) but without
/// allocating a second vector: the request's header vector is moved into the
/// pending entry, so the cap is applied to that buffer directly.
pub(in crate::waf) fn cap_headers_in_place(
    mut headers: Vec<(String, String)>,
) -> Vec<(String, String)> {
    headers.truncate(MAX_LOG_HEADERS);
    let mut total = 0usize;
    let mut keep = 0usize;
    for (name, value) in &headers {
        total += name.len() + value.len();
        if total > MAX_LOG_HEADERS_BYTES {
            break;
        }
        keep += 1;
    }
    headers.truncate(keep);
    headers
}

/// Accumulates the request-body prefix kept for logging: at most `limit`
/// bytes plus a flag telling whether the kept prefix is shorter than the
/// body the data plane read. The full byte count is tracked regardless of
/// the limit, so the log can report the real size even when truncated.
pub(in crate::waf) struct LogBodyPrefix {
    pub(in crate::waf) limit: usize,
    pub(in crate::waf) body: Option<Vec<u8>>,
    pub(in crate::waf) size: u64,
    pub(in crate::waf) truncated: bool,
}

impl LogBodyPrefix {
    pub(in crate::waf) fn new(limit: usize) -> Self {
        Self {
            limit,
            body: None,
            size: 0,
            truncated: false,
        }
    }

    pub(in crate::waf) fn absorb(&mut self, chunk: &[u8]) {
        self.size += chunk.len() as u64;
        if self.limit == 0 {
            return;
        }
        let before = self.body.as_ref().map_or(0, Vec::len);
        let buf = self.body.get_or_insert_with(|| {
            Vec::with_capacity(chunk.len().min(self.limit))
        });
        // Overshoot is allowed here so a body of exactly `limit` bytes stays
        // untruncated; `finish` trims and flags afterwards.
        if buf.len() <= self.limit {
            buf.extend_from_slice(chunk);
        }
        let after = self.body.as_ref().map_or(0, Vec::len);
        if after > before {
            pingwaf_profiler::add_memory(
                pingwaf_profiler::Module::Log,
                (after - before) as i64,
            );
        }
    }

    pub(in crate::waf) fn finish(mut self) -> (Option<Vec<u8>>, u64, bool) {
        if let Some(buf) = self.body.as_mut()
            && buf.len() > self.limit
        {
            let removed = buf.len() - self.limit;
            buf.truncate(self.limit);
            self.truncated = true;
            if removed > 0 {
                pingwaf_profiler::add_memory(
                    pingwaf_profiler::Module::Log,
                    -(removed as i64),
                );
            }
        }
        // The prefix leaves this struct for the log entry; release the
        // module gauge before handing it over (`take` keeps the field so
        // `Drop` still runs on the remaining value).
        let held = self.body.as_ref().map_or(0, Vec::len);
        if held > 0 {
            pingwaf_profiler::add_memory(
                pingwaf_profiler::Module::Log,
                -(held as i64),
            );
        }
        (self.body.take(), self.size, self.truncated)
    }
}

impl Drop for LogBodyPrefix {
    fn drop(&mut self) {
        // A body abandoned mid-stream (client gone, upstream failed) still
        // has to give its bytes back to the module gauge.
        let held = self.body.as_ref().map_or(0, Vec::len);
        if held > 0 {
            pingwaf_profiler::add_memory(
                pingwaf_profiler::Module::Log,
                -(held as i64),
            );
        }
    }
}

/// Body prefixes held by the entries of [`PENDING_ACCESS`]. The entry cap
/// bounds the pool at 2048 exchanges; this bounds the bytes their request and
/// response prefixes pin (see [`LOG_BODY_BUDGET_BYTES`]). An entry whose
/// prefix does not fit keeps its facts and logs the body as truncated.
pub(in crate::waf) static PENDING_BODIES: BodyBudget =
    BodyBudget::new(LOG_BODY_BUDGET_BYTES);

/// One pending entry's share of a [`BodyBudget`]. Returned on drop, so the
/// bytes come back whichever path takes the entry out of the pool: shipped,
/// answered by the plugin, swept, or evicted.
pub(in crate::waf) struct BodyCharge {
    pub(in crate::waf) budget: &'static BodyBudget,
    pub(in crate::waf) held: usize,
    pub(in crate::waf) access_slot: bool,
}

impl BodyCharge {
    pub(in crate::waf) fn new(budget: &'static BodyBudget) -> Self {
        Self {
            budget,
            held: 0,
            access_slot: false,
        }
    }

    /// Charges `bytes` more. Returns false, charging nothing, when the pool's
    /// budget cannot take them.
    pub(in crate::waf) fn try_add(&mut self, bytes: usize) -> bool {
        let fits = self.budget.try_reserve(bytes);
        if fits {
            self.held += bytes;
        }
        fits
    }

    /// Gives back `bytes` of what this entry was charged.
    pub(in crate::waf) fn release(&mut self, bytes: usize) {
        let bytes = bytes.min(self.held);
        self.held -= bytes;
        self.budget.release(bytes);
    }
}

impl Drop for BodyCharge {
    fn drop(&mut self) {
        self.budget.release(self.held);
        if self.access_slot {
            ACCESS_SLOTS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Content types whose bodies are text-like and thus worth storing.
fn is_textual_content_type(value: &str) -> bool {
    let mime = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || matches!(
            mime.as_str(),
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-www-form-urlencoded"
        )
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
}

/// Whether the response body should be captured for the access log. Capture
/// is skipped when the outcome is knowable from the headers alone (HEAD,
/// bodyless statuses) or the bytes would not be replayable text (compressed
/// or binary payloads).
pub(in crate::waf) fn should_capture_response_body(
    method: &str,
    status: u16,
    response: &pingora::http::ResponseHeader,
) -> bool {
    if method == "HEAD" || status < 200 || status == 204 || status == 304 {
        return false;
    }
    if let Some(encoding) = response
        .headers
        .get("content-encoding")
        .and_then(|value| value.to_str().ok())
        && !encoding.is_empty()
        && !encoding.eq_ignore_ascii_case("identity")
    {
        return false;
    }
    if let Some(length) = response
        .headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        && length == 0
    {
        return false;
    }
    match response
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
    {
        Some(value) => is_textual_content_type(value),
        // Unknown payload: capture, best effort.
        None => true,
    }
}

/// The response's announced body size, used when the body itself was not
/// captured.
pub(in crate::waf) fn announced_body_size(
    response: &pingora::http::ResponseHeader,
) -> u64 {
    response
        .headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Body bytes kept per access log entry per direction, resolved from the
/// agent config; capped so a misconfiguration cannot bloat the log store.
pub(in crate::waf) fn log_body_limit() -> usize {
    PingWafAgent::instance()
        .map(|agent| agent.config.max_body_log_size.min(MAX_LOG_BODY_LIMIT))
        .unwrap_or(0)
}
