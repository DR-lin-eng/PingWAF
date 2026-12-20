//! Timing information and edge mitigation markers.

use super::*;

/// Builds a Cloudflare-style `Server-Timing` value for a response the WAF
/// handled: `waf`, `upstream` (when the origin was contacted), `cache` (when
/// caching is enabled) and `total`.
pub(super) fn server_timing_value(
    waf_ms: u64,
    upstream_ms: Option<u64>,
    cache_status: &str,
    total_ms: u64,
) -> String {
    let mut parts = vec![format!("waf;dur={waf_ms}")];
    if let Some(upstream_ms) = upstream_ms {
        parts.push(format!("upstream;dur={upstream_ms}"));
    }
    if !cache_status.is_empty() {
        parts.push(format!("cache;desc=\"{cache_status}\""));
    }
    parts.push(format!("total;dur={total_ms}"));
    parts.join(", ")
}

/// Appends our timings to an existing `Server-Timing` header instead of
/// overwriting one the origin set.
pub(super) fn merge_server_timing(
    existing: Option<&str>,
    value: &str,
) -> String {
    match existing.filter(|existing| !existing.is_empty()) {
        Some(existing) => format!("{value}, {existing}"),
        None => value.to_string(),
    }
}

/// Cache phase worth exposing in `Server-Timing`.
///
/// Early request phases (`uninitialized`, `key`) are omitted: a block page
/// served before any cache decision must not claim a cache state, and the
/// documented value set stays limited to the four final phases.
pub(super) fn cache_timing_desc(session: &Session) -> &'static str {
    if !session.cache.enabled() {
        return "";
    }
    match session.cache.phase().as_str() {
        "hit" => "hit",
        "miss" => "miss",
        "bypass" => "bypass",
        "expired" => "expired",
        _ => "",
    }
}

/// Request-phase time the WAF plugin spent on this request, as recorded by the
/// proxy's plugin runner (`pingwaf:waf`).
pub(super) fn waf_processing_ms(ctx: &Ctx) -> u64 {
    ctx.features
        .as_ref()
        .and_then(|features| features.plugin_processing_times.as_ref())
        .map(|times| {
            times
                .iter()
                .filter(|(name, _)| {
                    name.as_ref() == "waf" || name.ends_with(":waf")
                })
                .map(|(_, time)| u64::from(*time))
                .sum()
        })
        .unwrap_or(0)
}

/// Stamps a WAF-generated response (block, challenge, rate limit, auth page)
/// with the same timing header a proxied response carries.
pub(super) fn with_server_timing(
    mut response: HttpResponse,
    ctx: &Ctx,
    session: &Session,
    started: Instant,
) -> HttpResponse {
    // The body phase starts its clock late; fall back to the plugin time the
    // proxy recorded during the request phase.
    let waf_ms =
        (started.elapsed().as_millis() as u64).max(waf_processing_ms(ctx));
    let value = server_timing_value(
        waf_ms,
        None,
        cache_timing_desc(session),
        ctx.timing.created_at.elapsed().as_millis() as u64,
    );
    if ctx.state.llm_gateway && response.body.is_empty() {
        response = gateway::api_error(
            response,
            ctx.state.request_id.as_deref().unwrap_or_default(),
        );
    }
    insert_server_timing(&mut response, &value);
    response
}

/// Merges a timing value into an `HttpResponse`, which keeps a header vector
/// rather than a `HeaderMap`.
pub(super) fn insert_server_timing(response: &mut HttpResponse, value: &str) {
    let headers = response.headers.get_or_insert_with(Vec::new);
    match headers
        .iter_mut()
        .find(|(name, _)| name.as_str() == "server-timing")
    {
        Some((_, existing)) => {
            let merged = merge_server_timing(existing.to_str().ok(), value);
            if let Ok(parsed) = http::HeaderValue::from_str(&merged) {
                *existing = parsed;
            }
        },
        None => {
            if let Ok(parsed) = http::HeaderValue::from_str(value) {
                headers.push((
                    http::header::HeaderName::from_static("server-timing"),
                    parsed,
                ));
            }
        },
    }
}

/// Header the WAF and every other edge defence stamps on a response they
/// generated, so a visitor (or the site owner reading a report) can tell a
/// PingWAF block from an upstream 403 that happens to carry the same status
/// code. Mirrors Cloudflare's `cf-mitigated`.
pub(super) const MITIGATED_HEADER: &str = "x-pingwaf-mitigated";

/// Adds the mitigation marker to a response the WAF itself produced.
///
/// [`block_page`](crate::challenge::block_page) already stamps it; this is the
/// single choke point the WAF verdict paths go through, so a future response
/// builder cannot drop the marker (D26). The value is a fixed vocabulary word
/// — `block` or `challenge` — and never carries a rule id, rule name or any
/// other detail, so the header cannot leak what matched.
pub(super) fn stamp_mitigated(
    mut response: HttpResponse,
    challenge: bool,
) -> HttpResponse {
    let value = if challenge { "challenge" } else { "block" };
    let header = (
        HeaderName::from_static(MITIGATED_HEADER),
        HeaderValue::from_static(value),
    );
    let headers = response.headers.get_or_insert_with(Vec::new);
    // Replace rather than append, so a marker set by the page builder cannot
    // end up duplicated on the wire.
    headers.retain(|(name, _)| name.as_str() != MITIGATED_HEADER);
    headers.push(header);
    response
}
