//! Pending exchanges. Emit each access entry at most once, including edge responses.

use super::*;

mod capture;
pub(super) use capture::*;

/// Request facts captured before inspection and held until the response
/// (and, when captured, its body) allows the access log to be emitted.
pub(super) struct PendingAccess {
    pub(super) site_id: String,
    pub(super) client_ip: String,
    pub(super) method: String,
    pub(super) scheme: String,
    pub(super) protocol: String,
    pub(super) host: String,
    pub(super) path: String,
    pub(super) query: String,
    pub(super) user_agent: String,
    pub(super) referer: String,
    pub(super) tls_version: String,
    pub(super) country_code: String,
    /// Autonomous system number of `client_ip`, resolved once in the request
    /// phase. 0 when the address is private/reserved, the embedded GeoIP
    /// database has no answer, or no agent is attached (the field is only
    /// collected for the log pipeline).
    pub(super) asn: u32,
    /// Who the request was made by, backfilled by the OIDC plugin once it has
    /// validated a session. Empty while the request is anonymous, and also
    /// when the site has no gate at all.
    ///
    /// The entry is created during the request phase, which runs *before* the
    /// OIDC plugin (an unauthenticated attacker is stopped without being sent
    /// to a provider), so this cannot be filled in at creation time.
    pub(super) user_identity: String,
    pub(super) request_headers: Vec<(String, String)>,
    pub(super) request_body: Option<Vec<u8>>,
    pub(super) request_body_size: u64,
    pub(super) request_body_truncated: bool,
    /// Body bytes the log keeps per direction, resolved from the agent
    /// config when the request arrived. 0 disables body capture.
    pub(super) body_limit: usize,
    /// What the body prefixes held here are charged against while the entry
    /// sits in the pool.
    pub(super) body_charge: BodyCharge,
    /// Response facts, present once `handle_response` held the entry back
    /// for body capture.
    pub(super) response: Option<ResponseFacts>,
    /// The request produced at least one security event (WAF verdict,
    /// body-inspection event, …). Such requests are always access-logged,
    /// even when the static-asset filter would skip the path.
    pub(super) waf_triggered: bool,
    /// A path exception skipped the challenge layer for this request.
    pub(super) path_bypasses_challenge: bool,
    /// A path exception skipped the rate-limit layer. The standalone challenge
    /// plugin shares its rate window with CC, so it must honour this too.
    pub(super) path_bypasses_rate_limit: bool,
    pub(super) start: Instant,
}

/// Response facts gathered before the access entry is emitted.
pub(super) struct ResponseFacts {
    pub(super) status_code: u32,
    /// Status the origin returned, or zero if the edge generated the response.
    pub(super) upstream_status: u32,
    pub(super) upstream_addr: String,
    pub(super) upstream_latency_ms: u64,
    pub(super) headers: Vec<(String, String)>,
    /// Prefix kept for the log; `None` when body capture was skipped.
    pub(super) body: Option<Vec<u8>>,
    /// Body bytes seen while streaming, or the announced content length when
    /// capture was skipped.
    pub(super) body_size: u64,
    /// Content length announced by the response headers. Fallback for
    /// `body_size` when the body streamed no bytes (HEAD, 204/304, entries
    /// swept before the body filter ran).
    pub(super) announced: u64,
    /// Whether the body prefix is worth keeping for the log, resolved once
    /// at the header phase. Byte counting is unconditional; this only gates
    /// storing body content.
    pub(super) capture_body: bool,
    /// The stream never finished; whatever arrived is all there was to log.
    pub(super) abandoned: bool,
    /// pingora cache phase for this response (`hit`/`miss`/…); empty when
    /// caching was not in play (plugin-generated answers, cache disabled).
    pub(super) cache_status: String,
}

impl ResponseFacts {
    /// Facts for a response the plugin generated itself (block page,
    /// challenge, rate limit); no upstream and no captured body.
    pub(super) fn generated(status_code: u32) -> Self {
        Self {
            status_code,
            upstream_status: 0,
            upstream_addr: String::new(),
            upstream_latency_ms: 0,
            headers: Vec::new(),
            body: None,
            body_size: 0,
            announced: 0,
            capture_body: false,
            abandoned: false,
            // A plugin-generated answer never consulted the cache.
            cache_status: String::new(),
        }
    }

    /// Facts for a response the plugin answers with, taken from the response
    /// itself: a blocked request is then as replayable in the log as a
    /// proxied one. The body is kept up to `limit` bytes.
    pub(super) fn from_generated(
        response: &HttpResponse,
        limit: usize,
    ) -> Self {
        let mut facts = Self::generated(response.status.as_u16() as u32);
        facts.headers =
            cap_headers(response.headers.iter().flatten().filter_map(
                |(name, value)| {
                    value
                        .to_str()
                        .ok()
                        .map(|value| (name.as_str().to_string(), value))
                },
            ));
        facts.absorb(&response.body, limit);
        facts
    }

    /// Absorbs one streamed chunk, keeping at most `limit` bytes.
    pub(super) fn absorb(&mut self, chunk: &[u8], limit: usize) {
        self.body_size += chunk.len() as u64;
        if limit == 0 {
            return;
        }
        let buf = self
            .body
            .get_or_insert_with(|| Vec::with_capacity(chunk.len().min(limit)));
        if buf.len() < limit {
            let room = limit - buf.len();
            buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        }
    }

    /// Absorbs one streamed chunk for an entry still held in the pending
    /// pool, charging the bytes it keeps against the pool's body budget.
    ///
    /// When the budget cannot take them, capture stops for the rest of the
    /// response: what was kept so far stays, and the log marks the body as
    /// truncated. Byte counting carries on regardless.
    pub(super) fn absorb_held(
        &mut self,
        chunk: &[u8],
        limit: usize,
        charge: &mut BodyCharge,
    ) {
        let limit = if self.capture_body { limit } else { 0 };
        let kept = self.body.as_ref().map_or(0, Vec::len);
        let wanted = chunk.len().min(limit.saturating_sub(kept));
        if wanted > 0 && !charge.try_add(wanted) {
            self.capture_body = false;
            // An empty prefix (rather than none) is what makes `truncated`
            // report a body that was there but not kept.
            self.body.get_or_insert_with(Vec::new);
            self.body_size += chunk.len() as u64;
            return;
        }
        self.absorb(chunk, limit);
    }

    /// Whether the kept prefix is shorter than the body it came from.
    pub(super) fn truncated(&self) -> bool {
        self.abandoned
            || self
                .body
                .as_ref()
                .is_some_and(|body| (body.len() as u64) < self.body_size)
    }
}

/// Copy the request facts into the pending entry.
///
/// Used by the cold paths that answer before the body stage: they still hold
/// the `RequestData` (and return right after), so the facts are copied rather
/// than moved. The hot path uses [`backfill_pending_facts_owned`] instead.
pub(super) fn backfill_pending_facts(request_id: &str, request: &RequestData) {
    let Some(mut pending) = PENDING_ACCESS.get_mut(request_id) else {
        return;
    };
    pending.client_ip = request.client_ip.clone();
    pending.method = request.method.clone();
    pending.scheme = request.scheme.clone();
    pending.protocol = request.protocol.clone();
    pending.path = request.path.clone();
    pending.country_code = request.country_code.clone().unwrap_or_default();
    if request.llm_route.is_some() {
        return;
    }
    pending.query = request.query.clone();
    pending.request_headers = cap_headers(
        request
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str())),
    );
}

/// Move the request facts into the pending entry.
///
/// The request is not handed to the body stage, so the access log can own the
/// strings: the copy made at registration (needed only when the body stage
/// keeps a second `RequestData`) is skipped entirely, and the header vector is
/// capped in place instead of cloned.
pub(super) fn backfill_pending_facts_owned(
    request_id: &str,
    request: RequestData,
) {
    let Some(mut pending) = PENDING_ACCESS.get_mut(request_id) else {
        return;
    };
    pending.client_ip = request.client_ip;
    pending.method = request.method;
    pending.scheme = request.scheme;
    pending.protocol = request.protocol;
    pending.path = request.path;
    pending.country_code = request.country_code.unwrap_or_default();
    if request.llm_route.is_some() {
        return;
    }
    pending.query = request.query;
    pending.request_headers = cap_headers_in_place(request.headers);
}

/// How long a request may sit between `handle_request` and the end of its
/// response body before the pending entry counts as abandoned.
pub const PENDING_ACCESS_SWEEP_TTL: Duration = Duration::from_secs(45);
/// Orphaned entries (e.g. upstream connect failures that bypass
/// `handle_response`) are evicted once they outlive this window.
pub(super) const PENDING_ACCESS_TTL: Duration = Duration::from_secs(60);

/// Outstanding request-facts entries are capped: each carries up to 64 KiB
/// of body prefix (and header vectors), so an unbounded map is a direct
/// OOM lever on a small host. At the cap expired entries are evicted first;
/// if it is still full the enrichment for the new request is dropped — every
/// consumer treats a missing entry as a no-op, so the request itself is
/// unaffected. (2026-10-17 audit: the old 65536-entry threshold allowed
/// hundreds of MB of retained bodies under a slow-upstream flood.)
const PENDING_ACCESS_MAX_ENTRIES: usize = 2048;

pub(super) static PENDING_ACCESS: LazyLock<DashMap<String, PendingAccess>> =
    LazyLock::new(DashMap::new);

static ACCESS_SLOTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static ACCESS_SWEEP: AtomicU64 = AtomicU64::new(0);

pub(super) fn register_pending_access(
    request_id: &str,
    mut pending: PendingAccess,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let reserve = || {
        ACCESS_SLOTS
            .try_update(Relaxed, Relaxed, |n| {
                (n < PENDING_ACCESS_MAX_ENTRIES).then_some(n + 1)
            })
            .is_ok()
    };
    if !reserve() {
        let now = unix_now();
        let last = ACCESS_SWEEP.load(Relaxed);
        if now.saturating_sub(last) < 5
            || ACCESS_SWEEP
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_err()
        {
            return;
        }
        PENDING_ACCESS.retain(|_, v| v.start.elapsed() < PENDING_ACCESS_TTL);
        if !reserve() {
            return;
        }
    }
    pending.body_charge.access_slot = true;
    PENDING_ACCESS.insert(request_id.to_string(), pending);
}

/// Flags the pending access entry as security-relevant. Every path that
/// writes a security event for the request funnels through here, so the
/// static-asset access-log filter can keep those entries no matter what the
/// path looks like. A missing entry is fine: plugin-generated answers (block
/// and challenge pages) remove the entry before answering and are never
/// filtered in the first place.
pub(super) fn mark_waf_triggered(request_id: &str) {
    if let Some(mut entry) = PENDING_ACCESS.get_mut(request_id) {
        entry.waf_triggered = true;
    }
}

/// Whether a path exception in force for this request skips the challenge
/// layer. The challenge plugin consults this instead of re-deriving the
/// site's exception list: it runs as its own plugin with no site-rule
/// context, and the WAF has already stamped the request id and resolved the
/// exception by the time it runs. A no-op when the entry is gone.
pub fn pending_path_bypasses_challenge(request_id: &str) -> bool {
    PENDING_ACCESS
        .get(request_id)
        .is_some_and(|entry| entry.path_bypasses_challenge)
}

/// Whether a path exception skipped the rate-limit layer for this request.
pub fn pending_path_bypasses_rate_limit(request_id: &str) -> bool {
    PENDING_ACCESS
        .get(request_id)
        .is_some_and(|entry| entry.path_bypasses_rate_limit)
}

/// Backfills the request-body facts of a pending access entry once the
/// request-body filter has seen the body. A no-op when the entry is gone
/// (the request was already answered or swept).
///
/// The prefix is charged against the pool's body budget. When it does not
/// fit, the entry records the size and logs the body as truncated instead.
pub(super) fn amend_pending_access_body(
    request_id: &str,
    body: Option<Vec<u8>>,
    size: u64,
    truncated: bool,
) {
    if let Some(mut entry) = PENDING_ACCESS.get_mut(request_id) {
        let entry = &mut *entry;
        if let Some(replaced) = entry.request_body.take() {
            entry.body_charge.release(replaced.len());
        }
        let offered = body.as_ref().is_some_and(|bytes| !bytes.is_empty());
        let kept = body.filter(|bytes| entry.body_charge.try_add(bytes.len()));
        entry.request_body_truncated = truncated || (offered && kept.is_none());
        entry.request_body = kept;
        entry.request_body_size = size;
    }
}

/// Records who the request is from on the pending access entry.
///
/// Called by the OIDC plugin once a session has been validated, which happens
/// after this entry was created: the WAF runs first in the chain. A no-op when
/// the entry is gone (already answered or swept), which is why the caller does
/// not depend on it.
pub fn amend_pending_access_identity(request_id: &str, identity: &str) {
    if identity.is_empty() {
        return;
    }
    if let Some(mut entry) = PENDING_ACCESS.get_mut(request_id) {
        entry.user_identity = identity.to_string();
    }
}

/// The identity to log, preferring what the context holds.
///
/// The pending entry is written by the OIDC plugin in the *request* phase and
/// read back here in the *response* phase, which makes it the more fragile of
/// the two paths — anything that changes the request id in between orphans the
/// write (the entry is keyed on it). The context is the same value the
/// security-event path already reads successfully, so it is consulted again
/// here and wins when it has something to say: the identity is then logged
/// even if the amendment never landed.
pub(super) fn identity_from(ctx: &Ctx, amended: String) -> String {
    match ctx.state.user_identity.clone() {
        Some(identity) if !identity.is_empty() => identity,
        _ => amended,
    }
}

/// Ships, or drops, entries whose exchange never completed: a client that
/// vanished mid-body (or an upstream that died before responding) would
/// otherwise leave its entry behind forever. Entries that already hold
/// response facts are logged with what arrived; the rest are dropped. Runs
/// off the data plane's periodic task.
pub fn sweep_stale_access(ttl: Duration) -> usize {
    let expired: Vec<String> = PENDING_ACCESS
        .iter()
        .filter(|entry| entry.value().start.elapsed() >= ttl)
        .map(|entry| entry.key().clone())
        .collect();
    let agent = PingWafAgent::instance();
    let mut swept = 0;
    for request_id in expired {
        let Some((_, mut pending)) = PENDING_ACCESS.remove(&request_id) else {
            continue;
        };
        swept += 1;
        let Some(agent) = agent.as_ref() else {
            continue;
        };
        if let Some(mut facts) = pending.response.take() {
            if should_skip_access_log(agent, &pending) {
                continue;
            }
            facts.abandoned = true;
            emit_access(agent, &request_id, pending, facts);
        }
    }
    // Body-staging entries expire on their own deadline, not on a second,
    // longer timer. `created_at + ttl` used to remove them silently before
    // the deadline branch could run, so a client that sent headers and then
    // waited got an uninspected body with no event. The tombstone makes a
    // late chunk fail closed instead of flowing through.
    let now = Instant::now();
    SWEPT_BODIES.retain(|_, expires| *expires > now);
    let expired_bodies: Vec<String> = DEFERRED_BODY
        .iter()
        .filter(|entry| now >= entry.value().deadline)
        .map(|entry| entry.key().clone())
        .collect();
    for request_id in &expired_bodies {
        let Some((_, body)) = DEFERRED_BODY.remove(request_id) else {
            continue;
        };
        if !body.inspect || body.passthrough {
            continue;
        }
        warn!(
            request_id = %request_id,
            "body stage expired; a late chunk will be rejected"
        );
        SWEPT_BODIES.insert(request_id.clone(), now + Duration::from_secs(300));
    }
    LAZY_WAF_STAGE.retain(|_, (created, _)| created.elapsed() < ttl);
    swept + expired_bodies.len()
}

/// Emit an access log entry, either when the response is complete or
/// immediately for plugin-generated responses (which never reach
/// `handle_response`).
pub(super) fn emit_access(
    agent: &PingWafAgent,
    request_id: &str,
    mut pending: PendingAccess,
    response: ResponseFacts,
) {
    // Header rules can name credentials. Avoid exposing their values in
    // replayable access entries, even when a rule only monitors the request.
    if pending.waf_triggered
        && let Some(site) = agent.get_rules_for_site(&pending.site_id)
        && let Some((config, _)) = site.http_defense()
        && let Some(filter) =
            config.headers.as_ref().filter(|h| h.mode != "off")
    {
        for rule in &filter.rules {
            pending
                .request_headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case(&rule.name));
            if rule.name.eq_ignore_ascii_case("user-agent") {
                pending.user_agent.clear();
            }
            if rule.name.eq_ignore_ascii_case("referer") {
                pending.referer.clear();
            }
        }
    }
    let total_latency_ms = pending.start.elapsed().as_millis() as u64;
    let response_body_truncated = response.truncated();
    // Streaming counts the real bytes; the announced content length only
    // fills in when nothing streamed (HEAD, 204/304, swept entries).
    let response_size = if response.body_size > 0 {
        response.body_size
    } else {
        response.announced
    };
    agent.log_access(AccessLogEntry {
        site_id: pending.site_id,
        request_id: request_id.to_string(),
        client_ip: pending.client_ip,
        method: pending.method,
        scheme: pending.scheme,
        host: pending.host,
        path: pending.path,
        query_string: pending.query,
        protocol: pending.protocol,
        status_code: response.status_code,
        response_size,
        upstream_addr: response.upstream_addr,
        upstream_latency_ms: response.upstream_latency_ms,
        upstream_status: response.upstream_status,
        total_latency_ms,
        cache_status: response.cache_status.clone(),
        user_agent: pending.user_agent,
        referer: pending.referer,
        tls_version: pending.tls_version,
        country_code: pending.country_code,
        asn: pending.asn,
        user_identity: pending.user_identity,
        request_headers: pending.request_headers,
        request_body: pending.request_body,
        request_body_size: pending.request_body_size,
        request_body_truncated: pending.request_body_truncated,
        response_headers: response.headers,
        response_body: response.body,
        response_body_size: response_size,
        response_body_truncated,
    });
}

/// Whether the request path looks like a static asset: the last path
/// segment's extension (after the final dot, case-insensitive, query and
/// fragment stripped) is one of the configured suffixes.
pub(super) fn is_static_path(path: &str, suffixes: &[String]) -> bool {
    if suffixes.is_empty() {
        return false;
    }
    let clean = path.split(['?', '#']).next().unwrap_or(path);
    let Some((_, ext)) = clean.rsplit_once('.') else {
        return false;
    };
    // An extension must not contain separators or be empty.
    if ext.is_empty() || ext.contains('/') {
        return false;
    }
    let ext = ext.to_lowercase();
    suffixes.iter().any(|s| s == &ext)
}

/// Skip decision for a proxied request's access entry: only when the
/// deployment switched static-asset filtering on, the path is static, and
/// the request produced no security event. Everything else — the filter off,
/// an unknown suffix list, a WAF event, or an old control plane that never
/// sent `log_settings` — logs as before (fail-open).
pub(super) fn should_skip_access_log(
    agent: &PingWafAgent,
    pending: &PendingAccess,
) -> bool {
    let Some(settings) = agent.log_settings() else {
        return false;
    };
    if !settings.skip_static_access_logs() {
        return false;
    }
    if pending.waf_triggered {
        return false;
    }
    is_static_path(&pending.path, &settings.static_suffixes)
}

/// Emits the access entry for a response the plugin answers with itself. The
/// entry records what the client is about to receive — status, headers and
/// truncated body — so a blocked or challenged request is as replayable in
/// the log as a proxied one.
pub(super) fn emit_generated_access(
    agent: Option<&Arc<PingWafAgent>>,
    request_id: &str,
    response: &HttpResponse,
) {
    let Some(agent) = agent else {
        return;
    };
    let Some((_, pending)) = PENDING_ACCESS.remove(request_id) else {
        return;
    };
    let limit = pending.body_limit;
    emit_access(
        agent,
        request_id,
        pending,
        ResponseFacts::from_generated(response, limit),
    );
}

/// Emits the access entry for a response the standalone challenge plugin
/// answered itself (L3-005). The regular WAF pipeline registers the pending
/// access facts itself, but the challenge plugin can respond on a request
/// whose facts were never registered — without this the 503/403 it served
/// never appeared in `analytics/status-codes`. Reuses an existing pending
/// entry when the WAF plugin already made one; otherwise rebuilds the facts
/// from the session.
/// The clearance cookie uses a host, whereas log shipping requires the
/// synced site UUID. Resolve it before logging gate decisions. Verification
/// retries have no registered request and must not consume pending entries.
pub(crate) fn emit_challenge_access(
    session: &Session,
    ctx: &Ctx,
    site_id: &str,
    client_ip: &str,
    response: &HttpResponse,
) {
    let req = session.req_header();
    let verify =
        req.uri.path() == VERIFY_ENDPOINT && req.method == http::Method::POST;
    emit_challenge_record(session, ctx, site_id, client_ip, response, verify);
}

/// Confirmation can take place on the original page. Never capture the
/// ticket, clearance, redirect query or other headers for this exchange.
pub(crate) fn emit_verification_access(
    session: &Session,
    ctx: &Ctx,
    site_id: &str,
    client_ip: &str,
    response: &HttpResponse,
) {
    emit_challenge_record(session, ctx, site_id, client_ip, response, true);
}

fn emit_challenge_record(
    session: &Session,
    ctx: &Ctx,
    site_id: &str,
    client_ip: &str,
    response: &HttpResponse,
    verify: bool,
) {
    let Some(agent) = PingWafAgent::instance() else {
        return;
    };
    let Some(request_id) = ctx.state.request_id.clone() else {
        return;
    };
    let req_header = session.req_header();
    let Some(rules) = agent.get_rules_for_domain(site_id) else {
        return;
    };
    let country = lookup_country(client_ip).unwrap_or_default();
    if !verify {
        let is_challenge =
            response.status == http::StatusCode::SERVICE_UNAVAILABLE;
        agent.log_security_event(SecurityEvent {
            site_id: rules.site_id.to_string(),
            request_id: request_id.clone(),
            client_ip: client_ip.into(),
            method: req_header.method.as_str().into(),
            scheme: if ctx.conn.tls_version.is_some() {
                "https"
            } else {
                "http"
            }
            .into(),
            protocol: format!("{:?}", req_header.version),
            host: site_id.to_owned(),
            path: req_header.uri.path().into(),
            query_string: String::new(),
            rule_id: "cc_gate".into(),
            enforced_rule_id: "cc_gate".into(),
            rule_name: "CC protection".into(),
            event_type: "challenge".into(),
            action: if is_challenge { "challenge" } else { "block" }.into(),
            score: 0,
            details: "CC gate".into(),
            response_status: response.status.as_u16() as u32,
            user_agent: req_header
                .headers
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .into(),
            country_code: country.clone(),
            matched_tags: Vec::new(),
            user_identity: String::new(),
        });
        if PENDING_ACCESS.contains_key(&request_id) {
            emit_generated_access(Some(&agent), &request_id, response);
            return;
        }
    }
    // An address change produces two POSTs under the page's request ID.
    // Correlate their addresses and statuses without retaining the proof,
    // fingerprint, redirect, cookies or the replacement nonce.
    let metadata_only = verify || ctx.state.llm_gateway;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut user_agent = String::new();
    let mut referer = String::new();
    for (name, value) in req_header.headers.iter().filter(|_| !metadata_only) {
        let Ok(v) = value.to_str() else {
            continue;
        };
        match name.as_str() {
            "user-agent" => user_agent = v.to_string(),
            "referer" => referer = v.to_string(),
            _ => {},
        }
        headers.push((name.as_str().to_string(), v.to_string()));
    }
    let scheme = if ctx.conn.tls_version.is_some() {
        "https"
    } else {
        "http"
    };
    let protocol = match req_header.version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };
    let pending = PendingAccess {
        site_id: rules.site_id.to_string(),
        client_ip: client_ip.to_string(),
        method: req_header.method.as_str().to_string(),
        scheme: scheme.to_string(),
        protocol: protocol.to_string(),
        host: get_host(req_header).unwrap_or_default(),
        path: req_header.uri.path().to_string(),
        query: if metadata_only {
            String::new()
        } else {
            req_header.uri.query().unwrap_or_default().to_string()
        },
        user_agent,
        referer,
        tls_version: ctx
            .conn
            .tls_version
            .clone()
            .unwrap_or_default()
            .to_string(),
        country_code: country,
        asn: client_ip
            .parse()
            .ok()
            .and_then(lookup_asn_addr)
            .unwrap_or(0),
        // Filled in by the OIDC plugin when a session names the caller; this
        // response is generated before that plugin runs.
        user_identity: String::new(),
        request_headers: cap_headers(
            headers
                .iter()
                .map(|(name, value)| (name.clone(), value.as_str())),
        ),
        request_body: None,
        request_body_size: 0,
        request_body_truncated: false,
        body_limit: if metadata_only { 0 } else { log_body_limit() },
        body_charge: BodyCharge::new(&PENDING_BODIES),
        response: None,
        waf_triggered: false,
        // This entry is built for a response the plugin generated itself —
        // the request-phase exception evaluation never ran for it.
        path_bypasses_challenge: false,
        path_bypasses_rate_limit: false,
        start: Instant::now(),
    };
    let facts = if verify {
        let mut facts =
            ResponseFacts::generated(response.status.as_u16().into());
        facts.body_size = response.body.len() as u64;
        facts
    } else {
        ResponseFacts::from_generated(response, pending.body_limit)
    };
    emit_access(&agent, &request_id, pending, facts);
}
