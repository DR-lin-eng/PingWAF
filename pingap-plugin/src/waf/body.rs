//! Withhold request bodies until inspection, timeout or the configured size cap.

use super::*;

/// The verdict context a deferred body needs once its bytes are complete:
/// snapshotted in the request phase, consumed by the request-body filter.
pub(super) struct DeferredVerdict {
    pub(super) choice: EngineChoice,
    pub(super) context: Option<Arc<SiteContext>>,
    pub(super) observe: bool,
    /// A path exception skipped the challenge layer for this request, so a
    /// Challenge verdict from the body phase must not serve a challenge page.
    pub(super) skip_challenge: bool,
    /// The header phase already decided Block/Challenge, but the body-based
    /// allow rule may flip it. Used as a fail-closed fallback if the body
    /// stage times out or never reaches the final verdict.
    pub(super) header_block: bool,
    pub(super) site_id: String,
    pub(super) host: String,
    pub(super) request_data: RequestData,
}

/// Per-request body staging: chunks the request-body filter withholds
/// from the upstream until the client is done, so the engine can inspect
/// the complete body before a single byte reaches the source. Entries
/// live in `DEFERRED_BODY` keyed by request id, are removed on completion
/// and swept when a request dies mid-exchange.
pub(super) struct DeferredBody {
    /// Bytes withheld from the upstream so far.
    pub(super) buffer: BytesMut,
    /// Once the staged body passed the inspection cap the rest flows
    /// upstream untouched (only the prefix is inspected) — the old retry
    /// buffer silently lost those bytes instead.
    pub(super) passthrough: bool,
    /// Whether the engine runs on this body at completion; `false` for
    /// log-capture-only requests.
    pub(super) inspect: bool,
    /// Access-log body prefix capture.
    pub(super) log_prefix: LogBodyPrefix,
    /// `Some` for inspect entries: everything the completion-time verdict
    /// needs, snapshotted in the request phase.
    pub(super) deferred: Option<DeferredVerdict>,
    pub(super) created_at: Instant,
    /// Fail-open deadline: past this instant the staged (and any further)
    /// body is released to the upstream un-inspected, so a client dripping
    /// bytes slowly cannot hold the upstream connection forever.
    pub(super) deadline: Instant,
}

/// Whether a request whose scan surface was truncated must be answered `413`.
///
/// Three exemptions, each with a reason: a `block` verdict keeps its own path
/// (the block page says more), observation mode never blocks, and the policy
/// has to actually ask for rejection. Truncation is otherwise the
/// "pad past the inspection surface" bypass, so the default answer is yes.
pub(super) fn truncated_request_rejects(
    policy: TruncatedBodyPolicy,
    stage: BodyStagePolicy,
    action_is_block: bool,
    observe: bool,
) -> bool {
    !observe
        && !action_is_block
        && (policy == TruncatedBodyPolicy::Reject
            || stage == BodyStagePolicy::Strict)
}

/// Whether a body-stage failure may reject the request.
///
/// Observation mode promises "record, never block", so a site in it releases
/// what it staged and lets the request through even under `strict`. The
/// decision is a pure function so both body-stage rejections
/// (`408` on the stage deadline, `413` on the inspection cap) share one rule
/// and one test.
pub(super) fn body_stage_rejects(
    policy: BodyStagePolicy,
    observing: bool,
) -> bool {
    policy == BodyStagePolicy::Strict && !observing
}

/// Hard ceiling for the withheld-body stage, applied on top of the
/// configured stage timeout: a slow-drip client must not pin an upstream
/// connection longer than this even with a generous read timeout.
pub(super) const DEFERRED_BODY_MAX_STAGE_SECS: u64 = 30;

/// Resolves the withheld-body stage deadline: the smaller of the
/// configured timeout (mirroring the site's `downstream_read_timeout`)
/// and the hard 30s ceiling; unset means 30s.
///
/// Relation to [`effective_body_stage_timeout`]: both resolve a withheld-
/// body timeout under the same 30s ceiling, but they source different
/// inputs — this one takes the site's downstream read timeout as a
/// `Duration`, the other resolves site vs. global plugin conf in whole
/// seconds. They are deliberately kept separate: merging them would need
/// a shared mutable resolution site or a wider config-summarizing type.
pub(super) fn stage_deadline_timeout(configured: Option<Duration>) -> Duration {
    configured
        .unwrap_or(Duration::from_secs(DEFERRED_BODY_MAX_STAGE_SECS))
        .min(Duration::from_secs(DEFERRED_BODY_MAX_STAGE_SECS))
}

/// Resolves the seconds a withheld-body stage may run for one request.
///
/// The site value wins; the plugin's global conf value is the fallback and
/// "neither" means the 30s default. A 0 site value counts as unset (the
/// proto defines it that way), and anything above the 30s ceiling is
/// clamped. Pure so the per-site resolution is unit-testable.
pub(super) fn effective_body_stage_timeout(
    site: Option<u32>,
    global: Option<i64>,
) -> u32 {
    let max = DEFERRED_BODY_MAX_STAGE_SECS as u32;
    let resolve = |secs: Option<u64>| {
        secs.filter(|v| *v > 0)
            .map_or(max, |v| v.min(max as u64) as u32)
    };
    // A 0 site value means "unset" on the wire: fall back to the global
    // conf, else the 30s default.
    let site = site.filter(|v| *v > 0);
    match site {
        Some(site) => resolve(Some(site as u64)),
        None => resolve(global.map(|g| g.max(0) as u64)),
    }
}

/// Concurrent withheld-body staging is capped: each entry may hold the whole
/// inspect window (up to `max_body_size`, megabytes). Past the cap the
/// request is not staged at all — its body flows to the upstream untouched
/// (fail-open), the same outcome as the inspect timeout.
const DEFERRED_BODY_MAX_ENTRIES: usize = 1024;

/// Hard ceiling for bytes held by all deferred body stages. The entry limit
/// is derived from this and the configured per-request cap: with an 8 MiB
/// cap at most 8 bodies are staged, instead of the old 1024 × 8 MiB worst
/// case (~8 GiB) that the fixed entry count allowed.
const DEFERRED_BODY_MAX_BYTES: usize = 64 * 1024 * 1024;

pub(super) fn deferred_body_max_entries(max_body_size: usize) -> usize {
    (DEFERRED_BODY_MAX_BYTES / max_body_size.max(1))
        .clamp(1, DEFERRED_BODY_MAX_ENTRIES)
}

pub(super) static DEFERRED_BODY: LazyLock<DashMap<String, DeferredBody>> =
    LazyLock::new(DashMap::new);

/// Request ids whose staged body expired before it finished. A chunk that
/// arrives afterwards must be rejected, not passed upstream uninspected.
pub(super) static SWEPT_BODIES: LazyLock<DashMap<String, Instant>> =
    LazyLock::new(DashMap::new);

/// Verdict snapshots parked for requests whose body cannot be predicted from
/// the headers — h2/h3 GET/HEAD carry a body with neither `Content-Length`
/// nor `Transfer-Encoding`, and the body is delimited by END_STREAM. The
/// entry is created only when the first chunk actually arrives, so a bodyless
/// GET never pays for a staging slot.
pub(super) static LAZY_WAF_STAGE: LazyLock<
    DashMap<String, (Instant, DeferredVerdict)>,
> = LazyLock::new(DashMap::new);

/// Upper bound on parked verdicts, so a flood of bodyless h2 GETs cannot turn
/// the lazy table into an unbounded map.
pub(super) const LAZY_WAF_STAGE_MAX: usize = 4096;

/// Decides what happens to one streaming body chunk. Pure so the staging
/// state machine is unit-testable without a proxy session.
///
/// * `Withhold` — the chunk was absorbed into `buffer` and must not reach
///   the upstream: the caller replaces the outgoing body with an empty
///   chunk (pingora skips empty chunks entirely — never `None`, which
///   signals end of body and would truncate the upstream request).
/// * `Flush(bytes)` — the cap was hit with this chunk: inspect `buffer`
///   (now holding the prefix plus this chunk) once, then hand these bytes
///   upstream and let the rest through.
/// * `PassThrough` — staging is off (log-capture-only entry, or already
///   past the cap): leave the chunk as-is.
pub(super) fn stage_chunk(
    cap: usize,
    inspect: bool,
    passthrough: &mut bool,
    buffer: &mut BytesMut,
    chunk: Option<&[u8]>,
) -> StageAction {
    if !inspect || *passthrough {
        return StageAction::PassThrough;
    }
    if let Some(chunk) = chunk {
        buffer.extend_from_slice(chunk);
    }
    if buffer.len() > cap {
        *passthrough = true;
        StageAction::Flush(std::mem::take(buffer).freeze())
    } else {
        StageAction::Withhold
    }
}

/// The per-chunk decision [`stage_chunk`] returns.
pub(super) enum StageAction {
    Withhold,
    Flush(Bytes),
    PassThrough,
}

/// Security event for a body that was only partly inspected.
///
/// The prefix cap is a deliberate trade-off, but it must be visible: without
/// this event an operator cannot tell "checked and clean" from "checked the
/// first 64 KiB and forwarded the rest".
fn body_prefix_event(
    dv: &DeferredVerdict,
    request_id: &str,
    details: &str,
) -> SecurityEvent {
    SecurityEvent {
        site_id: dv.site_id.clone(),
        request_id: request_id.to_string(),
        client_ip: dv.request_data.client_ip.clone(),
        method: dv.request_data.method.clone(),
        scheme: dv.request_data.scheme.clone(),
        protocol: dv.request_data.protocol.clone(),
        host: dv.host.clone(),
        path: dv.request_data.path.clone(),
        query_string: dv.request_data.query.clone(),
        rule_id: String::new(),
        enforced_rule_id: String::new(),
        rule_name: String::new(),
        event_type: "body_prefix_only".to_string(),
        action: "pass".to_string(),
        score: 0,
        details: details.to_string(),
        response_status: 0,
        user_agent: dv
            .request_data
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default(),
        country_code: dv.request_data.country_code.clone().unwrap_or_default(),
        matched_tags: Vec::new(),
        user_identity: String::new(),
    }
}

impl WafPlugin {
    pub(super) fn inspect_body_chunk(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<Option<HttpResponse>> {
        let Some(request_id) = ctx.state.request_id.clone() else {
            return Ok(None);
        };
        // Take the entry out: every path below either completes it (and
        // leaves it out) or re-inserts it for the next chunk.
        let mut entry = match DEFERRED_BODY.remove(&request_id).map(|e| e.1) {
            Some(entry) => entry,
            None => {
                // h2/h3 GET/HEAD: the verdict was parked because the headers
                // could not tell whether a body would follow.
                if let Some((_, (created_at, dv))) =
                    LAZY_WAF_STAGE.remove(&request_id)
                {
                    let timeout = effective_body_stage_timeout(
                        dv.context.as_ref().map(|c| c.body_stage_timeout_secs),
                        Some(self.body_stage_timeout.as_secs() as i64),
                    ) as u64;
                    DeferredBody {
                        buffer: BytesMut::new(),
                        passthrough: false,
                        inspect: true,
                        log_prefix: LogBodyPrefix::new(log_body_limit()),
                        deferred: Some(dv),
                        created_at,
                        deadline: Instant::now() + Duration::from_secs(timeout),
                    }
                } else {
                    // The stage expired (see `sweep_stale_access`): the body
                    // that arrives now can no longer be inspected, so it must
                    // not reach the upstream. Reject instead of silently
                    // passing it through.
                    let expired = SWEPT_BODIES
                        .get(&request_id)
                        .map(|expires| *expires.value());
                    if let Some(expires) = expired
                        && Instant::now() < expires
                    {
                        warn!(
                            request_id = %request_id,
                            "body arrived after its stage expired; rejecting"
                        );
                        return Ok(Some(
                            HttpResponse::builder(
                                http::StatusCode::REQUEST_TIMEOUT,
                            )
                            .no_store()
                            .finish(),
                        ));
                    }
                    SWEPT_BODIES.remove(&request_id);
                    return Ok(None);
                }
            },
        };
        // Body staging is the one WAF stage that can hold megabytes per
        // in-flight request, so it gets its own module and method row.
        let _body_timer = pingwaf_profiler::timed_method(
            pingwaf_profiler::Method::WafBodyRead,
        );
        let staged_bytes =
            entry.buffer.len() + body.as_ref().map_or(0, |chunk| chunk.len());
        let _body_memory = pingwaf_profiler::track_method_memory(
            pingwaf_profiler::Method::WafBodyRead,
            staged_bytes as u64,
        );
        // Fail-open deadline: while still withholding bytes, an entry past
        // its deadline releases everything buffered (plus the current
        // chunk) to the upstream un-inspected and the entry is dropped, so
        // the rest of the body flows through untouched. Without this a
        // slow-drip client could pin an upstream connection indefinitely.
        if entry.inspect
            && !entry.passthrough
            && Instant::now() >= entry.deadline
        {
            let observing = entry
                .deferred
                .as_ref()
                .is_some_and(|deferred| deferred.observe);
            if body_stage_rejects(self.body_stage_policy, observing) {
                warn!(
                    request_id = %request_id,
                    "body stage timeout; rejecting (strict policy)"
                );
                return Ok(Some(
                    HttpResponse::builder(http::StatusCode::REQUEST_TIMEOUT)
                        .no_store()
                        .finish(),
                ));
            }
            warn!(
                request_id = %request_id,
                "body stage timeout; flushing withheld body upstream (fail-open)"
            );
            // The header phase may already have decided Block/Challenge and
            // only deferred it for a body-based allow rule. If the body stage
            // times out, the allow rule can no longer flip that decision:
            // re-evaluate the headers and enforce the fallback instead of
            // forwarding a known-bad request upstream.
            let mut fallback_counted = false;
            if let Some(dv) = entry.deferred.as_ref()
                && dv.header_block
            {
                let outcome = self.enforce_verdict(
                    PingWafAgent::instance().as_ref(),
                    &dv.site_id,
                    &request_id,
                    &dv.host,
                    &dv.request_data,
                    &dv.choice,
                    dv.context.as_ref(),
                    dv.observe,
                    dv.skip_challenge,
                    false,
                    false,
                );
                if let VerdictOutcome::Respond(response) = outcome {
                    return Ok(Some(with_server_timing(
                        response,
                        ctx,
                        session,
                        Instant::now(),
                    )));
                }
                fallback_counted = true;
            }
            if let Some(agent) = PingWafAgent::instance()
                && let Some(dv) = entry.deferred.as_ref()
            {
                // A security event was emitted for this request, so its
                // access entry must survive the static-asset log filter
                // even though the request itself continues (fail-open).
                mark_waf_triggered(&request_id);
                agent.log_security_event(SecurityEvent {
                    site_id: dv.site_id.clone(),
                    request_id: request_id.clone(),
                    client_ip: dv.request_data.client_ip.clone(),
                    method: dv.request_data.method.clone(),
                    scheme: dv.request_data.scheme.clone(),
                    protocol: dv.request_data.protocol.clone(),
                    host: dv.host.clone(),
                    path: dv.request_data.path.clone(),
                    query_string: dv.request_data.query.clone(),
                    rule_id: String::new(),
                    enforced_rule_id: String::new(),
                    rule_name: String::new(),
                    event_type: "body_stage_timeout".to_string(),
                    action: "pass".to_string(),
                    score: 0,
                    details: "withheld request body timed out; released \
                              to the upstream un-inspected"
                        .to_string(),
                    response_status: 0,
                    user_agent: dv
                        .request_data
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default(),
                    country_code: dv
                        .request_data
                        .country_code
                        .clone()
                        .unwrap_or_default(),
                    matched_tags: Vec::new(),
                    // The WAF runs before the OIDC plugin, so no session has
                    // named the caller yet: an event raised here is anonymous by
                    // construction. The access log, written on the response, is
                    // where the identity appears.
                    user_identity: String::new(),
                });
            }
            if !fallback_counted && let Some(agent) = PingWafAgent::instance() {
                // The request phase deferred its count to the body phase;
                // this timeout is the body phase's final word.
                agent.record_request(false);
            }
            let (log_body, log_body_size, log_truncated) =
                entry.log_prefix.finish();
            amend_pending_access_body(
                &request_id,
                log_body,
                log_body_size,
                log_truncated,
            );
            let staged = std::mem::take(&mut entry.buffer).freeze();
            if !staged.is_empty() || body.is_some() {
                let mut out = staged.to_vec();
                if let Some(chunk) = body.as_deref() {
                    out.extend_from_slice(chunk);
                }
                *body = Some(Bytes::from(out));
            }
            return Ok(None);
        }
        if let Some(chunk) = body.as_deref() {
            entry.log_prefix.absorb(chunk);
        }

        if !end_of_stream {
            if let Some(chunk) = body.as_deref() {
                match stage_chunk(
                    self.max_body_size,
                    entry.inspect,
                    &mut entry.passthrough,
                    &mut entry.buffer,
                    Some(chunk),
                ) {
                    StageAction::Withhold => {
                        // An empty chunk: pingora skips it entirely, so
                        // the upstream stays byte-silent and keeps its
                        // end-of-body state. Never `None` — that would
                        // truncate the upstream request.
                        *body = Some(Bytes::new());
                    },
                    StageAction::Flush(staged) => {
                        let observing = entry
                            .deferred
                            .as_ref()
                            .is_some_and(|deferred| deferred.observe);
                        if body_stage_rejects(self.body_stage_policy, observing)
                        {
                            warn!(
                                request_id = %request_id,
                                "body exceeded the inspection cap; rejecting (strict policy)"
                            );
                            return Ok(Some(
                                HttpResponse::builder(
                                    http::StatusCode::PAYLOAD_TOO_LARGE,
                                )
                                .no_store()
                                .finish(),
                            ));
                        }
                        warn!(
                            request_id = %request_id,
                            "body exceeded the inspection cap; only the prefix is inspected"
                        );
                        if let Some(agent) = PingWafAgent::instance()
                            && let Some(dv) = entry.deferred.as_ref()
                        {
                            // Same invariant as body_stage_timeout: a
                            // security event pins the access entry against
                            // the static-asset log filter.
                            mark_waf_triggered(&request_id);
                            agent.log_security_event(body_prefix_event(
                                dv,
                                &request_id,
                                "request body exceeded max_body_size; only the prefix was inspected",
                            ));
                        }
                        // The cap was hit mid-body: what is staged (prefix
                        // plus this chunk) is inspected once, here, while
                        // the upstream still has no body byte; the rest of
                        // the body then flows through untouched.
                        if let Some(dv) = entry.deferred.as_mut() {
                            dv.request_data.body = Some(staged.clone());
                            let agent = PingWafAgent::instance();
                            let (log_body, log_body_size, log_truncated) =
                                entry.log_prefix.finish();
                            amend_pending_access_body(
                                &request_id,
                                log_body,
                                log_body_size,
                                log_truncated,
                            );
                            let outcome = self.enforce_verdict(
                                agent.as_ref(),
                                &dv.site_id,
                                &request_id,
                                &dv.host,
                                &dv.request_data,
                                &dv.choice,
                                dv.context.as_ref(),
                                dv.observe,
                                dv.skip_challenge,
                                // The body phase is the final verdict: it
                                // logs and counts here, exactly once.
                                false,
                                false,
                            );
                            if let VerdictOutcome::Respond(response) = outcome {
                                return Ok(Some(with_server_timing(
                                    response,
                                    ctx,
                                    session,
                                    Instant::now(),
                                )));
                            }
                            // The verdict passed: hand the staged bytes
                            // over and stop withholding. The entry is done
                            // — its log capture is amended and the rest of
                            // the body flows through — so it is dropped
                            // instead of re-inserted; later chunks (and the
                            // end-of-stream call) find no entry and pass
                            // through untouched.
                            *body = Some(staged);
                            return Ok(None);
                        }
                        // An inspect entry without a verdict snapshot
                        // cannot exist, but fall through to passthrough
                        // semantics if it ever does.
                        entry.passthrough = true;
                    },
                    StageAction::PassThrough => {},
                }
            } else if entry.inspect && !entry.passthrough {
                // A body chunk was expected but nothing arrived; keep
                // staging.
                *body = Some(Bytes::new());
            }
            DEFERRED_BODY.insert(request_id, entry);
            return Ok(None);
        }

        // Completion: the client is done sending. Log capture and — for
        // staged bodies — the full-body verdict run once, then the entry
        // is gone.
        let (log_body, log_body_size, log_body_truncated) =
            entry.log_prefix.finish();
        amend_pending_access_body(
            &request_id,
            log_body,
            log_body_size,
            log_body_truncated,
        );
        if entry.inspect && !entry.passthrough {
            if let Some(chunk) = body.as_deref() {
                entry.buffer.extend_from_slice(chunk);
            }
            let full = std::mem::take(&mut entry.buffer).freeze();
            let agent = PingWafAgent::instance();
            if let Some(dv) = entry.deferred.as_mut() {
                dv.request_data.body = Some(full.clone());
                let outcome = self.enforce_verdict(
                    agent.as_ref(),
                    &dv.site_id,
                    &request_id,
                    &dv.host,
                    &dv.request_data,
                    &dv.choice,
                    dv.context.as_ref(),
                    dv.observe,
                    dv.skip_challenge,
                    // The body phase is the final verdict: it logs and
                    // counts here, exactly once.
                    false,
                    false,
                );
                // The block page goes back through the proxy; the
                // staged body is dropped with the aborted upstream
                // exchange — the source never saw a byte of it.
                if let VerdictOutcome::Respond(response) = outcome {
                    return Ok(Some(with_server_timing(
                        response,
                        ctx,
                        session,
                        Instant::now(),
                    )));
                }
            }
            // Passed: hand the complete body upstream in one write, which
            // also carries the end-of-body flag.
            *body = Some(full);
            return Ok(None);
        }
        // Log-only or already-passthrough entries left the chunk (if any)
        // untouched.
        Ok(None)
    }
}
