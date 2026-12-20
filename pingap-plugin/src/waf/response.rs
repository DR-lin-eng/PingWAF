//! Separate final origin observations from client-facing responses and cache hits.

use super::*;

impl WafPlugin {
    pub(super) fn observe_origin(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        let status = upstream_response.status.as_u16();

        // Informational responses are not final responses.
        if status < 200 {
            return Ok(ResponsePluginResult::Unchanged);
        }

        traffic::record_origin(ctx, status);

        // Consume the pending state exactly once. Requests served
        // locally or from cache do not require response accounting.
        let pending = ctx
            .features
            .as_mut()
            .and_then(|features| features.plugin_state.as_mut())
            .and_then(|states| states.remove(RESPONSE_RATE_STATE_KEY))
            .and_then(|state| state.downcast::<PendingResponseRates>().ok());

        let Some(pending) = pending else {
            return Ok(ResponsePluginResult::Unchanged);
        };

        let now = unix_now();

        for rule in &pending.rules {
            if self.rate_counters.count_response(rule, status, now) {
                debug!(
                    rule_id = %rule.rule_id,
                    status = status,
                    threshold = rule.threshold,
                    period_secs = rule.period_secs,
                    mitigation_secs = rule.mitigation_secs,
                    "response rate limit threshold exceeded"
                );

                Self::log_response_rate_event(
                    &pending,
                    rule,
                    status,
                    ctx.state.user_identity.as_deref().unwrap_or_default(),
                );
            }
        }

        // Return the original upstream response unchanged.
        // Mitigation is evaluated on subsequent requests.
        Ok(ResponsePluginResult::Unchanged)
    }

    pub(super) fn response_headers(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        // Runs after `handle_cache_headers`, which stamped the same phase
        // into `x-cache-status`: the phase is final here, and this is the
        // only stage where the cache state is reachable (the body stage has
        // no cache accessor).
        let cache_status = if session.cache.enabled() {
            session.cache.phase().as_str().to_string()
        } else {
            String::new()
        };
        if cache_status == "hit" {
            traffic::record_cached(ctx, upstream_response.status.as_u16());
        }
        // Every response that passed through the WAF carries the timings,
        // including ones the plugin answers itself (block/challenge).
        let timing = server_timing_value(
            waf_processing_ms(ctx),
            ctx.timing
                .upstream_processing
                .map(|value| value.max(0) as u64),
            cache_timing_desc(session),
            ctx.timing.created_at.elapsed().as_millis() as u64,
        );
        let merged = merge_server_timing(
            upstream_response
                .headers
                .get("server-timing")
                .and_then(|value| value.to_str().ok()),
            &timing,
        );
        let _ = upstream_response.insert_header("server-timing", merged);

        let Some(request_id) = ctx.state.request_id.clone() else {
            return Ok(ResponsePluginResult::Unchanged);
        };
        // Without an agent nothing was registered at request time.
        let Some(agent) = PingWafAgent::instance() else {
            return Ok(ResponsePluginResult::Unchanged);
        };
        let status = upstream_response.status.as_u16();
        let upstream_latency_ms =
            ctx.timing.upstream_processing.unwrap_or(0).max(0) as u64;
        let headers = cap_headers(upstream_response.headers.iter().filter_map(
            |(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_string(), value))
            },
        ));

        // Body-less responses (204/304, HEAD) never stream: finish them here
        // with the announced content length. Everything else is held until
        // the body phase so the log records the bytes actually sent —
        // chunked responses announce no length at all.
        enum HeaderOutcome {
            /// Entry finished at the header phase; ship these facts now.
            Immediate(ResponseFacts),
            /// Entry held for the body phase to count streamed bytes.
            Held,
        }
        let outcome = {
            let Some(mut entry) = PENDING_ACCESS.get_mut(&request_id) else {
                return Ok(ResponsePluginResult::Unchanged);
            };
            let capture_body = entry.body_limit > 0
                && should_capture_response_body(
                    &entry.method,
                    status,
                    upstream_response,
                );
            let body_less = status == 204
                || status == 304
                || entry.method.eq_ignore_ascii_case("HEAD");
            if body_less {
                HeaderOutcome::Immediate(ResponseFacts {
                    status_code: status as u32,
                    upstream_status: status as u32,
                    upstream_addr: ctx.upstream.address.clone(),
                    upstream_latency_ms,
                    headers,
                    body: None,
                    body_size: announced_body_size(upstream_response),
                    announced: 0,
                    capture_body: false,
                    abandoned: false,
                    cache_status,
                })
            } else {
                // The entry is held for the body phase, which counts the
                // streamed bytes before shipping it. The identity is written
                // now rather than there: a response whose body never reaches
                // its end-of-stream — the client vanished, the upstream died
                // mid-body — is shipped by the sweep instead, and the sweep
                // has no request context to read it from. Writing it here
                // means it survives whichever path the entry takes.
                entry.user_identity = identity_from(
                    ctx,
                    std::mem::take(&mut entry.user_identity),
                );
                entry.response = Some(ResponseFacts {
                    status_code: status as u32,
                    upstream_status: status as u32,
                    upstream_addr: ctx.upstream.address.clone(),
                    upstream_latency_ms,
                    headers,
                    body: None,
                    body_size: 0,
                    announced: announced_body_size(upstream_response),
                    capture_body,
                    abandoned: false,
                    cache_status,
                });
                HeaderOutcome::Held
            }
        };
        if let HeaderOutcome::Immediate(facts) = outcome {
            let Some((_, mut pending)) = PENDING_ACCESS.remove(&request_id)
            else {
                return Ok(ResponsePluginResult::Unchanged);
            };
            if should_skip_access_log(&agent, &pending) {
                return Ok(ResponsePluginResult::Unchanged);
            }
            pending.user_identity = identity_from(ctx, pending.user_identity);
            emit_access(&agent, &request_id, pending, facts);
        }
        Ok(ResponsePluginResult::Unchanged)
    }

    pub(super) fn response_chunk(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        let Some(request_id) = ctx.state.request_id.clone() else {
            return Ok(ResponseBodyPluginResult::Unchanged);
        };
        if end_of_stream {
            // The response is complete: take the entry and ship it.
            let Some((_, mut pending)) = PENDING_ACCESS.remove(&request_id)
            else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            pending.user_identity = identity_from(ctx, pending.user_identity);
            let Some(agent) = PingWafAgent::instance() else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            let Some(mut facts) = pending.response.take() else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            // Body content is only kept when the header phase deemed it
            // worth capturing; byte counting happens regardless.
            let limit = if facts.capture_body {
                pending.body_limit
            } else {
                0
            };
            if let Some(chunk) = body.as_ref() {
                facts.absorb(chunk, limit);
            }
            if should_skip_access_log(&agent, &pending) {
                return Ok(ResponseBodyPluginResult::Unchanged);
            }
            emit_access(&agent, &request_id, pending, facts);
            return Ok(ResponseBodyPluginResult::Unchanged);
        }
        let Some(mut entry) = PENDING_ACCESS.get_mut(&request_id) else {
            return Ok(ResponseBodyPluginResult::Unchanged);
        };
        let entry = &mut *entry;
        let Some(facts) = entry.response.as_mut() else {
            return Ok(ResponseBodyPluginResult::Unchanged);
        };
        if let Some(chunk) = body.as_ref() {
            facts.absorb_held(chunk, entry.body_limit, &mut entry.body_charge);
        }
        Ok(ResponseBodyPluginResult::Unchanged)
    }
}
