//! Decide when the header verdict is final and what the body phase owns.

use super::*;

impl Request<'_> {
    pub(in crate::waf) fn inspect(
        self,
        session: &Session,
        ctx: &Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        // Never register a gateway request in the eager or lazy staging
        // tables, even with global deep inspection, CRS or upload rules.
        // The header pass is final and the proxy enforces the wire limit.
        let headers_only = self.data.llm_route.is_some();
        let should_inspect = !headers_only
            && (self.plugin.inspect_body
                || self.context.as_ref().is_some_and(|site| {
                    site.inspect_body || site.inspect_upload(&self.data)
                }));
        let wants_body = should_inspect
            || (!headers_only && self.agent.is_some() && self.body_limit > 0);
        let skip_waf = self.skips("waf");
        let skip_challenge = self.skips("challenge");
        let Self {
            plugin,
            started,
            agent,
            site_id,
            request_id,
            data: request_data,
            context,
            choice,
            observe,
            body_limit,
            ..
        } = self;
        // HTTP/2 and HTTP/3 forbid `Transfer-Encoding` and may legally omit
        // `Content-Length` — there the body is delimited by END_STREAM — so a
        // header-only test missed the body of every modern client's POST and
        // took the payload out of inspection. Any method that can carry a
        // body is registered instead, and `stage_chunk` stops at the cap on
        // its own; a request that ends up sending no bytes reaches the
        // end-of-stream branch with an empty buffer, which is harmless.
        let has_body = {
            let method = session.req_header().method.as_str();
            if !matches!(method, "GET" | "HEAD") {
                true
            } else {
                let headers = &session.req_header().headers;
                headers.contains_key(http::header::TRANSFER_ENCODING.as_str())
                    || headers
                        .get(http::header::CONTENT_LENGTH)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok())
                        .is_some_and(|len| len > 0)
            }
        };

        let host = &request_data.host;
        // Disabled/off sites still need the request-phase accounting and the
        // body prefix used by the access log. `enforce_verdict` returns
        // Continue without running rules; the deferred-body block below then
        // stages the log prefix with `inspect = false`.
        if matches!(choice, EngineChoice::Base) && plugin.mode == WafMode::Off {
            if let Some(agent) = &agent {
                agent.record_request(false);
            }
            backfill_pending_facts(&request_id, &request_data);
            return Ok(RequestPluginResult::Skipped);
        }

        // ── Inspect ──
        // The request phase sees headers only: the body has not arrived
        // yet — it streams through `handle_request_body`, which re-runs
        // this verdict with the full body once the client is done.
        // A `waf` bypass keeps the request-phase accounting (every other
        // path through here records via the verdict pipeline) but skips the
        // engine verdict entirely.
        //
        // When the engine will re-run on the complete body (a staged body
        // the request-body filter inspects), the request-phase pass must not
        // log events or count the request: the body phase is the final
        // verdict and ships both exactly once (P0-8). The exception to the
        // exception: a Block verdict is still final here — the response goes
        // out and the body never arrives — unless the site has a body-based
        // `allow` rule that could still flip it (P0-9).
        let engine_runs = match &choice {
            EngineChoice::Site(_) => true,
            EngineChoice::Base => plugin.mode != WafMode::Off,
            EngineChoice::Disabled | EngineChoice::FailClosed => false,
        };
        let body_inspected = wants_body
            && has_body
            && !skip_waf
            && should_inspect
            && engine_runs;
        let defer_events = body_inspected;
        let defer_block = body_inspected
            && context
                .as_ref()
                .is_some_and(|site| site.allow_rules_need_body);
        let outcome = if skip_waf {
            if let Some(agent) = &agent {
                agent.record_request(false);
            }
            VerdictOutcome::Continue
        } else {
            let outcome = plugin.enforce_verdict(
                agent.as_ref(),
                &site_id,
                &request_id,
                host,
                &request_data,
                &choice,
                context.as_ref(),
                observe,
                skip_challenge,
                defer_events,
                defer_block,
            );
            if let VerdictOutcome::Respond(response) = outcome {
                backfill_pending_facts(&request_id, &request_data);
                return Ok(RequestPluginResult::Respond(with_server_timing(
                    response, ctx, session, started,
                )));
            }
            outcome
        };

        // The verify endpoint was handled before the WAF pipeline. A path
        // exempt from WAF must also skip lazy, body-only inspection.
        let inspect = should_inspect && engine_runs && !skip_waf;
        let should_stage = wants_body && has_body && !skip_waf;
        let deferred_header_block = matches!(outcome, VerdictOutcome::Deferred);
        if should_stage && staging_full(&site_id, plugin.max_body_size) {
            if let Some(agent) = &agent {
                agent.record_request(false);
            }
            warn!(%request_id,%site_id,"body stage pool exhausted; rejecting request");
            backfill_pending_facts(&request_id, &request_data);
            return Ok(RequestPluginResult::Respond(with_server_timing(
                HttpResponse::builder(http::StatusCode::SERVICE_UNAVAILABLE)
                    .no_store()
                    .finish(),
                ctx,
                session,
                started,
            )));
        }
        let timeout = effective_body_stage_timeout(
            context.as_ref().map(|c| c.body_stage_timeout_secs),
            Some(plugin.body_stage_timeout.as_secs() as i64),
        );
        let deferred = if inspect {
            backfill_pending_facts(&request_id, &request_data);
            Some(DeferredVerdict {
                choice,
                context,
                observe,
                skip_challenge,
                header_block: deferred_header_block,
                site_id,
                host: request_data.host.clone(),
                request_data,
            })
        } else {
            backfill_pending_facts_owned(&request_id, request_data);
            None
        };
        if should_stage {
            let now = Instant::now();
            DEFERRED_BODY.insert(
                request_id,
                DeferredBody {
                    buffer: BytesMut::new(),
                    passthrough: !inspect,
                    inspect,
                    log_prefix: LogBodyPrefix::new(body_limit),
                    deferred,
                    created_at: now,
                    deadline: now + Duration::from_secs(u64::from(timeout)),
                },
            );
        } else if let Some(deferred) = deferred {
            // H2/H3 GET without Content-Length can still carry a body.
            if LAZY_WAF_STAGE.len() >= LAZY_WAF_STAGE_MAX {
                warn!(%request_id,"lazy body stage table full; h2/h3 body cannot be staged");
                return Ok(RequestPluginResult::Continue);
            }
            LAZY_WAF_STAGE.insert(request_id, (Instant::now(), deferred));
        }
        Ok(match outcome {
            VerdictOutcome::Continue | VerdictOutcome::Deferred => {
                RequestPluginResult::Continue
            },
            VerdictOutcome::Skipped => RequestPluginResult::Skipped,
            VerdictOutcome::Respond(_) => {
                unreachable!("handled above")
            },
        })
    }
}

fn staging_full(site_id: &str, max_size: usize) -> bool {
    let max_entries = deferred_body_max_entries(max_size);
    // One site must not be able to exhaust the process-wide pool and
    // turn every other site into a 503. The per-site scan is only
    // paid for once the pool is under pressure; below that the global
    // limit already bounds memory.
    let site_quota = (max_entries / 4).max(1);
    let site_saturated = DEFERRED_BODY.len() >= max_entries / 2
        && DEFERRED_BODY
            .iter()
            .filter(|entry| {
                entry
                    .value()
                    .deferred
                    .as_ref()
                    .is_some_and(|dv| dv.site_id == site_id)
            })
            .count()
            >= site_quota;
    if DEFERRED_BODY.len() >= max_entries {
        DEFERRED_BODY
            .retain(|_, v| v.created_at.elapsed() < PENDING_ACCESS_TTL);
    }
    site_saturated || DEFERRED_BODY.len() >= max_entries
}
