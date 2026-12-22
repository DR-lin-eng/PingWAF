//! Apply the detection verdict to the header pass or the final, staged request.

use super::*;

/// What a completed (or capped) body inspection concluded, shared by the
/// request phase and the request-body filter.
pub(super) enum VerdictOutcome {
    /// No engine ran for this request; proxying continues untouched.
    Skipped,
    /// The request passed (or the verdict was only recorded); proxying
    /// continues.
    Continue,
    /// The header phase found a Block/Challenge, but a body-based allow rule
    /// may still flip it. The request continues; the deferred body phase must
    /// deliver the final verdict or fall back to this decision on timeout.
    Deferred,
    /// The plugin answers the request itself (block or challenge page).
    Respond(HttpResponse),
}

impl WafPlugin {
    /// Answers a request stopped by an access restriction: security event,
    /// access log with the real status, then the block page or the challenge.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn deny_request(
        agent: Option<&Arc<PingWafAgent>>,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        denial: &Denial,
        original_url: &str,
        mint_fallback: ChallengeLimits,
        skip_challenge: bool,
        event_type: &str,
        kind: ChallengeKind,
    ) -> RequestPluginResult {
        if denial.challenge
            && (skip_challenge
                || clearance_valid(
                    clearance_cookie(&request_data.headers),
                    host,
                ))
        {
            return RequestPluginResult::Continue;
        }
        let verdict = WafVerdict {
            action: if denial.challenge && request_data.llm_route.is_none() {
                WafAction::Challenge
            } else {
                WafAction::Block
            },
            score: 0,
            matched_rules: vec![denial.rule_id.clone()],
            enforced_rule_id: Some(denial.rule_id.clone()),
            details: denial.detail.clone(),
            breakdown: ScoreBreakdown::clean(),
        };
        Self::log_event(
            site_id,
            request_id,
            host,
            request_data,
            &verdict,
            &denial.rule_name,
            event_type,
        );
        let (response, challenged) = if request_data.llm_route.is_some() {
            (gateway::blocked(request_id), false)
        } else if denial.challenge {
            let outcome = mint_challenge(MintRequest {
                method: &request_data.method,
                request_id,
                original_url,
                site_id: host,
                client_ip: &request_data.client_ip,
                user_agent: request_user_agent(&request_data.headers),
                // The WAF keeps no per-IP request window, so this mint
                // carries failure pressure only.
                request_rate: 0,
                kind,
                fallback: mint_fallback,
                fallback_rate_threshold: u32::MAX,
            });
            let challenged = outcome.is_challenge();
            (outcome.into_response(), challenged)
        } else {
            (block_page(request_id, &verdict.details), false)
        };
        let response = stamp_mitigated(response, challenged);
        emit_generated_access(agent, request_id, &response);
        RequestPluginResult::Respond(response)
    }

    /// Runs the detection engine for an assembled request and maps the
    /// verdict onto proxy behaviour. Shared by the request phase (headers
    /// only — the body has not arrived yet) and the request-body filter
    /// (complete body, or the staged prefix of an over-cap body).
    ///
    /// `defer_events`: the body phase will re-run this verdict on the
    /// complete body and ship the final security event and request count
    /// there, so the request-phase pass must not log or count — otherwise
    /// one request produces two events and two counts (P0-8).
    /// `defer_block`: the site has an `allow` rule that reads the request
    /// body, so a header-phase Block verdict is not final — the body may
    /// still flip the request to Pass. The request continues and the staged
    /// body decides (P0-9).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn enforce_verdict(
        &self,
        agent: Option<&Arc<PingWafAgent>>,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        choice: &EngineChoice,
        context: Option<&Arc<SiteContext>>,
        observe: bool,
        skip_challenge: bool,
        defer_events: bool,
        defer_block: bool,
    ) -> VerdictOutcome {
        match choice {
            EngineChoice::Disabled => {
                if let Some(agent) = agent
                    && !defer_events
                {
                    agent.record_request(false);
                }
                return VerdictOutcome::Continue;
            },
            EngineChoice::Base if self.mode == WafMode::Off => {
                if let Some(agent) = agent
                    && !defer_events
                {
                    agent.record_request(false);
                }
                return VerdictOutcome::Skipped;
            },
            _ => {},
        }
        let mut verdict = match choice {
            EngineChoice::Site(engine) => {
                // Apply CRS once, with the final body. The compiled instance
                // is shared across all sites and swapped outside the hot path.
                let crs = context
                    .and_then(|s| s.crs_enforce)
                    .filter(|_| !defer_events)
                    .and_then(|enforce| {
                        Some((agent?.rule_cache.assets.crs()?, enforce))
                    });
                if request_data.body.is_some()
                    && !self.inspect_body
                    && context.is_some_and(|site| !site.inspect_body)
                {
                    engine.inspect_upload_metadata(request_data)
                } else {
                    engine.inspect_with_crs(
                        request_data,
                        crs.as_ref().map(|(c, enforce)| (c.as_ref(), *enforce)),
                    )
                }
            },
            EngineChoice::Base => {
                let guard =
                    self.engine.read().unwrap_or_else(|e| e.into_inner());
                guard.inspect(request_data)
            },
            EngineChoice::Disabled | EngineChoice::FailClosed => {
                unreachable!("handled above")
            },
        };

        // An encoding we cannot undo means the body was never really
        // inspected. `reject` turns that into a 415 instead of a clean pass.
        if !observe
            && self.encoded_body_policy == EncodedBodyPolicy::Reject
            && verdict.details.contains("body=uninspected")
        {
            // 415 is terminal: the body stage will not run to do the deferred
            // count, so count here even when the caller deferred events.
            if let Some(agent) = agent {
                agent.record_request(false);
            }
            return VerdictOutcome::Respond(
                HttpResponse::builder(http::StatusCode::UNSUPPORTED_MEDIA_TYPE)
                    .no_store()
                    .finish(),
            );
        }

        // `body_stage_policy = strict` promises an uninspected tail is
        // rejected instead of forwarded. The normalization caps are the same
        // shape: a request whose query/form/value was cut short is exactly
        // "padded past the inspection surface", which the 2026-11-13 audit
        // turned into a stable bypass. Strict sites reject it instead of
        // passing it silently.
        let scan_incomplete = verdict.details.contains("request=truncated")
            || verdict.details.contains("request=deadline");
        // Every verdict except Block passes the request on: Pass forwards it
        // and Monitor forwards it after logging. Both are exactly the shape a
        // truncation policy exists to stop, so the gate must not ask for
        // `Pass` alone — a truncated request almost always scores a weak
        // Monitor hit, and the 413 never fired (2026-11-19 review, DR32-03).
        // A Block verdict keeps its own path: the block page and its event
        // say more than a 413.
        // Observation mode records and forwards, always: its block/challenge
        // verdicts are already demoted to monitor, so rejecting here would
        // reintroduce blocking under the one mode that promises none
        // (review of 0.32.33, H2). `observe` is the *site's* flag — the same
        // signal the demotion above uses — not the plugin's global mode: a
        // site can be in observation while the plugin default stays `block`.
        if scan_incomplete
            && truncated_request_rejects(
                self.truncated_body_policy,
                self.body_stage_policy,
                verdict.action == WafAction::Block,
                observe,
            )
        {
            if !defer_events {
                Self::log_event(
                    site_id,
                    request_id,
                    host,
                    request_data,
                    &verdict,
                    "body_inspection",
                    "body_scan_truncated",
                );
            } else if let Some(agent) = agent {
                agent.record_request(false);
            }
            return VerdictOutcome::Respond(
                HttpResponse::builder(http::StatusCode::PAYLOAD_TOO_LARGE)
                    .no_store()
                    .finish(),
            );
        }

        // Custom rule ids carry no name of their own; the site context maps
        // the one that fired back to its configured name.
        let rule_name_of = |verdict: &WafVerdict| -> String {
            // Prefer the rule that actually enforced the verdict: the control
            // plane keys `rule_id` on it (L3-006), and taking the name from
            // `matched_rules.first()` made id and name disagree whenever a
            // detection signature fired before the enforcing rule.
            let Some(id) = verdict
                .enforced_rule_id
                .as_ref()
                .or_else(|| verdict.matched_rules.first())
            else {
                return String::new();
            };
            if id.starts_with("OWASP-CRS-") {
                return id.clone();
            }
            context
                .and_then(|context| context.rule_name(id))
                .unwrap_or_default()
        };

        if verdict.action == WafAction::Pass {
            if !defer_events {
                if let Some(event_type) = Self::body_inspection_event(&verdict)
                {
                    Self::log_event(
                        site_id,
                        request_id,
                        host,
                        request_data,
                        &verdict,
                        "body_inspection",
                        event_type,
                    );
                } else if let Some(agent) = agent {
                    agent.record_request(false);
                }
            }
            return VerdictOutcome::Continue;
        }

        // Monitor: log the event but let the request through.
        if verdict.action == WafAction::Monitor {
            let rule_name = rule_name_of(&verdict);
            if !defer_events {
                Self::log_event(
                    site_id,
                    request_id,
                    host,
                    request_data,
                    &verdict,
                    &rule_name,
                    Self::engine_event_type(&verdict),
                );
            }
            return VerdictOutcome::Continue;
        }

        // Observation mode: a Block/Challenge verdict is recorded as a
        // monitor event — nothing was actually blocked — and the request
        // proceeds.
        if observe {
            let rule_name = rule_name_of(&verdict);
            tracing::info!(
                site_id = %site_id,
                request_id = %request_id,
                path = %request_data.path,
                would_have = ?verdict.action,
                score = verdict.score,
                "[observation] WAF verdict recorded without enforcing"
            );
            let observed = WafVerdict {
                action: WafAction::Monitor,
                enforced_rule_id: None,
                ..verdict.clone()
            };
            if !defer_events {
                Self::log_event(
                    site_id,
                    request_id,
                    host,
                    request_data,
                    &observed,
                    &rule_name,
                    Self::engine_event_type(&observed),
                );
            }
            return VerdictOutcome::Continue;
        }

        // Block / Challenge: log the security event, then emit the access
        // entry with the real status — a Respond result never reaches
        // handle_response, so this is the only chance to log it.
        //
        // A body-based `allow` rule is the one exception (P0-9): its
        // whitelist exemption reads `http.request.body`, which the request
        // phase has not seen. Blocking here would answer with a 403 before
        // the body phase could re-run the verdict and flip it to Pass, so
        // the block is deferred: the request continues, the body is staged,
        // and the body phase delivers the final verdict.
        if defer_block {
            return VerdictOutcome::Deferred;
        }
        if verdict.action == WafAction::Challenge
            && (skip_challenge
                || clearance_valid(
                    clearance_cookie(&request_data.headers),
                    host,
                ))
        {
            if !defer_events && let Some(agent) = agent {
                agent.record_request(false);
            }
            return VerdictOutcome::Continue;
        }
        let rule_name = rule_name_of(&verdict);
        let api = request_data.llm_route.is_some();
        let blocked_response = (verdict.action == WafAction::Block && !api)
            .then(|| block_page(request_id, &verdict.details));
        if verdict.action == WafAction::Block
            && let Some(agent) = agent
        {
            let reason = if rule_name.is_empty() {
                verdict
                    .enforced_rule_id
                    .as_deref()
                    .or_else(|| {
                        verdict.matched_rules.first().map(String::as_str)
                    })
                    .unwrap_or("WAF block verdict")
            } else {
                &rule_name
            };
            if let Some(detail) = agent.rule_cache.record_waf_block(
                site_id,
                &request_data.client_ip,
                reason,
            ) {
                verdict.details.push_str("; auto_ban_created=true ");
                verdict.details.push_str(&detail);
            }
        }
        // A browser-only challenge cannot be completed by the SDK. Refuse
        // it without minting a cookie or counting a WAF auto-ban.
        if api && verdict.action == WafAction::Challenge {
            verdict.action = WafAction::Block;
        }
        Self::log_event(
            site_id,
            request_id,
            host,
            request_data,
            &verdict,
            &rule_name,
            Self::engine_event_type(&verdict),
        );
        let (response, challenged) = if let Some(response) = blocked_response {
            (response, false)
        } else if api {
            (gateway::blocked(request_id), false)
        } else {
            // Challenge verdict — delegate to the challenge subsystem through
            // the same guarded mint the CC gate uses, so the site's
            // difficulty and per-IP issuance budget apply here too.
            let original_url = if request_data.query.is_empty() {
                request_data.path.clone()
            } else {
                format!("{}?{}", request_data.path, request_data.query)
            };
            let outcome = mint_challenge(MintRequest {
                method: &request_data.method,
                request_id,
                original_url: &original_url,
                site_id: host,
                client_ip: &request_data.client_ip,
                user_agent: request_user_agent(&request_data.headers),
                request_rate: 0,
                kind: ChallengeKind::Js,
                fallback: self.mint_fallback,
                fallback_rate_threshold: u32::MAX,
            });
            let challenged = outcome.is_challenge();
            (outcome.into_response(), challenged)
        };
        // D26: an upstream 403 and a WAF block share the status code; the
        // marker is what makes the origin of the response unambiguous.
        let response = stamp_mitigated(response, challenged);
        // The access entry is emitted here, before `handle_request` gets the
        // Respond outcome: fill the request facts first.
        backfill_pending_facts(request_id, request_data);
        emit_generated_access(agent, request_id, &response);
        VerdictOutcome::Respond(response)
    }
}
