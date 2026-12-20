//! Verification endpoint. Preserve pending challenges until verification succeeds.

use super::*;
use pingwaf_agent::cache::DefenseSignal;

/// A stale or foreign challenge is not evidence against its owner.
/// Do not charge duplicate failures racing a successful consumption.
fn failed_attempt(id: &str, pending: &Arc<PendingChallenge>, ip: &str) {
    if !pending.client_ip.is_empty()
        && pending.client_ip == ip
        && peek_pending(id)
            .is_some_and(|current| Arc::ptr_eq(&current, pending))
    {
        crate::waf::challenge_signal(
            &pending.site_id,
            ip,
            id,
            VERIFY_ENDPOINT,
            "POST",
            DefenseSignal::Failed,
            403,
        );
    }
}

fn banned_verifier(session: &Session, ctx: &mut Ctx) -> Option<HttpResponse> {
    let host = get_host(session.req_header())?;
    let agent = PingWafAgent::instance()?;
    let site = agent.get_rules_for_domain(&host)?;
    let (policy, observe) = site.http_defense()?;
    if observe || (policy.challenge.is_none() && policy.directory.is_none()) {
        return None;
    }
    if let Some(trust) = site_proxy_trust(&host)
        && let Some(ip) = resolve_client_ip_with_trust(session, &trust)
    {
        ctx.conn.client_ip = Some(ip);
    }
    let ip = ensure_client_ip(session, ctx).to_string();
    if !agent.rule_cache.has_defense_ban(&site.site_id, &ip) {
        return None;
    }
    let id = ctx.state.request_id.get_or_insert_with(generate_request_id);
    let response = block_page(id, "IP temporarily blocked by WAF defense");
    crate::waf::emit_challenge_access(session, ctx, &host, &ip, &response);
    Some(response)
}

/// Restricts a client-supplied redirect target to a same-origin absolute
/// path. Anything that does not start with a single solidus (including
/// protocol-relative `//host` and `/\\host`, which browsers normalize to
/// `//host`) falls back to `/`.
pub(super) fn safe_redirect_target(url: &str) -> &str {
    if url.starts_with('/') && !url.starts_with("//") && !url.starts_with("/\\")
    {
        url
    } else {
        "/"
    }
}

impl ChallengePlugin {
    /// Bind a submission to the context that requested the challenge.
    ///
    /// The nonce/PoW alone only proves that *someone* spent the work. Without
    /// this check, a page fetched from one address could be solved on another
    /// machine and submitted with a fabricated `fingerprint_json`. The live
    /// request IP/User-Agent and the fingerprint UA must all agree with what
    /// the edge observed when it issued the challenge.
    pub(super) fn pending_matches_request(
        pending: &PendingChallenge,
        client_ip: &str,
        user_agent: &str,
        fingerprint_json: &str,
    ) -> Result<(), &'static str> {
        if !pending.client_ip.is_empty() && pending.client_ip != client_ip {
            return Err("challenge was issued to a different client address");
        }
        if !pending.user_agent.is_empty() && pending.user_agent != user_agent {
            return Err("challenge was issued to a different User-Agent");
        }
        let fingerprint = BrowserFingerprint::from_json(fingerprint_json)
            .map_err(|_| "invalid fingerprint data")?;
        if fingerprint.user_agent != user_agent {
            return Err("fingerprint User-Agent does not match the request");
        }
        if !pending.user_agent.is_empty()
            && fingerprint.user_agent != pending.user_agent
        {
            return Err("fingerprint User-Agent does not match the challenge");
        }
        Ok(())
    }

    /// Handle a POST to the verify endpoint: validate the proof-of-work and,
    /// on success, hand back a clearance cookie plus a redirect to the
    /// originally requested URL. The cookie's `Secure` attribute follows the
    /// connection's TLS state — browsers refuse to store a `Secure` cookie
    /// on a plain HTTP page, which would make the challenge unsolvable there.
    pub(super) async fn handle_verify(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if let Some(response) = banned_verifier(session, ctx) {
            return Ok(RequestPluginResult::Respond(response));
        }
        let mut buf = BytesMut::with_capacity(4096);
        while let Some(chunk) = session.read_request_body().await? {
            // Never parse a cut prefix as a complete submission.
            if chunk.len() > MAX_VERIFY_BODY - buf.len() {
                return Ok(RequestPluginResult::Respond(
                    HttpResponse::builder(StatusCode::PAYLOAD_TOO_LARGE)
                        .no_store()
                        .finish(),
                ));
            }
            buf.put(&chunk[..]);
        }

        let value: serde_json::Value = match serde_json::from_slice(&buf) {
            Ok(v) => v,
            Err(_) => {
                return Ok(RequestPluginResult::Respond(block_page(
                    "-",
                    "malformed challenge submission",
                )));
            },
        };

        let request_id = value
            .get("request_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let solution = value
            .get("solution")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let fingerprint_json = value
            .get("fingerprint_json")
            .and_then(|v| v.as_str())
            .unwrap_or("{}")
            .to_string();
        let timestamp = value
            .get("timestamp")
            .and_then(|v| v.as_i64())
            .unwrap_or_else(now_secs);
        // The submission names the challenge it answers; carry it on the
        // request context so an edge-generated answer (the over-limit 429)
        // can be written to the access log under the same id the page shows.
        ctx.state.request_id = Some(request_id.clone());

        // The pending entry identifies the site the challenge was issued for;
        // resolving the budget from it (rather than from the request's Host
        // header) keeps a forged Host from steering which site's limits apply
        // and from making the edge compile an engine for every random name.
        let Some(pending) = peek_pending(&request_id) else {
            return Ok(RequestPluginResult::Respond(block_page(
                &request_id,
                "challenge expired or unknown, please retry",
            )));
        };

        // A pending challenge and its response live on the same host.
        // Check this before charging attempts to the issuing site's budget.
        if get_host(session.req_header()).as_deref()
            != Some(pending.site_id.as_str())
        {
            return Ok(RequestPluginResult::Respond(block_page(
                &request_id,
                "challenge expired or unknown, please retry",
            )));
        }

        // Resolve the same trusted client address the challenge issuance
        // used, then bind the submission to it and to the live User-Agent.
        if let Some(trust) = site_proxy_trust(&pending.site_id)
            && let Some(ip) = resolve_client_ip_with_trust(session, &trust)
        {
            ctx.conn.client_ip = Some(ip);
        }
        let actual_ip = ensure_client_ip(session, ctx).to_string();
        let actual_user_agent =
            get_req_header_value(session.req_header(), "user-agent")
                .unwrap_or_default();
        let guard_key = guard_key(&pending.site_id, &actual_ip);
        let now = now_secs();

        // Per-address verification budget, checked before any verification
        // work: an over-limit attempt must fail closed and must not spend the
        // pending nonce, or a flood of guesses could burn a legitimate
        // visitor's challenge. The nonce is only consumed once a submission
        // has actually been accepted.
        let (engine, limits) = self
            .site_engine(&pending.site_id, true)
            .unwrap_or((Arc::clone(&self.engine), self.standalone_limits));
        // Unlike issuance, verification fails closed when the table is full:
        // a full table must not become an unmetered guessing channel. The
        // visitor's challenge survives either way, so they can retry once the
        // window rolls over.
        if VERIFY_LIMITER.allow(&guard_key, limits.verify_limit, now)
            != LimitDecision::Allow
        {
            warn!(
                request_id = %request_id,
                site = %pending.site_id,
                "challenge verification rate limit exceeded"
            );
            let response = json_limit(
                &request_id,
                LIMIT_WINDOW_SECS as u64,
                "rate_limited",
            );
            // This branch answers the request itself, so the access-log
            // response phase never runs: emit the entry here, like the other
            // edge-generated responses, or the refusal is invisible in
            // analytics.
            crate::waf::emit_challenge_access(
                session,
                ctx,
                &pending.site_id,
                &actual_ip,
                &response,
            );
            return Ok(RequestPluginResult::Respond(response));
        }

        if let Err(reason) = Self::pending_matches_request(
            &pending,
            &actual_ip,
            actual_user_agent,
            &fingerprint_json,
        ) {
            warn!(
                request_id = %request_id,
                reason,
                "challenge submission context does not match the issued challenge"
            );
            note_verification(&guard_key, limits.adaptive, false, now);
            failed_attempt(&request_id, &pending, &actual_ip);
            return Ok(RequestPluginResult::Respond(block_page(
                &request_id,
                reason,
            )));
        }

        let submission = ChallengeSubmission {
            request_id: request_id.clone(),
            challenge_nonce: pending.nonce.clone(),
            solution,
            fingerprint_json,
            timestamp,
            site_id: pending.site_id.clone(),
        };

        // Verify with the same per-site engine that issued the challenge.
        // Using the static plugin engine here silently ignored site-level
        // `browser_integrity_check`, clearance duration and TLS-fingerprint
        // settings: a site that disabled the integrity check still rejected
        // every headless/automated browser during verification.
        let result = engine.verify_solution_for_pending(
            &submission,
            ctx.conn.tls_version.is_some(),
            // The difficulty recorded when this challenge was issued — not
            // the site's current setting, which adaptive pressure may have
            // changed since.
            pending.difficulty,
        );
        match result {
            VerifyResult::Success {
                cookie_value,
                cookie_attributes,
            } => {
                // The nonce is spent and the challenge resolved; drop it only
                // after the verifier accepted the submission.
                if !consume_pending(&request_id, &pending) {
                    return Ok(RequestPluginResult::Respond(block_page(
                        &request_id,
                        "challenge expired or unknown, please retry",
                    )));
                }
                note_verification(&guard_key, limits.adaptive, true, now);
                crate::waf::challenge_signal(
                    &pending.site_id,
                    &actual_ip,
                    &request_id,
                    VERIFY_ENDPOINT,
                    "POST",
                    DefenseSignal::Solved,
                    200,
                );
                let set_cookie = format!(
                    "{}={}; {}",
                    self.cookie_name, cookie_value, cookie_attributes
                );
                // Redirect instead of echoing the URL into an inline script:
                // the original URL is client-controlled, and reflecting it
                // into a `javascript:` string is XSS. Only same-origin
                // absolute paths are honored; anything else falls back to
                // "/" (so `//evil.com` cannot become a protocol-relative
                // open redirect either).
                let target = safe_redirect_target(&pending.original_url);
                // Return the redirect in the body instead of a 303. XHR follows
                // a 303 to the original URL; when that URL redirects to an
                // external auth portal the browser reports a CORS failure and
                // the challenge page shows "Verification Failed" even though
                // the clearance cookie is already set. A 200 keeps the
                // redirect under this page's control.
                let body = serde_json::json!({
                    "ok": true,
                    "redirect": target,
                })
                .to_string();
                let builder =
                    HttpResponse::builder(StatusCode::OK).body(body).header((
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ));
                let mut builder = builder;
                if let Ok(hv) = HeaderValue::from_str(&set_cookie) {
                    builder = builder.header((header::SET_COOKIE, hv));
                }
                Ok(RequestPluginResult::Respond(builder.no_store().finish()))
            },
            VerifyResult::Failed { reason } => {
                note_verification(&guard_key, limits.adaptive, false, now);
                failed_attempt(&request_id, &pending, &actual_ip);
                warn!(request_id = %request_id, reason = %reason, "challenge verification failed");
                Ok(RequestPluginResult::Respond(block_page(
                    &request_id,
                    &reason,
                )))
            },
        }
    }
}
