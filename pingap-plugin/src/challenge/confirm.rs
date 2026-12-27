//! Confirm a solved Bot JS page when a trusted Cloudflare peer supplied
//! no usable visitor identity on the verification POST. The peer itself
//! can never collect a cookie. A fresh GET must identify the original IP.

use super::*;
use pingwaf_agent::cache::SiteRules;
use pingwaf_challenge::js_challenge::CheckedProof;
use std::sync::Weak;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub(super) const ENDPOINT: &str = "/_pingwaf/challenge/confirm";
const HEADER: &str = "x-pingwaf-confirm";
pub(super) const MAX_ID_LEN: usize = 128;
const LIFETIME: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct Confirmation {
    ticket: Uuid,
    pub(super) document_ticket: OnceLock<Uuid>,
    created: Instant,
    proof: CheckedProof,
    engine: Weak<ChallengeEngine>,
    site: Weak<SiteRules>,
    limits: ChallengeLimits,
}

pub(crate) fn is_confirmation(session: &Session) -> bool {
    let req = session.req_header();
    req.method == http::Method::GET && req.uri.path() == ENDPOINT
}

/// Classify the peer fallback without recording the address or header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    Forwarded,
    TrustDisabled,
    NoPeer,
    UntrustedPeer,
    HeaderMissing,
    HeaderDuplicate,
    HeaderIsPeer,
    HeaderInvalid,
}

impl Source {
    pub(super) fn can_confirm(self) -> bool {
        matches!(self, Self::HeaderMissing | Self::HeaderIsPeer)
    }
}

pub(super) fn source(
    session: &Session,
    trust: Option<&ProxyTrust>,
    forwarded: bool,
) -> Source {
    if forwarded {
        return Source::Forwarded;
    }
    let Some(trust) = trust.filter(|policy| policy.enabled) else {
        return Source::TrustDisabled;
    };
    let Some(peer) = session.client_addr().and_then(|addr| addr.as_inet())
    else {
        return Source::NoPeer;
    };
    if !trust.peer_is_trusted(peer.ip()) {
        return Source::UntrustedPeer;
    }
    let mut values = session.req_header().headers.get_all(&trust.header).iter();
    let Some(value) = values.next() else {
        return Source::HeaderMissing;
    };
    if values.next().is_some() {
        return Source::HeaderDuplicate;
    }
    if value
        .to_str()
        .ok()
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.to_canonical() == peer.ip().to_canonical())
    {
        Source::HeaderIsPeer
    } else {
        Source::HeaderInvalid
    }
}

impl PendingChallenge {
    /// Do not issue a new proof for the CDN address or reset the visitor's
    /// counters. The original binding and expiry stay in force.
    pub(super) fn offer_confirmation(
        &self,
        submission: &ChallengeSubmission,
        engine: &Arc<ChallengeEngine>,
        site: &Arc<SiteRules>,
        limits: ChallengeLimits,
    ) -> Option<HttpResponse> {
        let slot = self.retry.as_ref()?;
        if !self.cloudflare_bot
            || slot.get().is_some()
            || self.user_agent.is_empty()
            || submission.request_id.len() > MAX_ID_LEN
            || !site.proxy_trust.enabled
            || site.proxy_trust.effective_header() != "cf-connecting-ip"
        {
            return None;
        }
        let proof = engine.check_pending(submission, self.difficulty).ok()?;
        let ticket = Uuid::new_v4();
        slot.set(Some(retry::Recovery::Confirm(Confirmation {
            ticket,
            document_ticket: OnceLock::new(),
            created: Instant::now(),
            proof,
            engine: Arc::downgrade(engine),
            site: Arc::downgrade(site),
            limits,
        })))
        .ok()?;
        let body = serde_json::json!({
            "error": "confirm_client_address",
            "request_id": submission.request_id,
            "ticket": ticket.simple().to_string(),
        });
        Some(
            HttpResponse::builder(StatusCode::FORBIDDEN)
                .body(body.to_string())
                .header((
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ))
                .header(edge_server_header())
                .header(mitigated_header(Mitigation::Challenge))
                .no_store()
                .finish(),
        )
    }
}

/// The WAF consumes this exact route locally. It never exempts or forwards
/// a request to an origin, even on a missing, malformed or stale ticket.
pub(crate) fn confirm_address(
    session: &Session,
    ctx: &mut Ctx,
) -> HttpResponse {
    confirm(session, ctx, Instant::now())
        .unwrap_or_else(|| block_page("-", "address confirmation failed"))
}

fn confirm(
    session: &Session,
    ctx: &mut Ctx,
    now: Instant,
) -> Option<HttpResponse> {
    let req = session.req_header();
    if req.uri.query().is_some() {
        return None;
    }
    let mut fields = req.headers.get_all(HEADER).iter();
    let token = fields.next()?.to_str().ok()?;
    if fields.next().is_some() {
        return None;
    }
    redeem(session, ctx, now, token, false)
}

pub(super) fn redeem(
    session: &Session,
    ctx: &mut Ctx,
    now: Instant,
    token: &str,
    navigation: bool,
) -> Option<HttpResponse> {
    let req = session.req_header();
    let (ticket, id) = token.split_once('.')?;
    if ticket.len() != 32 || id.len() > MAX_ID_LEN {
        return None;
    }
    let pending = peek_pending(id)?;
    let retry::Recovery::Confirm(claim) =
        pending.retry.as_ref()?.get()?.as_ref()?
    else {
        return None;
    };
    let expected = if navigation {
        if !document::matches_document(session, &pending) {
            return None;
        }
        claim.document_ticket.get()?
    } else {
        &claim.ticket
    };
    let age = now.saturating_duration_since(claim.created);
    if age >= LIFETIME
        || !pingap_core::constant_time_eq(
            ticket.as_bytes(),
            expected.simple().to_string().as_bytes(),
        )
        || get_host(req).as_deref() != Some(pending.site_id.as_str())
        || get_req_header_value(req, "user-agent")
            != Some(pending.user_agent.as_str())
    {
        return None;
    }
    let agent = PingWafAgent::instance()?;
    let site = agent.get_rules_for_domain(&pending.site_id)?;
    if !Weak::ptr_eq(&claim.site, &Arc::downgrade(&site)) || site.is_paused() {
        return None;
    }
    let trust = proxy_trust_for(&site)?;
    let secure = ctx.conn.tls_version.is_some()
        || pingap_core::resolve_scheme_with_trust(session, ctx, &trust)
            == "https";
    if navigation && !secure {
        return None;
    }
    let ip = resolve_client_ip_with_trust(session, &trust)?;
    let forwarded = forwarded_visitor(session, &trust, &ip);
    let engine = claim.engine.upgrade()?;
    ctx.state.request_id = Some(id.to_string());
    ctx.conn.client_ip = Some(ip.clone());
    let response = if agent.is_ip_blocked(&site.site_id, &ip) {
        block_page(id, "address confirmation failed")
    } else if VERIFY_LIMITER.allow(
        &guard_key(&pending.site_id, &ip),
        claim.limits.verify_limit,
        now_secs(),
    ) != LimitDecision::Allow
    {
        json_limit(id, LIMIT_WINDOW_SECS as u64, "rate_limited")
    } else if !navigation
        && secure
        && !forwarded
        && source(session, Some(&trust), false) == Source::HeaderMissing
        && let Some(offer) =
            document::offer(req, id, &pending, claim, LIFETIME - age)
    {
        tracing::info!(
            request_id = id,
            "challenge awaiting original document address"
        );
        offer
    } else if !forwarded || ip != pending.client_ip {
        warn!(
            request_id = id,
            source = ?source(session, Some(&trust), forwarded),
            navigation,
            "challenge address confirmation refused"
        );
        block_page(id, "address confirmation failed")
    } else {
        let result = engine.finish_pending(&claim.proof, secure);
        verify::finish_verification(
            &pending,
            id,
            &ip,
            claim.limits,
            engine.cookie_name(),
            result,
            if navigation {
                verify::Delivery::Document
            } else {
                verify::Delivery::Confirmation
            },
        )
    };
    crate::waf::emit_verification_access(
        session,
        ctx,
        &pending.site_id,
        &ip,
        &response,
    );
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::super::tests::install_challenge_agent;
    use super::*;
    use pingora::protocols::{SocketDigest, l4::socket::SocketAddr};
    use pingwaf_proto::control_plane as proto;

    async fn request(header: &str) -> Session {
        let raw = format!(
            "GET {ENDPOINT} HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Browser\r\n{header}\r\n\r\n"
        );
        let mut session = Session::new_h1(Box::new(
            tokio_test::io::Builder::new().read(raw.as_bytes()).build(),
        ));
        session.read_request().await.unwrap();
        let socket = SocketDigest::from_raw_fd(-1);
        socket
            .peer_addr
            .set(Some(SocketAddr::Inet("192.0.2.11:443".parse().unwrap())))
            .unwrap();
        session
            .as_downstream_mut()
            .digest_mut()
            .unwrap()
            .socket_digest = Some(Arc::new(socket));
        session
    }

    #[tokio::test]
    async fn peer_fallback_distinguishes_header_failures_from_untrusted_peers()
    {
        let trust = ProxyTrust::new(
            true,
            "cf-connecting-ip",
            false,
            &["192.0.2.0/24".into()],
        );
        for (header, expected) in [
            ("Accept: */*", Source::HeaderMissing),
            ("CF-Connecting-IP: ::ffff:192.0.2.11", Source::HeaderIsPeer),
            ("CF-Connecting-IP: bad", Source::HeaderInvalid),
            (
                "CF-Connecting-IP: 192.0.2.11\r\nCF-Connecting-IP: 192.0.2.11",
                Source::HeaderDuplicate,
            ),
        ] {
            let session = request(header).await;
            assert_eq!(source(&session, Some(&trust), false), expected);
            assert_eq!(source(&session, None, false), Source::TrustDisabled);
            let empty = ProxyTrust::new(true, "cf-connecting-ip", false, &[]);
            assert_eq!(
                source(&session, Some(&empty), false),
                Source::UntrustedPeer
            );
        }
    }

    #[tokio::test]
    async fn confirmation_expires_and_checks_bans_limits_and_site_generation() {
        let (_guard, agent, _dir) = install_challenge_agent(None).await;
        let config = proto::SiteConfig {
            sites: vec![proto::Site {
                id: "site-1".into(),
                domain: "example.com".into(),
                trust_proxy_headers: true,
                trusted_header: "cf-connecting-ip".into(),
                trusted_proxy_ranges: vec!["192.0.2.0/24".into()],
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        agent.rule_cache.update_from_site_config(&config).unwrap();
        let host = "example.com";
        let ip = "198.51.100.224";
        let site = agent.get_rules_for_domain(host).unwrap();
        let id = generate_request_id();
        let nonce = store_pending(
            &id,
            host,
            "/",
            ip,
            "Browser",
            0,
            ChallengeKind::CloudflareBot,
        )
        .unwrap();
        let pending = peek_pending(&id).unwrap();
        let engine = Arc::new(ChallengeEngine::new(ChallengeConfig::default()));
        let limits = ChallengeLimits::standalone(4, 8, 10, 1);
        let mut submission = ChallengeSubmission {
            request_id: id.clone(),
            challenge_nonce: nonce,
            solution: "ok".into(),
            fingerprint_json: super::super::tests::pages::fingerprint_json(
                "Browser",
            ),
            site_id: host.into(),
            timestamp: now_secs() - 600,
        };
        let offer = |s: &ChallengeSubmission| {
            pending.offer_confirmation(s, &engine, &site, limits)
        };
        assert!(offer(&submission).is_none());
        submission.timestamp = now_secs();
        let response = offer(&submission).unwrap();
        assert_eq!(response.status, 403);
        assert!(offer(&submission).is_none());
        let body: serde_json::Value =
            serde_json::from_slice(&response.body).unwrap();
        let ticket = body["ticket"].as_str().unwrap();
        let session = request(&format!(
            "CF-Connecting-IP: {ip}\r\n{HEADER}: {ticket}.{id}"
        ))
        .await;
        assert!(
            confirm(&session, &mut Ctx::default(), Instant::now() + LIFETIME)
                .is_none()
        );
        let attempt = || confirm_address(&session, &mut Ctx::default());
        agent.rule_cache.block_ip("site-1", ip, None, "test");
        assert_eq!(attempt().status, 403);
        agent.rule_cache.unblock_ip("site-1", ip);
        assert_eq!(
            VERIFY_LIMITER.allow(&guard_key(host, ip), 1, now_secs()),
            LimitDecision::Allow
        );
        assert_eq!(attempt().status, 429);
        VERIFY_LIMITER.clear();
        agent.rule_cache.update_from_site_config(&config).unwrap();
        assert_eq!(attempt().status, 403);
        assert!(consume_pending(&id, &pending));
    }
}
