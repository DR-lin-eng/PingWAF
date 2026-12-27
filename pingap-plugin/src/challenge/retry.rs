//! A Bot JS navigation can use a different network path from its XHR.
//! A proof from the old address never grants clearance at the new one.

use super::*;
use pingwaf_agent::cache::DefenseSignal;
use pingwaf_challenge::js_challenge::verify::{
    verify_proof_of_work, verify_timestamp,
};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use uuid::Uuid;

/// Call only with the result of resolve_client_ip_with_trust. Missing,
/// invalid and duplicate headers all resolve to the peer and fail this test.
pub(crate) fn forwarded_visitor(
    session: &Session,
    trust: &ProxyTrust,
    client: &str,
) -> bool {
    trust.enabled
        && session
            .client_addr()
            .and_then(|a| a.as_inet())
            .is_some_and(|peer| {
                let peer = peer.ip().to_canonical();
                trust.peer_is_trusted(peer)
                    && client.parse::<IpAddr>().is_ok_and(|ip| ip != peer)
            })
}

/// A single reservation covers both recovery paths, including races.
#[derive(Clone)]
pub(super) enum Recovery {
    Address(AddressProof),
    Confirm(confirm::Confirmation),
}

/// Inline, fixed-size storage counted by the pending map's byte budget.
#[derive(Clone)]
pub(super) struct AddressProof {
    address: IpAddr,
    nonce: Uuid,
    difficulty: u32,
    fingerprint: [u8; 32],
}

impl PendingChallenge {
    pub(super) fn address_proof(&self) -> Option<&AddressProof> {
        match self.retry.as_ref()?.get()?.as_ref()? {
            Recovery::Address(proof) => Some(proof),
            Recovery::Confirm(_) => None,
        }
    }

    /// Only the original, server-generated nonce can request a fresh proof.
    /// The caller has already checked the host, UA, fingerprint UA and
    /// verification budget. Keep the old binding intact until either proof
    /// wins consume_pending, even if this request races the original owner.
    pub(super) fn offer_address_retry(
        &self,
        submission: &ChallengeSubmission,
        ip: &str,
        limits: ChallengeLimits,
        max_age: i64,
    ) -> Option<HttpResponse> {
        let slot = self.retry.as_ref()?;
        let address = ip.parse().ok()?;
        if slot.get().is_some()
            || self.user_agent.is_empty()
            || !verify_timestamp(submission.timestamp, max_age)
            || !verify_proof_of_work(
                &self.nonce,
                &submission.solution,
                self.difficulty,
            )
        {
            return None;
        }

        // Exactly one request can reserve the retry, including its budgets.
        // An exhausted budget cannot leave a usable nonce in the slot.
        let mut response = None;
        slot.get_or_init(|| {
            let request = MintRequest {
                method: "POST",
                request_id: &submission.request_id,
                original_url: VERIFY_ENDPOINT,
                site_id: &self.site_id,
                client_ip: ip,
                user_agent: &self.user_agent,
                request_rate: 0,
                kind: ChallengeKind::Js,
                fallback: limits,
                fallback_rate_threshold: u32::MAX,
            };
            let difficulty = match issue_difficulty(&request) {
                Ok(difficulty) => difficulty.max(self.difficulty),
                Err(limit) => {
                    response = Some(limit);
                    return None;
                },
            };
            if let Some(seconds) = crate::waf::challenge_signal(
                &self.site_id,
                ip,
                request.request_id,
                VERIFY_ENDPOINT,
                "POST",
                DefenseSignal::Issued,
                403,
            ) {
                response = Some(json_limit(
                    request.request_id,
                    seconds.into(),
                    "rate_limited",
                ));
                return None;
            }
            let nonce = Uuid::new_v4();
            let body = serde_json::json!({
                "error": "client_address_changed",
                "request_id": request.request_id,
                "nonce": nonce.simple().to_string(),
                "difficulty": difficulty,
            });
            response = Some(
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
            );
            Some(Recovery::Address(AddressProof {
                address,
                nonce,
                difficulty,
                fingerprint: Sha256::digest(
                    submission.fingerprint_json.as_bytes(),
                )
                .into(),
            }))
        });
        response
    }
}

impl AddressProof {
    pub(super) fn issued_to(&self, ip: &str) -> bool {
        ip.parse::<IpAddr>() == Ok(self.address)
    }

    pub(super) fn matches(
        &self,
        ip: &str,
        nonce: Option<&str>,
        fingerprint: &str,
    ) -> bool {
        self.issued_to(ip)
            && nonce
                == Some(
                    self.nonce
                        .simple()
                        .encode_lower(&mut Uuid::encode_buffer()),
                )
            && self.fingerprint
                == <[u8; 32]>::from(Sha256::digest(fingerprint.as_bytes()))
    }

    pub(super) fn proof(&self) -> (String, u32) {
        (self.nonce.simple().to_string(), self.difficulty)
    }
}
