// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Challenge plugin — CC protection / "5-second shield".
//!
//! Runs at [`PluginStep::EarlyRequest`]. For every request it either:
//! * serves the `/_pingwaf/challenge/verify` endpoint (solution submission), or
//! * asks the [`ChallengeEngine`] whether the visitor should be challenged and,
//!   if so, returns the JS challenge page (503) or a hard block (403).
//!
//! The WAF plugin delegates its `Challenge` verdicts here: both plugins share
//! the [`PENDING_CHALLENGES`] store so a challenge issued by one can be
//! verified by the other's verify endpoint.

mod confirm;
pub(crate) use confirm::{confirm_address, is_confirmation};
mod document;
pub(crate) use document::confirm_document;
mod delivery;
mod guards;
pub(crate) use delivery::{is_document, json_limit, waiting_response};
mod pages;
mod pending;
mod render;
mod retry;
mod site;
mod verify;

use super::{
    Error, get_hash_key, get_int_conf_or_default, get_str_conf,
    get_str_slice_conf,
};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use dashmap::DashMap;
use guards::*;
pub(crate) use guards::{
    ChallengeLimits, DEFAULT_ISSUE_LIMIT_PER_MIN, DEFAULT_VERIFY_LIMIT_PER_MIN,
    MintRequest, mint_challenge,
};
use http::header;
use http::{HeaderValue, StatusCode};
use pages::*;
pub(crate) use pages::{
    basic_auth_page, block_page, fail_closed_page, paused_page, rate_limit_page,
};
#[cfg(test)]
pub(crate) use pending::peek_pending;
use pending::*;
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    Ctx, HTTP_HEADER_CONTENT_HTML, HttpResponse, Plugin, PluginStep,
    ProxyTrust, RequestPluginResult, ensure_client_ip, get_cookie_value,
    get_host, get_req_header_value, resolve_client_ip_with_trust,
};
use pingora::proxy::Session;
use pingwaf_agent::PingWafAgent;
use pingwaf_agent::cache::{
    ChallengeConfig as CacheChallengeConfig,
    ChallengeLevel as CacheChallengeLevel,
};
use pingwaf_challenge::js_challenge::page::{
    ChallengePageParams, REQUIRED_DOM_IDS, challenge_scripts,
    generate_interactive_challenge_html, generate_js_challenge_html,
    generate_managed_challenge_html,
};
use pingwaf_challenge::{
    AdaptiveDifficulty, BrowserFingerprint, ChallengeConfig, ChallengeDecision,
    ChallengeEngine, ChallengeRequest, ChallengeSubmission, ClearanceLevel,
    DEFAULT_MAX_TRACKED_KEYS, DIFFICULTY_DECAY_SECS, DifficultyState,
    FixedWindowLimiter, LIMIT_WINDOW_SECS, LimitDecision, MAX_FAILURE_STEPS,
    VerifyResult, generate_request_id,
};
use render::*;
pub(crate) use retry::forwarded_visitor;
pub(crate) use site::resolve_cookie_secret;
use site::*;
use std::borrow::Cow;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tera::{Context, Tera};
use tracing::{debug, warn};
#[cfg(test)]
use verify::safe_redirect_target;

use crate::host_cache::{HostCacheSweep, touch};

type Result<T, E = Error> = std::result::Result<T, E>;

/// Endpoint the challenge page POSTs its proof-of-work solution to.
pub(crate) const VERIFY_ENDPOINT: &str = "/_pingwaf/challenge/verify";

/// Maximum request-body size accepted on the verify endpoint (64 KiB).
const MAX_VERIFY_BODY: usize = 64 * 1024;

/// Sliding fixed-window (60s) length used for per-IP rate estimation.
const RATE_WINDOW_SECS: i64 = 60;

#[inline]
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Which challenge page to render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengeKind {
    Js,
    /// A bot_js navigation with an address supplied by a trusted proxy.
    ProxiedBot,
    /// A proxied Bot navigation using the site's CF-Connecting-IP policy.
    CloudflareBot,
    Managed,
    Interactive,
}

/// CC protection / browser challenge plugin.
pub struct ChallengePlugin {
    plugin_step: PluginStep,
    /// Statically configured engine: the decision engine in standalone mode
    /// and the clearance-cookie signer everywhere (per-site engines share its
    /// secret, and only the nonce — which never depends on the engine — is
    /// needed to verify a submission).
    engine: Arc<ChallengeEngine>,
    hash_value: String,
    enabled: bool,
    cookie_name: String,
    cookie_secret: String,
    /// Per-site decision engines built from agent rules, keyed by host.
    site_engines: DashMap<String, CachedChallengeEngine>,
    /// Sweep gate for the `site_engines` host cache (TTL + hard cap).
    engine_sweep: HostCacheSweep,
    /// Per host+IP request counter used to feed `request_rate` to the engine.
    rates: FixedWindowLimiter,
    /// Guards used when no per-site configuration resolves: standalone mode,
    /// or a request whose site has no challenge settings.
    standalone_limits: ChallengeLimits,
}

impl ChallengePlugin {
    /// Create a new plugin from configuration.
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!("new challenge plugin");
        Self::try_from(params)
    }

    /// Record a hit for `ip` and return its request count in the current
    /// 60-second window.
    fn record_rate(&self, ip: &str) -> u32 {
        self.rates.count(ip, now_secs()).unwrap_or(1)
    }
}
impl TryFrom<&PluginConf> for ChallengePlugin {
    type Error = Error;

    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let category = PluginCategory::Challenge.to_string();

        // A challenge plugin that is added is meant to be active; only an
        // explicit `enabled = false` disables it.
        let enabled = value
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let under_attack_mode = value
            .get("under_attack_mode")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let clearance_duration_secs =
            get_int_conf_or_default(value, "clearance_duration_secs", 1800);
        let rate_threshold =
            get_int_conf_or_default(value, "rate_threshold", 100) as u32;
        // Standalone guards. `pow_difficulty` is the base a quiet visitor
        // solves; `pow_max_difficulty` is the adaptive ceiling (clamped up to
        // the base, so a site that raises the base keeps a coherent pair).
        let pow_difficulty =
            get_int_conf_or_default(value, "pow_difficulty", 20) as u32;
        let pow_max_difficulty = get_int_conf_or_default(
            value,
            "pow_max_difficulty",
            i64::from(pingwaf_challenge::DEFAULT_MAX_DIFFICULTY),
        ) as u32;
        let standalone_limits = ChallengeLimits {
            adaptive: AdaptiveDifficulty::new(
                pow_difficulty,
                pow_max_difficulty,
            ),
            issue_limit: get_int_conf_or_default(
                value,
                "pow_issue_limit_per_min",
                i64::from(DEFAULT_ISSUE_LIMIT_PER_MIN),
            )
            .clamp(0, i64::from(u32::MAX)) as u32,
            verify_limit: get_int_conf_or_default(
                value,
                "pow_verify_limit_per_min",
                i64::from(DEFAULT_VERIFY_LIMIT_PER_MIN),
            )
            .clamp(0, i64::from(u32::MAX)) as u32,
        };

        let mut cookie_secret =
            resolve_cookie_secret(&get_str_conf(value, "cookie_secret"));
        if cookie_secret.is_empty() {
            // Unreachable with the resolution above, but never sign with an
            // empty key.
            cookie_secret = FALLBACK_COOKIE_SECRET.clone();
        }
        let mut cookie_name = get_str_conf(value, "cookie_name");
        if cookie_name.is_empty() {
            cookie_name = "__pingwaf_clearance".to_string();
        }
        let exempt_paths = get_str_slice_conf(value, "exempt_paths");
        let exempt_user_agents =
            get_str_slice_conf(value, "exempt_user_agents");

        let plugin_step = match super::get_step_conf_in(
            value,
            "challenge",
            PluginStep::EarlyRequest,
            &[PluginStep::EarlyRequest, PluginStep::Request],
        ) {
            Ok(step) => step,
            Err(e) => {
                return Err(Error::Invalid {
                    category,
                    message: e.to_string(),
                });
            },
        };

        let config = ChallengeConfig {
            enabled,
            under_attack_mode,
            default_level: ClearanceLevel::NonInteractive,
            clearance_duration_secs,
            exempt_paths,
            exempt_user_agents,
            rate_threshold,
            browser_integrity_check: value
                .get("browser_integrity_check")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            tls_fingerprint_check: false,
            cookie_secret: cookie_secret.clone(),
            cookie_name: cookie_name.clone(),
            pow_difficulty,
            submission_max_age_secs: get_int_conf_or_default(
                value,
                "submission_max_age_secs",
                300,
            ),
        };

        Ok(Self {
            plugin_step,
            engine: Arc::new(ChallengeEngine::new(config)),
            hash_value,
            enabled,
            cookie_name,
            cookie_secret,
            standalone_limits,
            site_engines: DashMap::new(),
            engine_sweep: HostCacheSweep::default(),
            rates: FixedWindowLimiter::new(RATE_WINDOW_SECS, 65_536),
        })
    }
}

#[async_trait]
impl Plugin for ChallengePlugin {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }

        // ACME http-01 validation requests are answered by the proxy before
        // the plugin chain runs; skip them here too, as a second line of
        // defense: challenging a CA verification request would make the
        // certificate unissuable regardless of `exempt_paths`.
        if crate::waf::is_acme_challenge_path(session.req_header().uri.path()) {
            return Ok(RequestPluginResult::Continue);
        }

        let path = session.req_header().uri.path().to_string();
        let method = session.req_header().method.as_str().to_string();

        // The verify endpoint is always served, even if challenges would
        // otherwise be skipped for this path.
        if path == VERIFY_ENDPOINT && method == "POST" {
            return self.handle_verify(session, ctx).await;
        }

        // Only the decision path needs the feature switch. The verify endpoint
        // above must stay reachable even when CC/challenge settings are off:
        // the WAF plugin can issue a challenge page on its own, and without
        // this endpoint the browser's solution falls through to the upstream
        // (typically an auth redirect) and shows "Verification Failed".
        if !self.enabled {
            return Ok(RequestPluginResult::Skipped);
        }

        if ctx
            .features
            .as_ref()
            .and_then(|f| f.plugin_state.as_ref())
            .is_some_and(|s| s.contains_key(super::waf::SKIP_CC))
        {
            return Ok(RequestPluginResult::Continue);
        }
        // A path exception that skips the challenge layer exempts this
        // request from the standalone challenge gate too. The fast path is
        // the pending-access entry the WAF stamps when it runs; a missing
        // entry (WAF not in the chain, table full) falls through to the
        // direct site-rule lookup below.
        if let Some(request_id) = ctx.state.request_id.as_deref()
            && (super::waf::pending_path_bypasses_challenge(request_id)
                || super::waf::pending_path_bypasses_rate_limit(request_id))
        {
            return Ok(RequestPluginResult::Continue);
        }

        let host = get_host(session.req_header())
            .unwrap_or_default()
            .to_string();
        // Resolve the site's exceptions directly instead of relying only on
        // the WAF's pending-access handshake: the WAF may be absent from the
        // chain or its pending table may be full, yet `skip_layers = ["*"]`
        // must still suppress this gate.
        if super::waf::path_exception_skips_challenge(&host, &path) {
            return Ok(RequestPluginResult::Continue);
        }
        // Sites behind a CDN/proxy derive the client IP from the trusted
        // forwarded header so challenge rate limiting keys on the real
        // visitor address.
        if let Some(trust) = site_proxy_trust(&host)
            && let Some(ip) = resolve_client_ip_with_trust(session, &trust)
        {
            ctx.conn.client_ip = Some(ip);
        }
        let client_ip = ensure_client_ip(session, ctx).to_string();
        let user_agent =
            get_req_header_value(session.req_header(), "user-agent")
                .unwrap_or_default()
                .to_string();

        let Some((engine, limits)) = self.site_challenge(&host) else {
            return Ok(RequestPluginResult::Continue);
        };

        // Exempt health checks must not spend the fixed client budget.
        if pingwaf_challenge::js_challenge::is_exempt_path(
            &engine.config().exempt_paths,
            &path,
        ) {
            return Ok(RequestPluginResult::Continue);
        }

        // A clearance cookie issued for *this* host short-circuits
        // everything. Per-site engines share this engine's secret, so a valid
        // signature only says that some site in this deployment issued the
        // cookie — the site id inside it is what says which. Without the
        // comparison, solving the challenge on one site exempted every site
        // the deployment serves (the WAF's clearance path has always bound
        // the two; see `waf::clearance_valid`). The level is checked too, so
        // a JS clearance cannot stand in for an interactive one.
        if let Some(cookie) =
            get_cookie_value(session.req_header(), &self.cookie_name)
            && let Some(payload) = self.engine.validate_clearance(&cookie)
            && payload.site_id == host
            && engine.clearance_level_sufficient(&payload)
        {
            return Ok(RequestPluginResult::Continue);
        }

        // Rate windows are per site so one domain's burst never charges
        // another's budget.
        let rate_key = guard_key(&host, &client_ip);
        let request_rate = self.record_rate(&rate_key);
        let challenge_request = ChallengeRequest {
            path,
            method,
            client_ip: client_ip.clone(),
            user_agent: user_agent.clone(),
            cookies: Vec::new(),
            has_js_support: None,
            request_rate,
            // The host is this deployment's site id, on the issuing side and
            // the checking side alike: the challenge page is built with it
            // (see `build_challenge_response` below) and the cookie it issues
            // is bound to it.
            site_id: host.clone(),
        };

        let decision = engine.should_challenge(&challenge_request);

        if decision == ChallengeDecision::Pass {
            return Ok(RequestPluginResult::Continue);
        }
        if decision == ChallengeDecision::Block {
            let request_id = ctx
                .state
                .request_id
                .clone()
                .unwrap_or_else(generate_request_id);
            ctx.state.request_id = Some(request_id.clone());
            let response = if ctx.state.llm_gateway {
                crate::waf::gateway::blocked(&request_id)
            } else {
                block_page(&request_id, "blocked by challenge policy")
            };
            // L3-005: plugin-generated responses never reach the access-log
            // response phase; emit the entry here so the refusal stays
            // visible in analytics.
            super::waf::emit_challenge_access(
                session, ctx, &host, &client_ip, &response,
            );
            return Ok(RequestPluginResult::Respond(response));
        }

        let req = session.req_header();
        let document = !ctx.state.llm_gateway
            && is_document(
                req.method.as_str(),
                req.headers.iter().map(|(name, value)| {
                    (name.as_str(), value.to_str().unwrap_or_default())
                }),
            );
        if !document {
            let id =
                ctx.state.request_id.get_or_insert_with(generate_request_id);
            let response =
                json_limit(id, LIMIT_WINDOW_SECS as u64, "rate_limited");
            crate::waf::emit_challenge_access(
                session, ctx, &host, &client_ip, &response,
            );
            return Ok(RequestPluginResult::Respond(response));
        }

        // Any challenge flavour needs the original URL and a request id.
        let uri = &session.req_header().uri;
        let original_url = match uri.query() {
            Some(q) => format!("{}?{}", uri.path(), q),
            None => uri.path().to_string(),
        };
        // The same value the request was evaluated against, so the cookie
        // issued here is bound to exactly the site it was checked for.
        let site_id = challenge_request.site_id;
        let request_id = ctx
            .state
            .request_id
            .clone()
            .unwrap_or_else(generate_request_id);
        ctx.state.request_id = Some(request_id.clone());

        let kind = match decision {
            ChallengeDecision::ManagedChallenge => ChallengeKind::Managed,
            ChallengeDecision::InteractiveChallenge => {
                ChallengeKind::Interactive
            },
            _ => ChallengeKind::Js,
        };

        // One guarded mint for every issuer: the shared per-host+IP budget
        // decides between a challenge page and an explicit 429, and the
        // shared pressure decides the adaptive difficulty. The issued
        // difficulty is recorded in the pending entry, so verification checks
        // exactly what the page was told.
        let outcome = mint_challenge(MintRequest {
            method: req.method.as_str(),
            request_id: &request_id,
            original_url: &original_url,
            site_id: &site_id,
            client_ip: &client_ip,
            user_agent: &user_agent,
            request_rate,
            kind,
            fallback: limits,
            fallback_rate_threshold: engine.config().rate_threshold,
        });
        let response = outcome.into_response();
        // L3-005: the challenge 503 never reached the access-log response
        // phase, so analytics showed none of the challenged traffic. Emit
        // the entry here, keyed by the host the challenge was issued for.
        super::waf::emit_challenge_access(
            session, ctx, &site_id, &client_ip, &response,
        );
        Ok(RequestPluginResult::Respond(response))
    }
}

register_plugin!("challenge", ChallengePlugin);

#[cfg(test)]
pub(crate) mod tests;
