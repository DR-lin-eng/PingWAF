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

//! WAF plugin — inspects every request against the PingWAF detection engine.
//!
//! Runs at [`PluginStep::EarlyRequest`], ahead of most other plugins. Rules are
//! resolved per request:
//! * When a [`PingWafAgent`] control-plane instance is running, site rules for
//!   the request's domain are used (cached per-domain and rebuilt when the
//!   agent's config hash changes).
//! * Otherwise (standalone pingap) the locally configured engine is used.
//!
//! Verdicts map onto the proxy pipeline: `Pass`/`Monitor` continue, `Block`
//! returns 403, and `Challenge` delegates to the challenge subsystem.

mod access;
mod access_log;
mod body;
mod bots;
mod clearance;
mod configuration;
mod defense;
pub(crate) use defense::challenge_signal;
mod events;
mod exceptions;
pub(crate) mod gateway;
mod headers;
mod identity;
mod rate_limit;
mod request;
mod response;
mod site;
mod traffic;
mod verdict;

use crate::host_cache::unix_now;
pub(crate) use access::lookup_country;
use access::*;
use access_log::*;
pub use access_log::{PENDING_ACCESS_SWEEP_TTL, sweep_stale_access};
pub(crate) use access_log::{
    amend_pending_access_identity, emit_challenge_access,
    emit_verification_access, pending_path_bypasses_challenge,
    pending_path_bypasses_rate_limit,
};
use body::*;
pub(crate) use bots::contains_ignore_case;
use bots::*;
use clearance::*;
use configuration::*;
pub(crate) use exceptions::path_exception_skips_challenge;
use exceptions::*;
use headers::*;
use identity::*;
use rate_limit::*;
use site::*;
pub(crate) use traffic::SKIP_CC;
use verdict::VerdictOutcome;

use super::{
    Error, get_bool_conf, get_hash_key, get_int_conf_or_default, get_str_conf,
    get_str_slice_conf,
};
use crate::bot_dns::{DnsVerdict, bot_dns_verifier, known_bot_family};
use crate::challenge::{
    ChallengeKind, ChallengeLimits, DEFAULT_ISSUE_LIMIT_PER_MIN,
    DEFAULT_VERIFY_LIMIT_PER_MIN, MintRequest, VERIFY_ENDPOINT,
    basic_auth_page, block_page, fail_closed_page, mint_challenge, paused_page,
    rate_limit_page, resolve_cookie_secret,
};
use crate::host_cache::{HostCacheSweep, touch};
use crate::path_filter::{MatchType, PathFilter};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use http::{HeaderName, HeaderValue};
use ipnet::IpNet;
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    Ctx, HTTP_HEADER_NAME_X_REQUEST_ID, HttpResponse, Plugin, PluginStep,
    ProxyTrust, RequestPluginResult, ResponseBodyPluginResult,
    ResponsePluginResult, constant_time_eq, ensure_client_ip, get_host,
    resolve_client_ip_with_trust,
};
use pingap_util::{IpRules, base64_decode};
use pingora::http::{ResponseHeader, Version};
use pingora::proxy::Session;
use pingwaf_agent::body_budget::{BodyBudget, LOG_BODY_BUDGET_BYTES};
use pingwaf_agent::cache::{
    AiCrawlConfig as CacheAiCrawlConfig,
    BasicAuthConfig as CacheBasicAuthConfig,
    BotProtectionConfig as CacheBotProtection, GeoConfig as CacheGeoConfig,
    IpAccessAction as CacheIpAccessAction,
    PathExceptionConfig as CachePathException,
    RateLimitRule as CacheRateLimitRule, SiteRules as CacheSiteRules,
    SslConfig as CacheSslConfig, WafAction as CacheWafAction,
    WafConfig as CacheWafConfig, WafMode as CacheWafMode,
    WafRule as CacheWafRule,
};
use pingwaf_agent::{AccessLogEntry, PingWafAgent, SecurityEvent};
use pingwaf_challenge::{
    CLEARANCE_COOKIE_NAME, CookieManager, generate_request_id,
};
use pingwaf_waf::rules::{
    EvalContext, Expression, evaluate as evaluate_expression, parse_expression,
};
use pingwaf_waf::{
    CategorySet, CompiledRule, RequestData, RuleAction, ScoreBreakdown,
    StackSet, WafAction, WafEngine, WafEngineConfig, WafLevel, WafMode,
    WafVerdict,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};
use tor_geoip::GeoipDb;
use tracing::{debug, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

/// Per-request ACME http-01 path prefix. Requests under it are never
/// evaluated: blocking or challenging a CA validation request would make
/// the site's certificate unissuable.
pub(crate) const ACME_HTTP_01_PATH_PREFIX: &str =
    "/.well-known/acme-challenge/";

/// Returns true only for a syntactically plausible ACME HTTP-01 token.
/// A prefix-only exemption would release traversal and arbitrary payloads;
/// the CA token is base64url-ish and never contains `/`, `.` or `%`.
pub(crate) fn is_acme_challenge_path(path: &str) -> bool {
    let Some(token) = path.strip_prefix(ACME_HTTP_01_PATH_PREFIX) else {
        return false;
    };
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Web Application Firewall plugin.
pub struct WafPlugin {
    plugin_step: PluginStep,
    /// Locally configured engine; shared and hot-reloadable.
    engine: Arc<RwLock<WafEngine>>,
    mode: WafMode,
    // TODO: parsed from config but not yet wired into WafEngine (detections/
    // ml_enabled/ml_threshold are currently ignored at runtime)
    #[allow(dead_code)]
    paranoia_level: u8,
    #[allow(dead_code)]
    anomaly_threshold: u32,
    #[allow(dead_code)]
    detections: Vec<String>,
    #[allow(dead_code)]
    ml_enabled: bool,
    #[allow(dead_code)]
    ml_threshold: f64,
    /// Inspect the full request body with the WAF engine. Off by default:
    /// scanning arbitrary bodies is expensive. Independent of this flag the
    /// first KiB of every body is captured for the access log.
    inspect_body: bool,
    max_body_size: usize,
    /// Guards used when a `Challenge` verdict has to mint a page for a site
    /// that carries no challenge configuration (standalone mode): this
    /// plugin's `pow_difficulty` as the base, the documented adaptive ceiling
    /// and per-IP issuance budget. A site that does carry settings uses those
    /// instead — see [`mint_challenge`].
    mint_fallback: ChallengeLimits,
    /// Max time a body may stay withheld from the upstream before the
    /// fail-open flush (`min(configured, 30s)`, default 30s).
    body_stage_timeout: Duration,
    /// What to do when the staging budget runs out. `balanced` (default)
    /// forwards the checked prefix and emits `body_prefix_only`; `strict`
    /// rejects instead of forwarding an uninspected tail.
    body_stage_policy: BodyStagePolicy,
    /// What to do when `Content-Encoding` cannot be undone. `inspect_wire`
    /// (default) scans the encoded bytes and marks the body uninspected;
    /// `reject` answers 415.
    encoded_body_policy: EncodedBodyPolicy,
    /// What to do when the scan surface was truncated (query/form/value/body
    /// cap or the inspection deadline). `monitor` (default) forwards and
    /// emits an event; `reject` answers 413. `body_stage_policy = strict`
    /// keeps its old "reject a truncated body" behaviour either way.
    truncated_body_policy: TruncatedBodyPolicy,
    hash_value: String,
    /// Per-domain engines built from agent rules, keyed by host.
    site_contexts: DashMap<String, CachedSite>,
    /// Shared compiled contexts keyed by site id. Alternates and wildcard
    /// matches map to the same `Arc<SiteContext>` instead of rebuilding the
    /// WAF engine/access policies for every hostname.
    site_contexts_by_id: DashMap<String, CachedSite>,
    /// Sweep gate for the `site_contexts` host cache (TTL + hard cap).
    context_sweep: HostCacheSweep,
    /// Separate sweep gate for the by-site id table, so a deleted site's
    /// compiled automaton cannot stay resident forever.
    site_context_sweep: HostCacheSweep,
    /// Rate limit counters of every site. Kept on the plugin so they survive
    /// per-site context rebuilds.
    rate_counters: RateCounters,
}

#[async_trait]
impl Plugin for WafPlugin {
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
        if step == PluginStep::ProxyUpstream {
            return Ok(request::random_path::before_origin(self, session, ctx));
        }
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        // Request-phase start, used to stamp `Server-Timing` on responses this
        // plugin generates itself (there is no upstream to time).
        let started = Instant::now();
        if let Some(response) =
            crate::challenge::confirm_document(session, ctx)?
        {
            return Ok(RequestPluginResult::Respond(response));
        }
        if crate::challenge::is_confirmation(session) {
            return Ok(RequestPluginResult::Respond(
                crate::challenge::confirm_address(session, ctx),
            ));
        }
        // ACME http-01 validation requests are answered by the proxy before
        // the plugin chain runs; skip them here too, as a second line of
        // defense: no rule evaluation, no challenge, no block page — a CA
        // validation request must never see a 403. Restrict the exemption to
        // a real token shape: a bare prefix would also release
        // `/.well-known/acme-challenge/../../admin` from every rule.
        if is_acme_challenge_path(session.req_header().uri.path()) {
            return Ok(RequestPluginResult::Skipped);
        }
        // The clearance endpoint is served by the challenge plugin. A rule
        // that matches every path (or `/_pingwaf/...`) must not challenge the
        // verification POST itself — that turns the challenge page into a
        // loop with no way to obtain a cookie. Exact path and method only, so
        // `/_pingwaf/challenge/verify/../admin` is not exempted.
        if session.req_header().method == http::Method::POST
            && session.req_header().uri.path() == VERIFY_ENDPOINT
        {
            return Ok(RequestPluginResult::Skipped);
        }
        // The visitor-auth endpoints are the site's own front door, and they run
        // *after* this plugin in the chain — so a rule that matched them would
        // answer the login page with a block page, and the visitor would have
        // no way in at all. Found by driving the flow: a burst of sign-ins
        // tripped a rule and every subsequent visit to `/_pingwaf/login`
        // returned 403 "Request Blocked" until the IP was unblocked by hand.
        //
        // Only the endpoints themselves are skipped, and only when the chain
        // actually carries the plugin that serves them. A prefix test would
        // hand `/_pingwaf/<anything>` — including `/_pingwaf/../admin`, which
        // most origins normalise back — to the upstream with no rule
        // evaluation at all, on every site, whether or not it has a login page.
        // That is a way *around* the WAF, which is the opposite of what a
        // front door should be.
        //
        // The site check matters for the same reason: on a site with no login
        // page these paths are not an endpoint at all, they are just a path,
        // and a path that skips every rule is a hole.
        if crate::visitor_auth::is_owned_path(session.req_header().uri.path())
            && site_serves_a_login_page(session)
        {
            return Ok(RequestPluginResult::Skipped);
        }
        // Method attribution (see pingwaf-profiler): the timer books the
        // `waf` module row as well, so there is no second timer to keep in
        // sync.
        let _profile = pingwaf_profiler::timed_method(
            pingwaf_profiler::Method::WafHandleRequest,
        );

        let request = request::Request::prepare(self, session, ctx, started);
        if let Some(result) = request.early(session, ctx) {
            return Ok(result);
        }
        if let Some(result) = request.authorize(session, ctx).await {
            return Ok(result);
        }
        if let Some(result) = request.check_traffic(session, ctx).await {
            return Ok(result);
        }
        if let Some(result) = request.check_rate_limits(session, ctx) {
            return Ok(result);
        }
        request.track_defense(ctx);
        request.plan_random_path(ctx);
        request.inspect(session, ctx)
    }

    fn handle_request_body(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<Option<HttpResponse>> {
        if ctx.state.llm_gateway {
            return Ok(None);
        }
        self.inspect_body_chunk(session, ctx, body, end_of_stream)
    }

    fn handle_upstream_response(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        self.observe_origin(_session, ctx, upstream_response)
    }

    async fn handle_response(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        self.response_headers(session, ctx, upstream_response)
    }

    fn handle_response_body(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        self.response_chunk(_session, ctx, body, end_of_stream)
    }
}

register_plugin!("waf", WafPlugin);

#[cfg(test)]
pub(crate) mod tests;
