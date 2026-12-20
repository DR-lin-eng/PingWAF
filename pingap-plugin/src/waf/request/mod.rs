//! A single resolution of the domain, visitor and exception scopes per request.
//! Every gate can terminate the exchange with a response. Passing a gate
//! always continues to the next one.

use super::*;

mod admission;
mod authorize;
mod inspection;
pub(super) mod random_path;

pub(super) struct Request<'a> {
    plugin: &'a WafPlugin,
    started: Instant,
    agent: Option<Arc<PingWafAgent>>,
    site_id: String,
    request_id: String,
    data: RequestData,
    context: Option<Arc<SiteContext>>,
    choice: EngineChoice,
    client_addr: Option<IpAddr>,
    path_bypass: Option<PathBypass>,
    observe: bool,
    user_agent: String,
    body_limit: usize,
}

impl<'a> Request<'a> {
    pub(super) fn prepare(
        plugin: &'a WafPlugin,
        session: &mut Session,
        ctx: &mut Ctx,
        started: Instant,
    ) -> Self {
        // ── Extract immutable request facts (all borrowed data is cloned) ──
        let req_header = session.req_header();
        let method = req_header.method.as_str().to_string();
        let path = req_header.uri.path().to_string();
        let query = req_header.uri.query().unwrap_or_default().to_string();
        let mut headers: Vec<(String, String)> =
            Vec::with_capacity(req_header.headers.len());
        let mut user_agent = String::new();
        let mut referer = String::new();
        for (name, value) in req_header.headers.iter() {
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
        let host = get_host(req_header).unwrap_or_default().to_string();
        let scheme = if ctx.conn.tls_version.is_some() {
            "https".to_string()
        } else {
            "http".to_string()
        };
        // Matches http::Version's Debug output without the formatting
        // machinery on the hot path.
        let protocol = match req_header.version {
            Version::HTTP_09 => "HTTP/0.9",
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_11 => "HTTP/1.1",
            Version::HTTP_2 => "HTTP/2.0",
            Version::HTTP_3 => "HTTP/3.0",
            // Hidden `__NonExhaustive` variant; never constructible here.
            _ => "HTTP/1.1",
        }
        .to_string();
        // ── Resolve the engine and access restrictions for this domain ──
        // Before the client IP: sites behind a CDN/proxy derive it from a
        // trusted forwarded header instead of the TCP peer, so IP access
        // rules, rate limiting and logs all key on the real visitor address.
        let resolved = plugin.resolve_site(&host);
        let site_id = resolved.site_id;
        let context = resolved.context;
        let choice = resolved.choice;
        if let Some(ip) = context.as_ref().and_then(|site| {
            site.proxy_trust
                .enabled
                .then(|| {
                    resolve_client_ip_with_trust(session, &site.proxy_trust)
                })
                .flatten()
        }) {
            ctx.conn.client_ip = Some(ip);
        }
        let client_ip = ensure_client_ip(session, ctx).to_string();
        let client_addr: Option<IpAddr> = client_ip.parse().ok();

        // Get or create the request id early so the access log, security
        // events and the X-Request-ID header all share one stable value.
        let request_id = match ctx.state.request_id.clone() {
            Some(id) => id,
            None => {
                let id = generate_request_id();
                ctx.state.request_id = Some(id.clone());
                let _ = session
                    .req_header_mut()
                    .insert_header(&HTTP_HEADER_NAME_X_REQUEST_ID, &id);
                id
            },
        };
        // Observation mode: detections keep running but nothing is enforced.
        // Access control (mTLS, basic auth, a paused site) is never downgraded.
        let observe =
            context.as_ref().is_some_and(|site| site.observation_mode);

        // Country of the client: it feeds geo restrictions, the
        // `ip.src.country` rule variable and the flag shown with the access
        // log, so it is only resolved when an agent consumes those facts.
        let agent = PingWafAgent::instance();
        let country = if agent.is_some() {
            client_addr.and_then(lookup_country_addr)
        } else {
            None
        };
        // AS number of the client, for the same consumer: the traffic pages
        // rank networks by request count, and the control plane cannot
        // resolve a name without the number. Resolved here (not per log line)
        // so the pending entry carries it into every response path.
        let asn = if agent.is_some() {
            client_addr.and_then(lookup_asn_addr)
        } else {
            None
        };

        // Freeze the profile before checking bans. A denial must redact
        // credentials just like a successful exchange. The flag grants no
        // clearance, identity or path exception.
        let llm_route = context
            .as_ref()
            .filter(|site| site.llm_gateway_enabled)
            .and_then(|_| pingwaf_waf::llm::Route::classify(&method, &path));
        ctx.state.llm_gateway = llm_route.is_some();
        ctx.state.llm_zstd = ctx.state.llm_gateway && {
            use pingap_core::encoding::{Coding, Preferences, no_transform};
            let headers = &session.req_header().headers;
            let prefs = Preferences::from_headers(headers);
            prefs.explicitly_accepts(Coding::Zstd)
                && prefs.select(|c| c == Coding::Zstd).is_some()
                && !no_transform(headers)
                && !headers.contains_key(http::header::RANGE)
                && !headers.contains_key(http::header::UPGRADE)
                && !headers.contains_key(http::header::SEC_WEBSOCKET_KEY)
        };
        let body_limit = if ctx.state.llm_gateway {
            referer.clear();
            0
        } else {
            log_body_limit()
        };
        // Track the request for access logging until the response phase —
        // including WAF-disabled sites, so traffic data stays complete.
        // The path exception is resolved here so the challenge plugin can
        // consult the flag through the pending-access registry: it runs in
        // its own plugin, after the WAF has stamped the request id, and has
        // no site-rule context of its own.
        let path_bypass = context
            .as_ref()
            .and_then(|site| resolve_path_bypass(site, &path));
        let path_bypasses_challenge = path_bypass
            .as_ref()
            .is_some_and(|bypass| bypass.layers.skips_challenge());
        let path_bypasses_rate_limit = path_bypass
            .as_ref()
            .is_some_and(|bypass| bypass.layers.skips("rate_limit"));
        if agent.is_some() {
            // The request facts are left empty here and backfilled once the
            // engine has run: for a request that never reaches the body stage
            // they are *moved* from `RequestData` into this entry, so the
            // access log owns the strings instead of a second copy. Paths that
            // answer before the body stage backfill by copy (they return
            // immediately, so the clone is paid only on those cold paths).
            register_pending_access(
                &request_id,
                PendingAccess {
                    site_id: site_id.clone(),
                    client_ip: String::new(),
                    method: String::new(),
                    scheme: String::new(),
                    protocol: String::new(),
                    host: host.clone(),
                    path: String::new(),
                    query: String::new(),
                    user_agent: user_agent.clone(),
                    referer,
                    tls_version: ctx
                        .conn
                        .tls_version
                        .clone()
                        .unwrap_or_default()
                        .to_string(),
                    country_code: String::new(),
                    asn: asn.unwrap_or(0),
                    // Backfilled by the OIDC plugin
                    // (`amend_pending_access_identity`) once it has validated
                    // a session: this entry is built during the request phase,
                    // which runs before that plugin.
                    user_identity: String::new(),
                    request_headers: Vec::new(),
                    // The body prefix is backfilled by the request-body
                    // filter (`amend_pending_access_body`) once the bytes
                    // have streamed through it.
                    request_body: None,
                    request_body_size: 0,
                    request_body_truncated: false,
                    body_limit,
                    body_charge: BodyCharge::new(&PENDING_BODIES),
                    response: None,
                    waf_triggered: false,
                    // Set when a path exception skips the challenge layer
                    // for this request; the challenge plugin reads it back
                    // through `pending_path_bypasses_challenge`.
                    path_bypasses_challenge,
                    path_bypasses_rate_limit,
                    start: Instant::now(),
                },
            );
        }

        let request_data = RequestData {
            llm_route,
            method,
            path,
            query,
            headers,
            host,
            body: None,
            client_ip,
            country_code: country,
            scheme,
            protocol,
        };

        Self {
            plugin,
            started,
            agent,
            site_id,
            request_id,
            data: request_data,
            context,
            choice,
            client_addr,
            path_bypass,
            observe,
            user_agent,
            body_limit,
        }
    }

    fn skips(&self, layer: &str) -> bool {
        self.path_bypass
            .as_ref()
            .is_some_and(|b| b.layers.skips(layer))
    }

    fn node_exception<'s>(
        &self,
        site: &'s SiteContext,
    ) -> Option<&'s traffic::Exception> {
        site.automation
            .iter()
            .find(|rule| rule.matches(self.client_addr, &self.data))
    }

    fn cc_scope<'s>(
        &self,
        site: &'s SiteContext,
        skip_cc: bool,
    ) -> Option<traffic::Scope<'s>> {
        site.adaptive
            .as_ref()
            .filter(|_| {
                !skip_cc
                    && !self.skips("challenge")
                    && !self.skips("rate_limit")
            })
            .and_then(|policy| policy.select(&self.data))
    }

    pub(super) fn track_defense(&self, ctx: &mut Ctx) {
        if let Some(site) = &self.context
            && let Some(policy) = &site.http_defense
            && !self.skips("waf")
        {
            let skip_scan = self.skips("rate_limit")
                || self
                    .node_exception(site)
                    .is_some_and(traffic::Exception::skips_cc);
            policy.response_plan(
                &self.site_id,
                &self.request_id,
                &self.data,
                ctx,
                skip_scan,
            );
        }
    }

    fn original_url(&self) -> Cow<'_, str> {
        if self.data.llm_route.is_some() || self.data.query.is_empty() {
            Cow::Borrowed(&self.data.path)
        } else {
            Cow::Owned(format!("{}?{}", self.data.path, self.data.query))
        }
    }

    fn respond(
        &self,
        response: HttpResponse,
        session: &Session,
        ctx: &Ctx,
    ) -> RequestPluginResult {
        let response = if self.data.llm_route.is_some() {
            gateway::api_error(response, &self.request_id)
        } else {
            response
        };
        backfill_pending_facts(&self.request_id, &self.data);
        emit_generated_access(self.agent.as_ref(), &self.request_id, &response);
        RequestPluginResult::Respond(with_server_timing(
            response,
            ctx,
            session,
            self.started,
        ))
    }

    fn observe_hit(
        &self,
        action: WafAction,
        id: &str,
        detail: &str,
        name: &str,
        category: &str,
    ) {
        WafPlugin::log_observed(
            &self.site_id,
            &self.request_id,
            &self.data.host,
            &self.data,
            action,
            id,
            detail,
            name,
            category,
        );
    }

    /// Hard stops precede path exceptions, including an exception for all
    /// detection layers. WAF auto-bans follow the effective engine mode.
    pub(in crate::waf) fn early(
        &self,
        session: &Session,
        ctx: &Ctx,
    ) -> Option<RequestPluginResult> {
        if self.context.as_ref().is_some_and(|site| site.paused) {
            return Some(self.respond(
                paused_page(&self.request_id),
                session,
                ctx,
            ));
        }
        let agent = self.agent.as_ref();
        if matches!(self.choice, EngineChoice::FailClosed) {
            // Keep access-log ordering stable for the fail-closed path.
            let result =
                self.respond(fail_closed_page(&self.request_id), session, ctx);
            if let Some(agent) = agent {
                WafPlugin::log_fail_closed(
                    agent,
                    &self.site_id,
                    &self.request_id,
                    &self.data.host,
                    &self.data,
                );
            }
            return Some(result);
        }
        let suppress_auto_bans = self.observe
            || self
                .context
                .as_ref()
                .is_some_and(|s| !s.waf_auto_ban_enforcing);
        if !self.site_id.is_empty()
            && let Some(agent) = agent
            && let Some(reason) =
                agent.blocked_reason(&self.site_id, &self.data.client_ip)
            && !(suppress_auto_bans && reason.starts_with("waf: "))
        {
            WafPlugin::log_ip_ban_event(
                agent,
                &self.site_id,
                &self.request_id,
                &self.data.host,
                &self.data,
                &reason,
            );
            return Some(self.respond(
                block_page(
                    &self.request_id,
                    "IP temporarily blocked by WAF defense",
                ),
                session,
                ctx,
            ));
        }
        if let Some(bypass) = &self.path_bypass {
            mark_waf_triggered(&self.request_id);
            if bypass.log_hits
                && let Some(agent) = agent
            {
                WafPlugin::log_path_bypass(
                    agent,
                    &self.site_id,
                    &self.request_id,
                    &self.data.host,
                    &self.data,
                    bypass,
                );
            }
            tracing::info!(site_id=%self.site_id,request_id=%self.request_id,exception=%bypass.id,
                          layers=%bypass.layers.describe(),"path exception active");
        }
        None
    }
}
