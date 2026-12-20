//! Per-site policy compilation, host binding and cache invalidation.

use super::*;

/// Which engine handles the current request.
///
/// `Clone` so the request-body filter can snapshot the choice made in the
/// request phase and re-run the verdict on the completed body.
#[derive(Clone)]
pub(super) enum EngineChoice {
    /// Locally configured engine (standalone mode).
    Base,
    /// Per-domain engine built from agent-supplied site rules.
    Site(Arc<WafEngine>),
    /// WAF explicitly disabled for this site by the control plane.
    Disabled,
    /// The edge is configured to fail closed (`fail_open = false`) and has
    /// lost its control plane: the host has no synced rules to protect it,
    /// so every request is refused before any rule runs.
    FailClosed,
}

/// Site data resolved from the agent cache, compiled once per config
/// fingerprint: the WAF engine, the access restrictions and the custom rule
/// names used to label security events.
pub(super) struct SiteContext {
    pub(super) engine: Option<Arc<WafEngine>>,
    pub(super) policy: AccessPolicy,
    /// Bot protection (UA classification); `None` when disabled.
    pub(super) bot: Option<BotPolicy>,
    pub(super) crs_enforce: Option<bool>,
    pub(super) hello: Option<Arc<arc_swap::ArcSwapOption<[u8; 32]>>>,
    pub(super) automation: Vec<traffic::Exception>,
    pub(super) adaptive: Option<traffic::Adaptive>,
    pub(super) random_path: Option<request::random_path::Policy>,
    /// AI crawler families with an explicit action; empty when the site has
    /// no AI crawler policy.
    pub(super) ai_bots: Vec<AiBotRule>,
    /// Rate limit rules; `None` when the site has none that are enforceable.
    pub(super) rate_limits: Option<RateLimitPolicy>,
    /// mTLS enforcement; `None` when the site does not use mTLS.
    pub(super) mtls: Option<MtlsPolicy>,
    /// Site-wide basic auth gate; `None` when the site has none, it is
    /// disabled, or it stores no usable credential.
    pub(super) basic_auth: Option<BasicAuthGate>,
    /// Site paused from the dashboard: every request gets the maintenance page.
    pub(super) paused: bool,
    /// Observation mode: every protection keeps detecting but only records —
    /// WAF, IP/geo rules, bot protection and rate limiting stop enforcing.
    /// Access control (mTLS, basic auth, a paused site) is never downgraded.
    pub(super) observation_mode: bool,
    /// The site's engine mode. WAF auto-blocks produced while the site was
    /// in block mode are skipped once the site leaves it (monitor/off) so a
    /// mode switch is never overridden by stale edge refusals.
    pub(super) waf_auto_ban_enforcing: bool,
    pub(super) http_defense: Option<defense::Policy>,
    pub(super) llm_gateway_enabled: bool,
    /// Site-level deep body inspection (advanced mode): inspect request
    /// bodies even when the plugin-level `inspect_body` switch is off.
    pub(super) inspect_body: bool,
    /// Explicit file predicates opt in only matching multipart requests,
    /// without switching the site's detector profile to Strict.
    upload_scopes: Vec<Expression>,
    /// Raw site-level `body_stage_timeout_secs`, only clamped to
    /// 0..=30 — **not** resolved. `0` means the site did not set it; the
    /// plugin's global conf value must stay the fallback at
    /// withholding time (see [`effective_body_stage_timeout`]).
    pub(super) body_stage_timeout_secs: u32,
    /// Sites behind a CDN/proxy: derive the client IP from a forwarded
    /// header instead of the TCP peer; IP rules, rate limits and logs all
    /// key on the resolved address.
    pub(super) proxy_trust: ProxyTrust,
    /// Operator-curated path exceptions, compiled; `None` when the site has
    /// none enabled. Honoured in every WAF mode, including block mode.
    pub(super) path_exceptions: Option<Arc<PathExceptions>>,
    /// True when any enabled custom `allow` rule reads `http.request.body`:
    /// such a rule can only flip to Pass once the body has arrived, so a
    /// header-phase Block verdict must not answer before the body phase has
    /// re-run the verdict with the complete body.
    pub(super) allow_rules_need_body: bool,
}

impl SiteContext {
    pub(super) fn build(site_rules: &CacheSiteRules) -> Self {
        let waf_cfg = site_rules.waf_config.as_ref();
        let ip_groups = site_ip_group_map(site_rules);
        let rate_limits = RateLimitPolicy::build(site_rules, &ip_groups);
        let basic_auth = site_rules
            .basic_auth
            .as_ref()
            .and_then(BasicAuthGate::build);
        if basic_auth.is_none() && access_rules_require_basic_auth(site_rules) {
            warn!(
                site_id = %site_rules.site_id,
                "access rule requires basic auth but the site has no usable credentials; matching requests are refused"
            );
        }
        Self {
            // A site with WAF enabled but mode=off is a passthrough site:
            // compiling the full signature automaton and managed-rule regex
            // set for it is pure startup/runtime waste. `choice()` below must
            // also return Disabled so it cannot fall back to the base engine.
            engine: waf_cfg
                .filter(|cfg| cfg.enabled && cfg.mode != CacheWafMode::Off)
                .map(|cfg| Arc::new(build_site_engine(cfg, &ip_groups))),
            policy: AccessPolicy::build(site_rules),
            hello: site_rules
                .bot_protection
                .as_ref()
                .filter(|b| {
                    b.enabled
                        && b.methods.tls_fingerprint
                        && !site_rules.proxy_trust.enabled
                })
                .and_then(|_| PingWafAgent::instance())
                .map(|a| a.rule_cache.hello_sample(&site_rules.site_id)),
            automation: traffic::Exception::compile(
                site_rules.bot_protection.as_ref(),
            ),
            adaptive: traffic::Adaptive::build(site_rules),
            random_path: request::random_path::Policy::build(site_rules),
            bot: site_rules
                .bot_protection
                .as_ref()
                .filter(|cfg| cfg.enabled)
                .and_then(BotPolicy::build),
            ai_bots: ai_bot_rules(site_rules.ai_crawl.as_ref()),
            rate_limits: (!rate_limits.rules.is_empty()).then_some(rate_limits),
            mtls: MtlsPolicy::build(site_rules.ssl_config.as_ref()),
            basic_auth,
            paused: site_rules.is_paused(),
            observation_mode: site_rules.observation_mode,
            http_defense: defense::Policy::build(site_rules),
            llm_gateway_enabled: waf_cfg.is_some_and(|w| w.llm_gateway_enabled),
            waf_auto_ban_enforcing: waf_cfg.is_some_and(|cfg| {
                cfg.enabled
                    && cfg.mode == CacheWafMode::Block
                    && cfg.auto_ban.is_none_or(|policy| {
                        policy.enabled && policy.is_valid()
                    })
            }),
            crs_enforce: waf_cfg.and_then(|c| match c.crs_mode.as_str() {
                "monitor" => Some(false),
                "block" => Some(true),
                _ => None,
            }),
            upload_scopes: waf_cfg
                .into_iter()
                .filter(|c| {
                    c.enabled && c.mode != CacheWafMode::Off && !c.advanced_mode
                })
                .flat_map(|c| &c.custom_rules)
                .filter(|r| {
                    r.enabled
                        && r.mode != CacheWafMode::Off
                        && r.action == CacheWafAction::Block
                })
                .filter_map(|r| parse_expression(&r.expression).ok())
                .filter(Expression::uses_upload_extension)
                .collect(),
            inspect_body: waf_cfg
                .filter(|cfg| cfg.enabled && cfg.mode != CacheWafMode::Off)
                .is_some_and(|cfg| {
                    cfg.advanced_mode
                        || cfg.custom_rules.iter().any(|r| {
                            r.enabled
                                && r.id.starts_with("sub-")
                                && r.mode != CacheWafMode::Off
                                && r.expression.contains("request.body")
                        })
                        || matches!(cfg.crs_mode.as_str(), "monitor" | "block")
                }),
            // Keep the raw wire value: a 0 here means "site unset", and
            // rewriting it to the default would silently override the
            // plugin's global conf at withholding time.
            body_stage_timeout_secs: waf_cfg
                .map(|cfg| cfg.body_stage_timeout_secs)
                .unwrap_or(0)
                .clamp(0, DEFERRED_BODY_MAX_STAGE_SECS as u32),
            proxy_trust: ProxyTrust::new(
                site_rules.proxy_trust.enabled,
                site_rules.proxy_trust.effective_header(),
                site_rules.proxy_trust.last_hop_only,
                &site_rules.proxy_trust.trusted_ranges,
            ),
            path_exceptions: PathExceptions::build(&site_rules.path_exceptions)
                .map(Arc::new),
            allow_rules_need_body: waf_cfg
                .filter(|cfg| cfg.enabled && cfg.mode != CacheWafMode::Off)
                .is_some_and(|cfg| {
                    cfg.rule_exceptions
                        .iter()
                        .any(|rule| rule.expression.contains("request.body"))
                        || cfg.custom_rules.iter().any(|rule| {
                            rule.enabled
                            && rule.action == CacheWafAction::Allow
                            // Also covers the canonical `http.request.body`.
                            && rule.expression.contains("request.body")
                        })
                }),
        }
    }

    pub(super) fn inspect_upload(&self, request: &RequestData) -> bool {
        if self.upload_scopes.is_empty()
            || !request.headers.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case("content-type")
                    && pingwaf_waf::normalize::uploads::is_multipart(value)
            })
        {
            return false;
        }
        let decoded =
            pingwaf_waf::normalize::url::multi_decode(&request.path, 3);
        let path = pingwaf_waf::normalize::path::normalize(&decoded);
        let method = request.method.to_ascii_uppercase();
        self.upload_scopes
            .iter()
            .any(|expr| expr.may_match_upload(&method, &path))
    }

    /// Configured name of the rule with `id`, for the security event.
    ///
    /// Looks through the site engine's rule set instead of keeping a per-site
    /// `id -> name` map: the map duplicated every custom rule's id and name
    /// for every site, while the engine already holds the compiled rules.
    pub(super) fn rule_name(&self, id: &str) -> Option<String> {
        self.engine
            .as_ref()
            .and_then(|engine| engine.rule_name(id))
            .map(str::to_string)
    }

    /// Resolves the engine choice for the rules this context was built from.
    pub(super) fn choice(&self, site_rules: &CacheSiteRules) -> EngineChoice {
        match site_rules.waf_config.as_ref() {
            Some(cfg) if cfg.enabled && cfg.mode != CacheWafMode::Off => {
                self.engine.as_ref().map_or(EngineChoice::Base, |engine| {
                    EngineChoice::Site(Arc::clone(engine))
                })
            },
            Some(_) => EngineChoice::Disabled,
            None => EngineChoice::Base,
        }
    }
}

/// A cached per-domain context plus the fingerprint it was built from.
pub(super) struct CachedSite {
    /// The exact immutable rules snapshot this context was built from. Arc
    /// pointer identity is the site-level version: a single-site bundle can
    /// change the global config hash without invalidating other sites, so the
    /// global hash is not a valid per-site cache key.
    pub(super) rules: Arc<CacheSiteRules>,
    pub(super) context: Arc<SiteContext>,
    /// Unix seconds of the last cache hit; feeds the host-cache TTL sweep
    /// (`host_cache`), because wildcard/alternate domain matching lets
    /// scanner-invented hosts cache a full compiled context.
    pub(super) last_used: AtomicU64,
}

/// Everything resolved for one request target.
pub(super) struct ResolvedSite {
    pub(super) choice: EngineChoice,
    pub(super) site_id: String,
    pub(super) context: Option<Arc<SiteContext>>,
}

impl WafPlugin {
    /// Return the one compiled context for a site id, rebuilding only when
    /// the control-plane fingerprint changes. Host aliases then share the
    /// engine and access policies instead of each compiling a copy.
    fn context_for_site(
        &self,
        site_rules: &Arc<CacheSiteRules>,
    ) -> Arc<SiteContext> {
        let now = crate::host_cache::unix_now();
        match self
            .site_contexts_by_id
            .entry(site_rules.site_id.to_string())
        {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if Arc::ptr_eq(&entry.get().rules, site_rules) {
                    touch(&entry.get().last_used, now);
                    Arc::clone(&entry.get().context)
                } else {
                    let context = Arc::new(SiteContext::build(site_rules));
                    entry.insert(CachedSite {
                        rules: Arc::clone(site_rules),
                        context: Arc::clone(&context),
                        last_used: AtomicU64::new(now),
                    });
                    context
                }
            },
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let context = Arc::new(SiteContext::build(site_rules));
                entry.insert(CachedSite {
                    rules: Arc::clone(site_rules),
                    context: Arc::clone(&context),
                    last_used: AtomicU64::new(now),
                });
                context
            },
        }
    }

    /// Resolve the site data for `host`, consulting the agent rule cache when
    /// available and caching compiled contexts per domain.
    pub(super) fn resolve_site(&self, host: &str) -> ResolvedSite {
        let Some(agent) = PingWafAgent::instance() else {
            // Standalone mode has no control plane to lose: the locally
            // configured engine always serves.
            return ResolvedSite {
                choice: EngineChoice::Base,
                site_id: host.to_string(),
                context: None,
            };
        };
        let fallback = |host: String| {
            // Without synced rules the request would be proxied by the base
            // engine alone. An edge that must fail closed refuses instead;
            // the decision is the site's own failover policy when the
            // registry knows the domain, else the control-plane-wide
            // default from the last sync, else the agent's local
            // `--fail-open` setting. A connected agent always keeps
            // serving, whatever the policies say.
            let choice =
                if agent.is_connected() || agent.effective_fail_open(&host) {
                    EngineChoice::Base
                } else {
                    EngineChoice::FailClosed
                };
            // The host no longer resolves in the cache (deleted or renamed
            // site): drop any compiled context so the per-domain cache
            // cannot grow without bound across config churn.
            self.site_contexts.remove(&host);
            ResolvedSite {
                choice,
                site_id: host,
                context: None,
            }
        };
        if host.is_empty() {
            return fallback(String::new());
        }
        let now = crate::host_cache::unix_now();
        self.context_sweep
            .prune(&self.site_contexts, now, |cached| {
                cached.last_used.load(std::sync::atomic::Ordering::Relaxed)
            });
        self.site_context_sweep.prune(
            &self.site_contexts_by_id,
            now,
            |cached| {
                cached.last_used.load(std::sync::atomic::Ordering::Relaxed)
            },
        );
        let Some(site_rules) = agent.get_rules_for_domain(host) else {
            return fallback(host.to_string());
        };

        // Build under the shard entry lock (single-flight): concurrent first
        // requests for the same host used to each compile a full SiteContext
        // (including the Aho-Corasick automaton) and then overwrite each
        // other — wasteful at exactly the moment the cache is cold
        // (2026-10-18 audit). Compiling inside the entry serialises those
        // callers on this shard for the duration of one build.
        let context = match self.site_contexts.entry(host.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if Arc::ptr_eq(&entry.get().rules, &site_rules) {
                    touch(&entry.get().last_used, now);
                    Arc::clone(&entry.get().context)
                } else {
                    let context = self.context_for_site(&site_rules);
                    entry.insert(CachedSite {
                        rules: Arc::clone(&site_rules),
                        context: Arc::clone(&context),
                        last_used: std::sync::atomic::AtomicU64::new(now),
                    });
                    context
                }
            },
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let context = self.context_for_site(&site_rules);
                entry.insert(CachedSite {
                    rules: Arc::clone(&site_rules),
                    context: Arc::clone(&context),
                    last_used: std::sync::atomic::AtomicU64::new(now),
                });
                context
            },
        };

        let choice = context.choice(&site_rules);
        ResolvedSite {
            choice,
            site_id: site_rules.site_id.to_string(),
            context: Some(context),
        }
    }
}
