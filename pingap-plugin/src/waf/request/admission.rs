//! Bot, URL / site-wide CC and explicit rate limits run in that order.
//! A case-specific exemption does not exempt the other gates.

use super::*;
use pingwaf_agent::cache::url_cc::Cause;

impl Request<'_> {
    pub(in crate::waf) async fn check_traffic(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> Option<RequestPluginResult> {
        let site = self.context.as_ref()?;
        if !self.skips("ai_bot")
            && let Some(rule) =
                site.ai_bots.iter().find(|r| r.matches(&self.user_agent))
        {
            let denial = rule.denial();
            match rule.action {
                AiAction::Allow => {},
                AiAction::Monitor => self.observe_hit(
                    WafAction::Monitor,
                    &denial.rule_id,
                    &denial.detail,
                    &denial.rule_name,
                    "ai_bot",
                ),
                AiAction::Block => {
                    if let Some(result) =
                        self.apply_denial(&denial, "ai_bot", ChallengeKind::Js)
                    {
                        return Some(result);
                    }
                },
            }
        }

        let node = self.node_exception(site);
        let skip_cc = node.is_some_and(traffic::Exception::skips_cc);
        if skip_cc {
            ctx.features
                .get_or_insert_with(Default::default)
                .plugin_state
                .get_or_insert_with(Default::default)
                .insert(traffic::SKIP_CC, Box::new(()));
        }
        let bot = site
            .bot
            .as_ref()
            .filter(|_| node.is_none() && !self.skips("bot"));
        let adaptive = self.cc_scope(site, skip_cc);
        if bot.is_none() && adaptive.is_none() {
            return None;
        }
        let signals = traffic::Signals::collect(
            site,
            &self.site_id,
            &self.data,
            self.client_addr,
            ctx,
            adaptive.as_ref(),
            bot,
        );
        if let Some(sample) = &site.hello
            && let Some(digest) = signals.tls
            && sample.load().as_deref() != Some(&digest)
        {
            sample.store(Some(Arc::new(digest)));
        }
        if let Some(bot) = bot {
            match bot
                .classify(self.client_addr, &self.user_agent, &signals)
                .await
            {
                BotDecision::Pass => {},
                BotDecision::Deny(d)
                    if d.challenge
                        && (signals.cleared || self.skips("challenge")) => {},
                BotDecision::Deny(d) => {
                    let kind = if d.rule_id == "bot_js"
                        && crate::challenge::forwarded_visitor(
                            session,
                            &site.proxy_trust,
                            &self.data.client_ip,
                        ) {
                        if site.proxy_trust.header == "cf-connecting-ip" {
                            ChallengeKind::CloudflareBot
                        } else {
                            ChallengeKind::ProxiedBot
                        }
                    } else {
                        ChallengeKind::Js
                    };
                    if let Some(result) = self.apply_denial(&d, "bot", kind) {
                        return Some(result);
                    }
                },
                BotDecision::LogOnly(d) => self.observe_hit(
                    WafAction::Monitor,
                    &d.rule_id,
                    &d.detail,
                    &d.rule_name,
                    "bot",
                ),
            }
        }

        for decision in adaptive?
            .assess(&self.data, &signals, ctx, self.observe)
            .into_iter()
            .flatten()
        {
            if decision.observe {
                self.observe_hit(
                    if decision.challenge {
                        WafAction::Challenge
                    } else {
                        WafAction::Block
                    },
                    &decision.rule_id,
                    &decision.detail,
                    &decision.name,
                    "rate_limit",
                );
                continue;
            }
            let response = if matches!(
                decision.cause,
                Cause::Waiting | Cause::QueueFull
            ) {
                crate::challenge::waiting_response(
                    signals.html,
                    &self.request_id,
                    decision.retry_after,
                    decision.cause == Cause::QueueFull,
                )
            } else if decision.challenge {
                self.challenge(signals.hits.saturating_mul(6))
            } else {
                traffic::rate_response(
                    signals.html,
                    &self.request_id,
                    decision.retry_after,
                )
            };
            return Some(self.respond_limited(
                response,
                decision.rule_id,
                decision.name,
                decision.detail,
                session,
                ctx,
            ));
        }
        None
    }

    fn challenge(&self, request_rate: u32) -> HttpResponse {
        mint_challenge(MintRequest {
            method: &self.data.method,
            request_id: &self.request_id,
            original_url: &self.original_url(),
            site_id: &self.data.host,
            client_ip: &self.data.client_ip,
            user_agent: &self.user_agent,
            request_rate,
            kind: ChallengeKind::Js,
            fallback: self.plugin.mint_fallback,
            fallback_rate_threshold: u32::MAX,
        })
        .into_response()
    }

    pub(super) fn respond_limited(
        &self,
        response: HttpResponse,
        id: String,
        name: String,
        detail: String,
        session: &Session,
        ctx: &Ctx,
    ) -> RequestPluginResult {
        // A busy issuance queue and an exhausted challenge budget both
        // return 429. Log the actual decision rather than the requested one.
        let challenged =
            response.status == http::StatusCode::SERVICE_UNAVAILABLE;
        let verdict = WafVerdict {
            action: if challenged {
                WafAction::Challenge
            } else {
                WafAction::Block
            },
            score: 0,
            matched_rules: vec![id.clone()],
            enforced_rule_id: Some(id),
            details: detail,
            breakdown: ScoreBreakdown::clean(),
        };
        WafPlugin::log_event(
            &self.site_id,
            &self.request_id,
            &self.data.host,
            &self.data,
            &verdict,
            &name,
            "rate_limit",
        );
        self.respond(stamp_mitigated(response, challenged), session, ctx)
    }

    pub(in crate::waf) fn check_rate_limits(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> Option<RequestPluginResult> {
        if self.skips("rate_limit") {
            return None;
        }
        let rate = self.context.as_ref()?.rate_limits.as_ref()?;
        // Skip only the challenge rules and still evaluate later hard limits.
        let cleared = self.skips("challenge")
            || (rate.rules.iter().any(|r| r.action == RateAction::Challenge)
                && clearance_valid(
                    clearance_cookie(&self.data.headers),
                    &self.data.host,
                ));
        let outcome = rate.evaluate(
            &self.plugin.rate_counters,
            &self.data,
            &self.data.host,
            cleared,
            self.client_addr,
        );
        if !outcome.pending_response.is_empty() {
            let pending = PendingResponseRates {
                site_id: self.site_id.clone(),
                request_id: self.request_id.clone(),
                host: self.data.host.clone(),
                client_ip: self.data.client_ip.clone(),
                method: self.data.method.clone(),
                scheme: self.data.scheme.clone(),
                protocol: self.data.protocol.clone(),
                path: self.data.path.clone(),
                query: self.data.log_query(),
                user_agent: self.user_agent.clone(),
                country_code: self
                    .data
                    .country_code
                    .clone()
                    .unwrap_or_default(),
                rules: outcome.pending_response,
            };
            ctx.features
                .get_or_insert_with(Default::default)
                .plugin_state
                .get_or_insert_with(Default::default)
                .insert(RESPONSE_RATE_STATE_KEY, Box::new(pending));
        }
        for hit in outcome.logged {
            self.observe_hit(
                WafAction::Monitor,
                &hit.rule_id,
                &hit.detail,
                &hit.rule_name,
                "rate_limit",
            );
        }
        let hit = outcome.deny?;
        if self.observe {
            self.observe_hit(
                if hit.challenge {
                    WafAction::Challenge
                } else {
                    WafAction::Block
                },
                &hit.rule_id,
                &hit.detail,
                &hit.rule_name,
                "rate_limit",
            );
            return None;
        }
        let response_based = rate.rules.iter().any(|rule| {
            rule.id == hit.rule_id && rule.response_status_codes.is_some()
        });
        if !hit.challenge
            && !response_based
            && let Some(agent) = &self.agent
        {
            agent.block_ip(
                &self.site_id,
                &self.data.client_ip,
                Some(Duration::from_secs(hit.retry_after)),
                &format!("rate limit: {}", hit.rule_name),
            );
        }
        let response = if !traffic::is_document(&self.data) {
            crate::challenge::json_limit(
                &self.request_id,
                hit.retry_after,
                "rate_limited",
            )
        } else if hit.challenge {
            self.challenge(0)
        } else {
            rate_limit_page(&self.request_id, &hit.detail, hit.retry_after)
        };
        Some(self.respond_limited(
            response,
            hit.rule_id,
            hit.rule_name,
            hit.detail,
            session,
            ctx,
        ))
    }
}
