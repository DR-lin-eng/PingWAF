//! Identity requirements and access-policy denials. Observation does not
//! disable mTLS or Basic authentication.

use super::*;

impl Request<'_> {
    /// A satisfied or exempt challenge discharges this one policy only.
    /// The remaining authentication, traffic and inspection gates still run.
    pub(super) fn apply_denial(
        &self,
        denial: &Denial,
        category: &str,
        kind: ChallengeKind,
    ) -> Option<RequestPluginResult> {
        if self.observe {
            let action = if denial.challenge {
                WafAction::Challenge
            } else {
                WafAction::Block
            };
            self.observe_hit(
                action,
                &denial.rule_id,
                &denial.detail,
                &denial.rule_name,
                category,
            );
            return None;
        }
        backfill_pending_facts(&self.request_id, &self.data);
        let result = WafPlugin::deny_request(
            self.agent.as_ref(),
            &self.site_id,
            &self.request_id,
            &self.data.host,
            &self.data,
            denial,
            &self.original_url(),
            self.plugin.mint_fallback,
            self.skips("challenge"),
            category,
            kind,
        );
        matches!(result, RequestPluginResult::Respond(_)).then_some(result)
    }

    /// Anonymous navigation must still receive a normal 401 prompt.
    /// Only actual Basic attempts can be charged or cooled down here.
    fn basic_limit<'s>(
        &self,
        site: &'s SiteContext,
    ) -> Option<(&'s pingwaf_agent::cache::url_cc::Route, u64)> {
        if !self.data.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization")
                && v.split_once(' ').is_some_and(|(scheme, value)| {
                    scheme.eq_ignore_ascii_case("basic")
                        && !value.trim().is_empty()
                })
        }) {
            return None;
        }
        let ip = traffic::source_key(&self.site_id, self.client_addr?);
        let skip = self
            .node_exception(site)
            .is_some_and(traffic::Exception::skips_cc);
        let route = self.cc_scope(site, skip)?.route?;
        Some((route, ip))
    }

    pub(in crate::waf) async fn authorize(
        &self,
        session: &mut Session,
        ctx: &Ctx,
    ) -> Option<RequestPluginResult> {
        let site = self.context.as_ref()?;
        if !self.skips("mtls")
            && let Some(mtls) = &site.mtls
            && let Some(reason) = mtls.denial(ctx)
        {
            return Some(self.respond(
                block_page(&self.request_id, reason),
                session,
                ctx,
            ));
        }

        let access = if self.skips("access") {
            PolicyOutcome::NoMatch
        } else {
            site.policy.evaluate(
                &self.data.client_ip,
                self.client_addr,
                self.data.country_code.as_deref(),
                &self.data.path,
            )
        };
        if let Some(denial) = access.denial().filter(|d| !d.basic_auth)
            && let Some(result) =
                self.apply_denial(denial, "ip_geo", ChallengeKind::Js)
        {
            return Some(result);
        }

        // Use the original header map, before the Basic gate strips a
        // verified credential. No allow match can waive authentication.
        if !self.skips("waf")
            && let Some(policy) = &site.http_defense
            && let Some(response) = policy.filter(
                &self.site_id,
                &self.request_id,
                &self.data,
                &session.req_header().headers,
            )
        {
            return Some(self.respond(response, session, ctx));
        }

        let gate = site.basic_auth.as_ref();
        // Only explicit trust exempts the site gate. A Basic-auth IP/geo
        // decision has its own path scope, independent of the site's.
        let required = match &access {
            PolicyOutcome::Allowed => false,
            PolicyOutcome::Denied(denial) if denial.basic_auth => true,
            _ => gate.is_some_and(|gate| {
                gate.site_wide
                    && gate
                        .path
                        .as_ref()
                        .is_none_or(|scope| scope.matches(&self.data.path))
            }),
        };
        if !required || self.skips("basic_auth") {
            return None;
        }
        let limit = self.basic_limit(site);
        let cooldown = limit
            .and_then(|(route, ip)| route.basic_cooldown(ip, self.observe));
        if let (Some((route, _)), Some(seconds)) = (limit, cooldown)
            && !self.observe
            && route.rule.mode != "monitor"
        {
            return Some(self.respond_limited(
                crate::challenge::json_limit(
                    &self.request_id,
                    seconds,
                    "rate_limited",
                ),
                route.event_id.clone(),
                format!("URL CC · {}", route.rule.name),
                "repeated client errors; Basic authentication cooldown".into(),
                session,
                ctx,
            ));
        }
        if !gate.is_some_and(|g| g.verify(&self.data.headers)) {
            if let Some((route, ip)) = limit {
                route.basic_rejected(ip, self.observe);
                if cooldown.is_some() {
                    route.observe_basic_limit(ip);
                    self.observe_hit(
                        WafAction::Block,
                        &route.event_id,
                        "repeated client errors; Basic authentication cooldown",
                        &route.rule.name,
                        "rate_limit",
                    );
                }
            }
            if let Some(agent) = &self.agent {
                agent.record_request(false);
            }
            if let Some(delay) = gate.and_then(|g| g.delay) {
                tokio::time::sleep(delay).await;
            }
            let realm = gate
                .map(|g| g.realm.as_str())
                .unwrap_or(DEFAULT_BASIC_REALM);
            let reason = access
                .denial()
                .map(|d| format!("{}; authentication required", d.detail))
                .unwrap_or_else(|| {
                    "site-wide basic authentication".to_string()
                });
            return Some(self.respond(
                basic_auth_page(&self.request_id, realm, &reason),
                session,
                ctx,
            ));
        }
        if gate.is_some_and(|gate| gate.hide_credentials) {
            session
                .req_header_mut()
                .remove_header(&http::header::AUTHORIZATION);
        }
        None
    }
}
