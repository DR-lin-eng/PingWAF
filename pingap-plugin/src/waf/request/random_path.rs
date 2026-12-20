//! The early pass keeps the original path, method, and trusted address.
//! Pingora invokes ProxyUpstream after a cache miss, before choosing a peer.
//! No request is charged for both a cache hit and an origin admission.

use super::*;
use pingwaf_agent::cache::random_path::{
    Decision, Guard, Origin, Reason, Visit, labels,
};

const PLAN: &str = "pingwaf.random_path.plan";
const ORIGIN: &str = "pingwaf.random_path.origin";

pub(in crate::waf) struct Policy {
    exempt: Vec<String>,
    revision: i64,
}

impl Policy {
    pub(in crate::waf) fn build(site: &CacheSiteRules) -> Option<Self> {
        let cc = site.challenge_config.as_ref().filter(|c| c.enabled)?;
        let p = site.waf_config.as_ref()?.random_path_cc.as_ref()?;
        if p.config.as_ref()?.mode == "off" || !p.valid() {
            return None;
        }
        Some(Self {
            exempt: cc.exempt_paths.clone(),
            revision: p.revision,
        })
    }
}

struct Pending {
    guard: Arc<Guard>,
    visit: Visit,
    site_id: String,
    request_id: String,
    host: String,
    ip: String,
    method: String,
    url: String,
    user_agent: String,
    protocol: String,
    scheme: String,
    country: String,
}

impl Request<'_> {
    pub(in crate::waf) fn plan_random_path(&self, ctx: &mut Ctx) {
        let Some(site) = self.context.as_ref() else {
            return;
        };
        let Some(policy) = site.random_path.as_ref() else {
            return;
        };
        if !matches!(self.data.method.as_str(), "GET" | "HEAD")
            || self.skips("challenge")
            || self.skips("rate_limit")
            || self
                .node_exception(site)
                .is_some_and(traffic::Exception::skips_cc)
            || pingwaf_challenge::js_challenge::is_exempt_path(
                &policy.exempt,
                &self.data.path,
            )
        {
            return;
        }
        let Some(agent) = self.agent.as_ref() else {
            return;
        };
        let Some(guard) = agent.rule_cache.random_path_for_request(
            &self.site_id,
            policy.revision,
            self.observe,
        ) else {
            return;
        };
        let Some(path) = guard.classify(&self.data.path) else {
            return;
        };
        let document = traffic::is_document(&self.data);
        // Do not trust arbitrary session, Authorization, Referer or UA
        // values. Only a verified clearance for this host has priority.
        let verified = clearance_valid(
            clearance_cookie(&self.data.headers),
            &self.data.host,
        );
        let visit = Visit {
            path,
            source: self
                .client_addr
                .map(|ip| traffic::source_key(&self.site_id, ip)),
            document,
            verified,
            cache_miss: false,
        };
        let pending = Pending {
            guard,
            visit,
            site_id: self.site_id.clone(),
            request_id: self.request_id.clone(),
            ip: self.data.client_ip.clone(),
            host: self.data.host.clone(),
            method: self.data.method.clone(),
            url: if document && !verified {
                self.original_url().into_owned()
            } else {
                self.data.path.clone()
            },
            user_agent: if document && !verified {
                self.user_agent.clone()
            } else {
                String::new()
            },
            scheme: self.data.scheme.clone(),
            protocol: self.data.protocol.clone(),
            country: self.data.country_code.clone().unwrap_or_default(),
        };
        ctx.features
            .get_or_insert_with(Default::default)
            .plugin_state
            .get_or_insert_with(Default::default)
            .insert(PLAN, Box::new(pending));
    }
}

fn take_plan(ctx: &mut Ctx) -> Option<Box<Pending>> {
    ctx.features
        .as_mut()?
        .plugin_state
        .as_mut()?
        .remove(PLAN)?
        .downcast::<Pending>()
        .ok()
}

pub(in crate::waf) fn cached(ctx: &mut Ctx) {
    if let Some(p) = take_plan(ctx) {
        p.guard.cache_hit();
    }
}

pub(in crate::waf) fn origin_response(ctx: &mut Ctx, status: u16) {
    if let Some(permit) = ctx
        .features
        .as_mut()
        .and_then(|f| f.plugin_state.as_mut())
        .and_then(|states| states.remove(ORIGIN))
        .and_then(|s| s.downcast::<Origin>().ok())
    {
        let latency = ctx.timing.upstream_processing.map(|v| v.max(0) as u64);
        permit.response(status, latency);
    }
}

impl Pending {
    fn log(&self, agent: &PingWafAgent, decision: &Decision, status: u16) {
        mark_waf_triggered(&self.request_id);
        let action = if decision.observe {
            "monitor"
        } else if status == 503 {
            "challenge"
        } else {
            "block"
        };
        agent.log_security_event(SecurityEvent {
            site_id: self.site_id.clone(),
            request_id: self.request_id.clone(),
            client_ip: self.ip.clone(),
            host: self.host.clone(),
            method: self.method.clone(),
            scheme: self.scheme.clone(),
            protocol: self.protocol.clone(),
            path: self
                .url
                .split('?')
                .next()
                .unwrap_or("/")
                .chars()
                .take(512)
                .collect(),
            query_string: String::new(),
            user_agent: String::new(),
            country_code: self.country.clone(),
            user_identity: String::new(),
            rule_id: "random_path_cc".into(),
            rule_name: "Random path CC".into(),
            event_type: "rate_limit".into(),
            enforced_rule_id: if decision.observe {
                String::new()
            } else {
                "random_path_cc".into()
            },
            action: action.into(),
            score: 0,
            matched_tags: vec!["random_path_cc".into()],
            response_status: status.into(),
            details: format!(
                "level={} reason={} signals={}{}",
                decision.level,
                decision.reason.as_str(),
                labels(decision.signals).join(","),
                if status == 429 && decision.reason == Reason::Challenge {
                    " issue_limited=true"
                } else {
                    ""
                }
            ),
        });
    }

    fn reply(&self, plugin: &WafPlugin, why: Reason) -> HttpResponse {
        if why == Reason::Challenge {
            let outcome = mint_challenge(MintRequest {
                method: &self.method,
                request_id: &self.request_id,
                original_url: &self.url,
                site_id: &self.host,
                client_ip: &self.ip,
                user_agent: &self.user_agent,
                request_rate: 0,
                kind: ChallengeKind::Js,
                fallback: plugin.mint_fallback,
                fallback_rate_threshold: u32::MAX,
            });
            if !outcome.is_challenge() {
                self.guard.issuance_limited();
            }
            outcome.into_response()
        } else {
            traffic::rate_response(self.visit.document, &self.request_id, 2)
        }
    }
}

pub(in crate::waf) fn before_origin(
    plugin: &WafPlugin,
    session: &Session,
    ctx: &mut Ctx,
) -> RequestPluginResult {
    let Some(mut plan) = take_plan(ctx) else {
        return RequestPluginResult::Skipped;
    };
    let started = Instant::now();
    plan.visit.cache_miss = session.cache.enabled()
        && matches!(
            session.cache.phase().as_str(),
            "miss" | "stale" | "expired"
        );
    let admission = plan.guard.admit(plan.visit);
    if let Some(permit) = admission.origin {
        ctx.features
            .get_or_insert_with(Default::default)
            .plugin_state
            .get_or_insert_with(Default::default)
            .insert(ORIGIN, Box::new(permit));
    }
    let Some(decision) = admission.decision else {
        return RequestPluginResult::Continue;
    };
    let agent = PingWafAgent::instance();
    if decision.observe {
        if let Some(agent) = agent {
            plan.log(&agent, &decision, 0);
        }
        return RequestPluginResult::Continue;
    }
    let response = plan.reply(plugin, decision.reason);
    let status = response.status.as_u16();
    // The body phase never runs once this gate responds. Only a staged
    // body inspection deferred the request count. A normal GET has already
    // been counted by the early WAF stage.
    LAZY_WAF_STAGE.remove(&plan.request_id);
    let deferred = DEFERRED_BODY
        .remove(&plan.request_id)
        .is_some_and(|(_, entry)| entry.deferred.is_some());
    if let Some(agent) = &agent {
        if deferred {
            agent.record_request(true);
        } else {
            agent.metrics.record_late_block();
        }
        plan.log(agent, &decision, status);
    }
    let response = stamp_mitigated(response, status == 503);
    emit_generated_access(agent.as_ref(), &plan.request_id, &response);
    RequestPluginResult::Respond(with_server_timing(
        response, ctx, session, started,
    ))
}
