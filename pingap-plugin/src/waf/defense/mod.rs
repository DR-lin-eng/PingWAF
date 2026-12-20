//! Explicit site controls outside the signature score. Origin observations
//! and downstream filtering use request-local state, independent of logging.

use super::*;
use pingwaf_agent::cache::{DefenseSignal, HttpDefense};
use std::hash::BuildHasher;

mod filters;
mod shield;
#[cfg(test)]
mod tests;

pub(super) use filters::Policy;
pub(super) use shield::{filter_chunk, prepare_headers, protect_cache};

const PLAN: &str = "pingwaf.http_defense";
const STAGE: &str = "pingwaf.error_shield";

/// Minimal event facts. Never include header values, query strings, failed
/// submissions or upstream content in a rule name or its detail.
struct Facts {
    site_id: String,
    request_id: String,
    client_ip: String,
    method: String,
    scheme: String,
    protocol: String,
    host: String,
    path: String,
}

impl Facts {
    fn from_request(site: &str, id: &str, data: &RequestData) -> Self {
        Self {
            site_id: site.into(),
            request_id: id.into(),
            client_ip: data.client_ip.clone(),
            method: data.method.clone(),
            scheme: data.scheme.clone(),
            protocol: data.protocol.clone(),
            host: data.host.clone(),
            path: data.path.chars().take(512).collect(),
        }
    }

    fn event(
        &self,
        rule: &str,
        title: &str,
        detail: String,
        block: bool,
        status: u16,
    ) {
        let Some(agent) = PingWafAgent::instance() else {
            return;
        };
        mark_waf_triggered(&self.request_id);
        agent.log_security_event(SecurityEvent {
            site_id: self.site_id.clone(),
            request_id: self.request_id.clone(),
            client_ip: self.client_ip.clone(),
            method: self.method.clone(),
            scheme: self.scheme.clone(),
            protocol: self.protocol.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            query_string: String::new(),
            rule_id: rule.into(),
            enforced_rule_id: if block { rule.into() } else { String::new() },
            rule_name: title.into(),
            event_type: if rule == "challenge-abuse" {
                "challenge"
            } else {
                "waf"
            }
            .into(),
            action: if block { "block" } else { "monitor" }.into(),
            score: 0,
            details: detail,
            response_status: status.into(),
            user_agent: String::new(),
            country_code: String::new(),
            matched_tags: vec![rule.into()],
            user_identity: String::new(),
        });
    }
}

/// Called only for a freshly issued page or a submission tied to an
/// outstanding challenge. All host aliases resolve to the same site UUID.
pub(crate) fn challenge_signal(
    host: &str,
    ip: &str,
    request_id: &str,
    path: &str,
    method: &str,
    signal: DefenseSignal,
    status: u16,
) -> Option<u32> {
    let agent = PingWafAgent::instance()?;
    let site = agent.get_rules_for_domain(host)?;
    let hit = agent.rule_cache.record_defense(&site, ip, signal)?;
    let issued =
        matches!(signal, DefenseSignal::Issued | DefenseSignal::IssueLimited);
    Facts {
        site_id: site.site_id.to_string(),
        request_id: request_id.into(),
        client_ip: ip.into(),
        method: method.to_owned(),
        scheme: String::new(),
        protocol: String::new(),
        host: host.into(),
        path: path
            .split('?')
            .next()
            .unwrap_or("/")
            .chars()
            .take(512)
            .collect(),
    }
    .event(
        "challenge-abuse",
        "Repeated unsuccessful challenges",
        hit.detail,
        hit.blocked,
        if hit.blocked && issued { 429 } else { status },
    );
    hit.blocked.then_some(hit.seconds)
}

struct ResponsePlan {
    facts: Facts,
    scan: Option<(Arc<CacheSiteRules>, u64)>,
    errors: Option<shield::Settings>,
}

pub(super) fn record_origin(ctx: &mut Ctx, status: u16) {
    let Some(plan) = ctx
        .features
        .as_mut()
        .and_then(|f| f.plugin_state.as_mut())
        .and_then(|s| s.get_mut(PLAN))
        .and_then(|v| v.downcast_mut::<ResponsePlan>())
    else {
        return;
    };
    // Take even on a non-404: exactly one final origin response per request.
    let Some((site, hash)) = plan.scan.take() else {
        return;
    };
    if status != 404 {
        return;
    }
    if let Some(agent) = PingWafAgent::instance()
        && let Some(hit) = agent.rule_cache.record_defense(
            &site,
            &plan.facts.client_ip,
            DefenseSignal::Missing(hash),
        )
    {
        plan.facts.event(
            "directory-scan",
            "Distinct missing paths",
            hit.detail,
            hit.blocked,
            status,
        );
    }
}

fn track_response(
    policy: &Policy,
    site_id: &str,
    request_id: &str,
    data: &RequestData,
    ctx: &mut Ctx,
    skip_scan: bool,
) {
    let scan = (!skip_scan)
        .then(|| policy.scan_path(&data.method, &data.path))
        .flatten()
        .and_then(|hash| {
            let site = PingWafAgent::instance()?.get_rules_for_site(site_id)?;
            let (config, observe) = site.http_defense()?;
            if config.directory != policy.config.directory
                || observe != policy.observe
            {
                return None;
            }
            Some((site, hash))
        });
    let errors = policy
        .config
        .errors
        .as_ref()
        .filter(|e| {
            // Even an error can be streamed. Keep status-based counters,
            // but never install the diagnostic body filter on model APIs.
            data.llm_route.is_none()
                && e.mode != "off"
                && !matches!(data.method.as_str(), "HEAD" | "CONNECT")
        })
        .map(|e| shield::Settings {
            observe: policy.observe || e.mode != "block",
            include_success: e.include_success,
        });
    if scan.is_none() && errors.is_none() {
        return;
    }
    let plan = ResponsePlan {
        facts: Facts::from_request(site_id, request_id, data),
        scan,
        errors,
    };
    ctx.features
        .get_or_insert_with(Default::default)
        .plugin_state
        .get_or_insert_with(Default::default)
        .insert(PLAN, Box::new(plan));
}
