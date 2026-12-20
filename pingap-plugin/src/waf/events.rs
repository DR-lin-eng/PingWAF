//! Security-event attribution for detections, exceptions and refusals.

use super::*;

fn action_str(action: &WafAction) -> &'static str {
    match action {
        WafAction::Pass => "pass",
        WafAction::Monitor => "monitor",
        WafAction::Block => "block",
        WafAction::Challenge => "challenge",
    }
}

impl WafPlugin {
    /// Which protection produced an engine-verdict event. Managed rules keep
    /// their own type so the dashboard can deep-link the built-in catalogue;
    /// every other engine hit is a site (custom) rule.
    pub(super) fn engine_event_type(verdict: &WafVerdict) -> &'static str {
        match verdict.matched_rules.first() {
            Some(id) if id.starts_with("PINGWAF-") => "managed",
            _ => "waf",
        }
    }

    /// Event type for a body that was not fully inspected.
    ///
    /// A clean verdict still carries the inspection marker in `details`;
    /// without this event the operator could not tell a fully inspected body
    /// from one that was decoded only in part.
    pub(super) fn body_inspection_event(
        verdict: &WafVerdict,
    ) -> Option<&'static str> {
        if verdict.details.contains("body=uninspected") {
            Some("body_encoded_uninspected")
        } else if verdict.details.contains("request=truncated") {
            // Query/form/value/body caps: the request fell out of the scan
            // surface. Never let that read as a clean pass.
            Some("body_scan_truncated")
        } else if verdict.details.contains("request=deadline") {
            // The soft inspection deadline stopped deep detection early.
            Some("body_scan_deadline")
        } else if verdict.details.contains("body=prefix") {
            Some("body_expanded_cap")
        } else {
            None
        }
    }

    /// Record threshold detection without counting the request twice
    /// or claiming that the triggering response was mitigated.
    pub(super) fn log_response_rate_event(
        pending: &PendingResponseRates,
        rule: &PendingResponseRate,
        status: u16,
        user_identity: &str,
    ) {
        let Some(agent) = PingWafAgent::instance() else {
            return;
        };

        mark_waf_triggered(&pending.request_id);

        agent.log_security_event(SecurityEvent {
            site_id: pending.site_id.clone(),
            request_id: pending.request_id.clone(),
            client_ip: pending.client_ip.clone(),
            method: pending.method.clone(),
            scheme: pending.scheme.clone(),
            protocol: pending.protocol.clone(),
            host: pending.host.clone(),
            path: pending.path.clone(),
            query_string: pending.query.clone(),
            rule_id: rule.rule_id.clone(),
            enforced_rule_id: String::new(),
            rule_name: rule.rule_name.clone(),
            event_type: "rate_limit".to_string(),
            action: action_str(&WafAction::Monitor).to_string(),
            score: 0,
            details: format!(
                "response rate limit threshold exceeded;                  HTTP status={}; count={}; threshold={};                  period={}s; configured_action={:?};                  mitigation_timeout={}s",
                status,
                rule.threshold.saturating_add(1),
                rule.threshold,
                rule.period_secs,
                rule.action,
                rule.mitigation_secs,
            ),
            response_status: status.into(),
            user_agent: pending.user_agent.clone(),
            country_code: pending.country_code.clone(),
            matched_tags: vec![rule.rule_id.clone()],
            user_identity: user_identity.to_string(),
        });
    }

    /// A final verdict owns one request count, even when several earlier
    /// observation rules emitted events for the same request.
    pub(super) fn log_event(
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        verdict: &WafVerdict,
        rule_name: &str,
        event_type: &str,
    ) {
        let Some(agent) = PingWafAgent::instance() else {
            return;
        };
        let blocked =
            matches!(verdict.action, WafAction::Block | WafAction::Challenge);
        agent.record_request(blocked);
        Self::emit_verdict(
            site_id,
            request_id,
            host,
            request_data,
            verdict,
            rule_name,
            event_type,
        );
    }

    fn emit_verdict(
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        verdict: &WafVerdict,
        rule_name: &str,
        event_type: &str,
    ) {
        let Some(agent) = PingWafAgent::instance() else {
            return;
        };
        mark_waf_triggered(request_id);
        let user_agent = request_data
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let response_status = match verdict.action {
            WafAction::Block if event_type == "rate_limit" => 429,
            WafAction::Block => 403,
            WafAction::Challenge => 503,
            _ => 0,
        };
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: verdict.matched_rules.first().cloned().unwrap_or_default(),
            enforced_rule_id: verdict
                .enforced_rule_id
                .clone()
                .unwrap_or_default(),
            rule_name: rule_name.to_string(),
            event_type: event_type.to_string(),
            action: action_str(&verdict.action).to_string(),
            score: verdict.score as u32,
            details: verdict.details.clone(),
            response_status,
            user_agent,
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: verdict.matched_rules.clone(),
            // The WAF runs before the OIDC plugin, so no session has
            // named the caller yet: an event raised here is anonymous by
            // construction. The access log, written on the response, is
            // where the identity appears.
            user_identity: String::new(),
        });
    }

    /// Records a hit of a path exception that skipped protection layers.
    /// Written directly rather than through the verdict pipeline: nothing
    /// was detected or enforced — an operator-configured bypass is being
    /// applied. `action = "log"` keeps the event out of the block/challenge
    /// accounting on the server (`waf_action = log`, score NULL) while
    /// still landing in `security_events`.
    pub(super) fn log_path_bypass(
        agent: &PingWafAgent,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        bypass: &PathBypass,
    ) {
        // The request produced a security event: its access entry must
        // survive the static-asset filter even if the path looks static.
        mark_waf_triggered(request_id);
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: bypass.id.clone(),
            enforced_rule_id: String::new(),
            rule_name: bypass.name.clone(),
            event_type: "path_bypass".to_string(),
            action: "log".to_string(),
            score: 0,
            details: format!("bypassed: {}", bypass.layers.describe()),
            response_status: 0,
            user_agent: request_data
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: Vec::new(),
            user_identity: String::new(),
        });
    }

    /// Records an access restriction (IP/geo rule, bot or rate limit) that
    /// observation mode refused to enforce. The security event is written as a
    /// `monitor` verdict — nothing was actually blocked or challenged — while
    /// the server log names what enforcement would have done.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn log_observed(
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        would_have: WafAction,
        rule_id: &str,
        detail: &str,
        rule_name: &str,
        event_type: &str,
    ) {
        tracing::info!(
            site_id,
            request_id,
            rule = rule_id,
            would_have = ?would_have,
            "[observation] detection recorded without enforcing"
        );
        let verdict = WafVerdict {
            action: WafAction::Monitor,
            score: 0,
            matched_rules: (!rule_id.is_empty())
                .then(|| rule_id.to_string())
                .into_iter()
                .collect(),
            enforced_rule_id: None,
            details: detail.to_string(),
            breakdown: ScoreBreakdown::clean(),
        };
        Self::emit_verdict(
            site_id,
            request_id,
            host,
            request_data,
            &verdict,
            rule_name,
            event_type,
        );
    }

    /// Records a refusal served because the client IP sits under an active
    /// dynamic ban (L3-002). Written directly rather than through the
    /// verdict pipeline: no detection ran — an existing decision is being
    /// enforced. The detail names the ban reason and when the ban lifts.
    pub(super) fn log_ip_ban_event(
        agent: &PingWafAgent,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
        reason: &str,
    ) {
        agent.record_request(true);
        let unblocks_at =
            match agent.blocked_expires_at(site_id, &request_data.client_ip) {
                Some(Some(at)) => format!("; unblocks_at={}", at.to_rfc3339()),
                Some(None) => "; unblocks_at=never (permanent)".to_string(),
                None => String::new(),
            };
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: "ip_ban".to_string(),
            enforced_rule_id: String::new(),
            rule_name: "Dynamic IP ban".to_string(),
            event_type: "defense".to_string(),
            action: "block".to_string(),
            score: 0,
            details: format!("ip banned: {reason}{unblocks_at}"),
            response_status: 403,
            user_agent: request_data
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: Vec::new(),
            // The WAF runs before the OIDC plugin, so no session has
            // named the caller yet: an event raised here is anonymous by
            // construction. The access log, written on the response, is
            // where the identity appears.
            user_identity: String::new(),
        });
    }

    /// Reports a fail-closed refusal. No rule produced this decision — the
    /// edge simply cannot protect the site without its control plane — so
    /// the event is written directly instead of through the verdict
    /// pipeline.
    pub(super) fn log_fail_closed(
        agent: &PingWafAgent,
        site_id: &str,
        request_id: &str,
        host: &str,
        request_data: &RequestData,
    ) {
        agent.record_request(true);
        agent.log_security_event(SecurityEvent {
            site_id: site_id.to_string(),
            request_id: request_id.to_string(),
            client_ip: request_data.client_ip.clone(),
            method: request_data.method.clone(),
            scheme: request_data.scheme.clone(),
            protocol: request_data.protocol.clone(),
            host: host.to_string(),
            path: request_data.path.clone(),
            query_string: request_data.query.clone(),
            rule_id: String::new(),
            enforced_rule_id: String::new(),
            rule_name: String::new(),
            event_type: "fail_closed".to_string(),
            action: "block".to_string(),
            score: 0,
            details: "control plane unreachable and fail_open is disabled"
                .to_string(),
            response_status: 503,
            user_agent: request_data
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            country_code: request_data.country_code.clone().unwrap_or_default(),
            matched_tags: Vec::new(),
            // The WAF runs before the OIDC plugin, so no session has
            // named the caller yet: an event raised here is anonymous by
            // construction. The access log, written on the response, is
            // where the identity appears.
            user_identity: String::new(),
        });
    }
}
