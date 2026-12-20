//! Verdict details, event attribution and downgrade reasons.
use super::*;

/// Strips control characters from attacker-influenced fragments before they
/// reach `details` (persisted as `waf_details` and rendered in the console).
/// Keeps the value readable without allowing CRLF log forging, and bounds it.
fn detail_text(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(80)
        .collect()
}

/// First surface to report for a verdict, in reading order. `None` only when
/// nothing was recorded (a pure Stage-2 rule match on request metadata the
/// Stage-1 values do not cover), in which case no marker is emitted.
fn first_surface(surfaces: &[Surface]) -> Option<Surface> {
    [
        Surface::Query,
        Surface::Header,
        Surface::Body,
        Surface::Path,
    ]
    .into_iter()
    .find(|candidate| surfaces.contains(candidate))
}

/// `[query]` / `[query,body]` marker for the verdict details. The surfaces are
/// fixed vocabulary words — never request content — so the marker cannot leak
/// data or rule internals.
pub(super) fn surfaces_marker(surfaces: &[Surface]) -> Option<String> {
    let mut unique: Vec<Surface> = surfaces.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if unique.is_empty() {
        return None;
    }
    let names: Vec<&str> = unique.iter().map(|s| s.as_str()).collect();
    Some(format!("[{}]", names.join(",")))
}

/// Name of an enforcement action as it appears in verdict details. Mirrors
/// `WafAction` without widening the crate's public API.
fn enforce_action_str(action: WafAction) -> &'static str {
    match action {
        WafAction::Pass => "pass",
        WafAction::Monitor => "monitor",
        WafAction::Block => "block",
        WafAction::Challenge => "challenge",
    }
}

impl WafEngine {
    /// Rule identifiers for every recorded hit, in first-seen order.
    pub(super) fn matched_from(
        &self,
        recs: &[HitRec<'_>],
        rules: &[RuleRec<'_>],
    ) -> Vec<String> {
        let mut matched = Vec::with_capacity(recs.len() + rules.len());
        for rec in recs {
            match rec {
                HitRec::Sig { pattern, .. } => matched
                    .push(self.signatures.pattern_id(*pattern).to_string()),
                HitRec::Lib { kind, .. } => matched.push(kind.to_string()),
                HitRec::Expr { .. } => matched.push("EXPR-INJ".to_string()),
            }
        }
        for rule in rules {
            matched.push(rule.id.to_string());
        }
        matched
    }

    /// Human-readable explanation for every recorded hit.
    pub(super) fn details_from(
        &self,
        recs: &[HitRec<'_>],
        rules: &[RuleRec<'_>],
    ) -> Vec<String> {
        let mut details = Vec::with_capacity(recs.len() + rules.len());
        for rec in recs {
            let monitored_suffix = match rec {
                HitRec::Sig { monitored, .. }
                | HitRec::Lib { monitored, .. }
                | HitRec::Expr { monitored, .. } => {
                    if *monitored {
                        " [monitored]"
                    } else {
                        ""
                    }
                },
            };
            match rec {
                HitRec::Sig {
                    pattern,
                    severity,
                    source,
                    name,
                    ..
                } => {
                    let p = self.signatures.pattern(*pattern);
                    details.push(format!(
                        "{} [{} sev={}] in {} '{}'{}",
                        p.id,
                        p.category,
                        severity,
                        source,
                        detail_text(name),
                        monitored_suffix
                    ));
                },
                HitRec::Lib {
                    kind,
                    fingerprint,
                    source,
                    name,
                    ..
                } => {
                    details.push(format!(
                        "{} [{}] in {} '{}'{}",
                        kind,
                        fingerprint,
                        source,
                        detail_text(name),
                        monitored_suffix
                    ));
                },
                HitRec::Expr {
                    container,
                    source,
                    name,
                    ..
                } => {
                    details.push(format!(
                        "expr-injection [{}] in {} '{}'{}",
                        container,
                        source,
                        detail_text(name),
                        monitored_suffix
                    ));
                },
            }
        }
        for rule in rules {
            let suffix = if rule.monitored { " [monitored]" } else { "" };
            // `rule_action` is the action the rule was *configured* with — it
            // stays `block` even when the site mode (or the per-rule monitor
            // switch) suppressed enforcement. Naming it here instead of a bare
            // `action` keeps the original rule action in the event payload.
            details.push(format!(
                "{} [{}] rule_action={} sev={}{}",
                rule.id,
                detail_text(rule.name),
                rule.action.as_str(),
                rule.severity,
                suffix
            ));
        }
        details
    }

    pub(super) fn finalize_verdict(
        &self,
        breakdown: &mut ScoreBreakdown,
        rules: RuleHits,
        details: Vec<String>,
        action: Option<WafAction>,
        reason: &str,
        surfaces: &[Surface],
    ) -> WafVerdict {
        breakdown.overall_class = self.scorer.classify(breakdown.block_total);
        let requested = action.unwrap_or(WafAction::Pass);
        let mut action = requested;
        // Site-wide observe-only mode: the verdict becomes `Monitor` and the
        // request goes through. That part is the documented semantics — what
        // must not happen is the *downgrade disappearing*: an event that only
        // says `action: monitor` is indistinguishable from a rule configured to
        // log, so an operator reading the dashboard concludes the block rule is
        // broken. The event struct has no dedicated field, so the marker rides
        // in `details` (the field the data plane ships as `waf_details`).
        let downgraded = if self.mode == WafMode::Monitor
            && matches!(requested, WafAction::Block | WafAction::Challenge)
        {
            action = WafAction::Monitor;
            Some(enforce_action_str(requested))
        } else {
            None
        };
        // De-dup matched ids while preserving first-seen order.
        let mut seen: Vec<String> = Vec::with_capacity(rules.matched.len());
        for id in rules.matched {
            if !seen.contains(&id) {
                seen.push(id);
            }
        }
        let mut detail_str = if details.is_empty() {
            reason.to_string()
        } else {
            format!("{}: {}", reason, details.join("; "))
        };
        // Where the request was hit (D17): `surface=` names the first hit
        // surface in reading order and `surfaces=` lists every distinct one,
        // so an event is no longer a single blob of mixed body/query/header
        // hits. Emitted before the downgrade phrase (which stays the trailing,
        // documented marker) and omitted when nothing was recorded — so every
        // existing detail shape keeps its documented parts. The values are
        // fixed vocabulary words, never request content or rule internals, so
        // the marker cannot leak data or rule details.
        if let Some(first) = first_surface(surfaces) {
            detail_str.push_str(&format!("; surface={}", first.as_str()));
        }
        if let Some(marker) = surfaces_marker(surfaces) {
            let names = marker.trim_start_matches('[').trim_end_matches(']');
            detail_str.push_str(&format!("; surfaces={names}"));
        }
        if let Some(enforced) = downgraded {
            detail_str.push_str(&format!(
                "; downgraded=true would_enforce={enforced} \
                 cause=site-mode-monitor"
            ));
        }
        WafVerdict {
            action,
            score: breakdown.total_u8(),
            matched_rules: seen,
            enforced_rule_id: if matches!(action, WafAction::Monitor) {
                // Nothing was enforced.
                None
            } else {
                rules.enforced
            },
            details: detail_str,
            breakdown: *breakdown,
        }
    }
}
