//! Fixed-window rules for matching requests and real upstream responses.

use super::*;

mod counters;
mod rule;
pub(super) use counters::*;
pub(super) use rule::*;

fn rate_tripped(rule: &CompiledRateRule, retry_after: u64) -> RateTripped {
    RateTripped {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        detail: match &rule.response_status_codes {
            Some(codes) => format!(
                "rate limit rule '{}' exceeded {} responses with HTTP statuses {:?} per {}s",
                rule.name, rule.threshold, codes, rule.period_secs
            ),
            None => format!(
                "rate limit rule '{}' exceeded {} requests per {}s",
                rule.name, rule.threshold, rule.period_secs
            ),
        },
        challenge: rule.action == RateAction::Challenge,
        retry_after,
    }
}

/// A tripped rate limit rule.
pub(super) struct RateTripped {
    pub(super) rule_id: String,
    pub(super) rule_name: String,
    pub(super) detail: String,
    pub(super) challenge: bool,
    /// Suggested Retry-After in seconds: the mitigation timeout, or the rest
    /// of the current window when no mitigation is configured.
    pub(super) retry_after: u64,
}

/// What rate limiting decided for one request.
pub(super) struct RateOutcome {
    /// Rules whose counters depend on the upstream response.
    pub(super) pending_response: Vec<PendingResponseRate>,
    /// First enforcing rule that tripped: the request must be stopped.
    pub(super) deny: Option<RateTripped>,
    /// Log-only rules that tripped: recorded as events only.
    pub(super) logged: Vec<RateTripped>,
}

/// Per-request plugin-state key for response rate limiting.
pub(super) const RESPONSE_RATE_STATE_KEY: &str = "pingwaf.response_rate";

/// Request metadata retained only for response rate accounting.
/// Do not retain request bodies or unrelated headers.
pub(super) struct PendingResponseRates {
    pub(super) site_id: String,
    pub(super) request_id: String,
    pub(super) host: String,
    pub(super) client_ip: String,
    pub(super) method: String,
    pub(super) scheme: String,
    pub(super) protocol: String,
    pub(super) path: String,
    pub(super) query: String,
    pub(super) user_agent: String,
    pub(super) country_code: String,
    pub(super) rules: Vec<PendingResponseRate>,
}

/// Response accounting prepared during request evaluation.
pub(super) struct PendingResponseRate {
    pub(super) key: RateKey,
    pub(super) rule_id: String,
    pub(super) rule_name: String,
    pub(super) action: RateAction,
    pub(super) status_codes: Vec<u16>,
    pub(super) period_secs: u64,
    pub(super) threshold: u32,
    pub(super) mitigation_secs: u64,
}

/// All rate limit rules of one site in evaluation order.
#[derive(Default)]
pub(super) struct RateLimitPolicy {
    pub(super) rules: Vec<CompiledRateRule>,
    /// Unix second of the last expired-counter sweep (`counters` is shared per
    /// site, this is the per-policy gate that throttles the O(N) retain).
    pub(super) last_gc_sweep: AtomicU64,
}

impl RateLimitPolicy {
    pub(super) fn build(
        site_rules: &CacheSiteRules,
        ip_groups: &HashMap<String, Vec<String>>,
    ) -> Self {
        Self {
            rules: site_rules
                .rate_limit_rules
                .iter()
                .filter_map(|rule| CompiledRateRule::build(rule, ip_groups))
                .collect(),
            last_gc_sweep: AtomicU64::new(0),
        }
    }

    /// Counts the request against every matching rule. Enforcement rules stop
    /// at the first one that trips; log-only rules accumulate events and let
    /// the request continue.
    pub(super) fn evaluate(
        &self,
        counters: &RateCounters,
        request_data: &RequestData,
        host: &str,
        cleared: bool,
        client_addr: Option<IpAddr>,
    ) -> RateOutcome {
        let mut logged = Vec::new();
        let mut pending_response = Vec::new();
        if self.rules.is_empty() {
            // A site whose rate-limit rules were removed (or that was
            // deleted) leaves its counters behind, and this early return is
            // the only path that would ever visit the table again
            // (2026-10-18 audit). Sweep expired entries here, throttled by
            // size so a policy-less site does not pay an O(N) scan per
            // request.
            if counters.len() > 1024 {
                counters.sweep_expired(unix_now());
            }
            return RateOutcome {
                pending_response,
                deny: None,
                logged,
            };
        }
        let now = unix_now();
        let asn = if self.rules.iter().any(|r| r.chars.contains(&RateChar::Asn))
        {
            client_addr.and_then(lookup_asn_addr)
        } else {
            None
        };
        let expression_state = self
            .rules
            .iter()
            .any(|r| r.expression.is_some() || r.exception.is_some())
            .then(ExpressionState::new);
        let matches = if request_data.llm_route.is_some() {
            pingwaf_waf::rules::expression::evaluate_without_body
        } else {
            evaluate_expression
        };
        for rule in &self.rules {
            if let (Some(state), Some(expr)) =
                (expression_state.as_ref(), rule.exception.as_ref())
                && matches(expr, &state.eval(request_data, host, client_addr))
            {
                // The operator explicitly excluded this request.
                continue;
            }
            if let (Some(state), Some(expr)) =
                (expression_state.as_ref(), rule.expression.as_ref())
                && !matches(expr, &state.eval(request_data, host, client_addr))
            {
                continue;
            }
            if rule.action == RateAction::Allow {
                // This rule is an explicit exception; stop evaluating the
                // remaining rate-limit rules and do not create a counter.
                return RateOutcome {
                    pending_response,
                    deny: None,
                    logged,
                };
            }
            // A client holding a valid clearance already solved a challenge;
            // challenge rules neither count nor stop it.
            if rule.action == RateAction::Challenge && cleared {
                continue;
            }
            let key = rule.counter_key(request_data, host, asn);
            // Throttled sweep of expired counters at every water level: at
            // most one retain per interval instead of a full O(N) walk on
            // every request once an attacker has pushed the map past the
            // threshold; below it, a slow idle interval still purges expired
            // entries. The compare-exchange picks a single racer to run it;
            // the others proceed without the walk.
            let interval = if counters.len() > RATE_COUNTERS_GC_THRESHOLD {
                RATE_COUNTERS_GC_INTERVAL_SECS
            } else {
                RATE_COUNTERS_IDLE_GC_INTERVAL_SECS
            };
            let last = self
                .last_gc_sweep
                .load(std::sync::atomic::Ordering::Relaxed);
            if now.saturating_sub(last) >= interval
                && self
                    .last_gc_sweep
                    .compare_exchange(
                        last,
                        now,
                        std::sync::atomic::Ordering::Relaxed,
                        std::sync::atomic::Ordering::Relaxed,
                    )
                    .is_ok()
            {
                counters.sweep_expired(now);
            }
            // Response-based rules check existing mitigation now,
            // but defer counting until an upstream status is received.
            if let Some(codes) = &rule.response_status_codes {
                if let Some(retry_after) =
                    counters.response_mitigation(key, rule, now)
                {
                    let tripped = rate_tripped(rule, retry_after);

                    match rule.action {
                        RateAction::Log => logged.push(tripped),
                        RateAction::Allow => {},
                        _ => {
                            return RateOutcome {
                                pending_response,
                                deny: Some(tripped),
                                logged,
                            };
                        },
                    }

                    continue;
                }

                pending_response.push(PendingResponseRate {
                    key,
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    action: rule.action,
                    status_codes: codes.clone(),
                    period_secs: rule.period_secs,
                    threshold: rule.threshold,
                    mitigation_secs: rule.mitigation_secs,
                });

                continue;
            }

            let window = now / rule.period_secs;
            // A key already in the table is always counted; only a new one
            // has to be admitted, and that happens with no shard lock held
            // (shedding walks the whole map).
            let mut entry = match counters.map.get_mut(&key) {
                Some(entry) => entry,
                None => {
                    if !counters.admit(now) {
                        continue;
                    }
                    counters.map.entry(key).or_insert(RateCounter {
                        window,
                        count: 0,
                        blocked_until: 0,
                        expires_at: 0,
                    })
                },
            };
            if entry.window != window {
                entry.window = window;
                entry.count = 0;
                // A mitigation ban outlives the window it was triggered in
                // (mitigation_secs may be much larger than period_secs);
                // resetting it here would let attackers ride out the ban by
                // waiting for the next window. Only expired bans are cleared.
                if now >= entry.blocked_until {
                    entry.blocked_until = 0;
                }
            }
            let retry_after = if rule.mitigation_secs > 0 {
                rule.mitigation_secs
            } else {
                (window + 1) * rule.period_secs - now
            };
            if now < entry.blocked_until {
                drop(entry);
                let tripped = rate_tripped(rule, retry_after);
                match rule.action {
                    RateAction::Log => logged.push(tripped),
                    RateAction::Allow => {},
                    _ => {
                        return RateOutcome {
                            pending_response,
                            deny: Some(tripped),
                            logged,
                        };
                    },
                }
                continue;
            }
            entry.count = entry.count.saturating_add(1);
            entry.expires_at =
                (window + 1) * rule.period_secs + rule.mitigation_secs;
            if entry.count > rule.threshold {
                if rule.mitigation_secs > 0 {
                    entry.blocked_until = now + rule.mitigation_secs;
                }
                drop(entry);
                let tripped = rate_tripped(rule, retry_after);
                match rule.action {
                    RateAction::Log => logged.push(tripped),
                    RateAction::Allow => {},
                    _ => {
                        return RateOutcome {
                            pending_response,
                            deny: Some(tripped),
                            logged,
                        };
                    },
                }
            }
        }
        RateOutcome {
            pending_response,
            deny: None,
            logged,
        }
    }
}

/// Owned per-request data rule expressions evaluate against: the
/// [`EvalContext`] borrows from this state plus the request data.
struct ExpressionState {
    full_uri: std::cell::OnceCell<String>,
    cookies: std::cell::OnceCell<Vec<(Cow<'static, str>, Cow<'static, str>)>>,
}

impl ExpressionState {
    fn new() -> Self {
        Self {
            full_uri: std::cell::OnceCell::new(),
            cookies: std::cell::OnceCell::new(),
        }
    }

    fn eval<'a>(
        &'a self,
        request_data: &'a RequestData,
        host: &'a str,
        parsed_ip: Option<IpAddr>,
    ) -> EvalContext<'a> {
        let full_uri = self.full_uri.get_or_init(|| {
            if request_data.query.is_empty() {
                request_data.path.clone()
            } else {
                format!("{}?{}", request_data.path, request_data.query)
            }
        });
        let cookies = self
            .cookies
            .get_or_init(|| parse_cookies(&request_data.headers));
        let user_agent = request_data
            .headers
            .iter()
            .find(|(k, _)| k == "user-agent")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        EvalContext {
            method: &request_data.method,
            path: &request_data.path,
            full_uri,
            host,
            user_agent,
            body: None,
            headers: &request_data.headers,
            cookies,
            client_ip: &request_data.client_ip,
            parsed_ip,
            country_code: request_data.country_code.as_deref(),
            ssl: request_data.scheme.eq_ignore_ascii_case("https"),
            waf_score: 0,
            waf_score_sqli: 0,
            waf_score_xss: 0,
            waf_score_rce: 0,
        }
    }
}

/// Parses the `Cookie` header(s) into name/value pairs.
///
/// HTTP/2 clients may split the cookie jar across several `Cookie` fields
/// (RFC 9113 §8.2.3) and Chromium does so once the jar grows. Reading only the
/// first field hid every cookie after the split — including the clearance
/// cookie, which made the challenge re-issue forever (2026-11-24, issue #108).
pub(super) fn parse_cookies(
    headers: &[(String, String)],
) -> Vec<(Cow<'static, str>, Cow<'static, str>)> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            Some((
                Cow::Owned(name.trim().to_string()),
                Cow::Owned(value.trim().to_string()),
            ))
        })
        .collect()
}

#[cfg(test)]
mod response_tests;
