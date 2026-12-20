//! Compile expressions, counter dimensions and stable response-policy fingerprints.

use super::*;

/// Counter key dimension of a rate limit rule. Rules that reference a
/// characteristic that cannot be keyed at the edge (e.g. ja3), or a
/// parameterized one without a name, are ignored at build time rather than
/// enforced with a degraded key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::waf) enum RateChar {
    Ip,
    Host,
    Path,
    Asn,
    Country,
    /// Named request header, matched case-insensitively.
    Header(String),
    /// Named cookie from the `Cookie` header(s), matched case-sensitively.
    Cookie(String),
    /// Named query-string parameter, matched case-sensitively against the raw
    /// (undecoded) query.
    Query(String),
}

/// What an exhausted rate limit rule does to matching requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::waf) enum RateAction {
    /// Record a security event only.
    Log,
    /// Stop rate-limit evaluation for this request (explicit exception).
    Allow,
    /// Serve the browser challenge; clients holding a valid clearance are
    /// exempt (they already proved a human is behind the traffic).
    Challenge,
    /// Reject with 429 for the mitigation window.
    Block,
}

/// One enabled rate limit rule compiled for evaluation. Rules keep the order
/// the control plane sent them in (priority ascending) and the first
/// enforcing rule to trip stops the request.
pub(in crate::waf) struct CompiledRateRule {
    /// None counts requests; Some counts matching upstream statuses.
    pub(in crate::waf) response_status_codes: Option<Vec<u16>>,
    /// Precomputed identity of the response counting configuration.
    pub(in crate::waf) response_config_fingerprint: Option<String>,
    pub(in crate::waf) id: String,
    pub(in crate::waf) name: String,
    /// Optional inclusion filter; `None` applies to every request.
    pub(in crate::waf) expression: Option<Expression>,
    /// Optional exception filter; when it matches the rule is skipped.
    pub(in crate::waf) exception: Option<Expression>,
    pub(in crate::waf) chars: Vec<RateChar>,
    pub(in crate::waf) period_secs: u64,
    pub(in crate::waf) threshold: u32,
    pub(in crate::waf) mitigation_secs: u64,
    pub(in crate::waf) action: RateAction,
}

impl CompiledRateRule {
    /// Compiles one control-plane rule; `None` when disabled, unenforceable
    /// (zero threshold or period, unsupported characteristic, allow action)
    /// or carrying an expression that fails to parse.
    pub(in crate::waf) fn build(
        rule: &CacheRateLimitRule,
        ip_groups: &HashMap<String, Vec<String>>,
    ) -> Option<Self> {
        if !rule.is_enabled() || rule.threshold == 0 || rule.period_seconds == 0
        {
            return None;
        }
        let mut chars = Vec::with_capacity(rule.characteristics.len());
        for (idx, raw) in rule.characteristics.iter().enumerate() {
            let lower = raw.trim().to_lowercase();
            let param = || {
                rule.characteristic_params
                    .get(idx)
                    .map(|p| p.trim())
                    .unwrap_or("")
            };
            let kind = match lower
                .strip_prefix("ratelimitchar")
                .unwrap_or(&lower)
            {
                "ip" | "ipnat" | "ip_nat" => RateChar::Ip,
                "host" => RateChar::Host,
                "path" => RateChar::Path,
                "asn" => RateChar::Asn,
                "country" => RateChar::Country,
                "header" => {
                    let name = param().to_lowercase();
                    if name.is_empty() {
                        debug!(
                            rule = %rule.id,
                            characteristic = %raw,
                            "header characteristic without a parameter name; rule ignored"
                        );
                        return None;
                    }
                    RateChar::Header(name)
                },
                "cookie" => {
                    let name = param().to_string();
                    if name.is_empty() {
                        debug!(
                            rule = %rule.id,
                            characteristic = %raw,
                            "cookie characteristic without a parameter name; rule ignored"
                        );
                        return None;
                    }
                    RateChar::Cookie(name)
                },
                "query" => {
                    let name = param().to_string();
                    if name.is_empty() {
                        debug!(
                            rule = %rule.id,
                            characteristic = %raw,
                            "query characteristic without a parameter name; rule ignored"
                        );
                        return None;
                    }
                    RateChar::Query(name)
                },
                _ => {
                    debug!(
                        rule = %rule.id,
                        characteristic = %raw,
                        "rate limit characteristic unsupported at the edge; rule ignored"
                    );
                    return None;
                },
            };
            chars.push(kind);
        }
        let expression = if rule.expression.trim().is_empty() {
            None
        } else {
            match parse_expression(&rule.expression).and_then(|mut expr| {
                expr.resolve_ip_groups(ip_groups)?;
                Ok(expr)
            }) {
                Ok(expr) => Some(expr),
                Err(e) => {
                    debug!(
                        rule = %rule.id,
                        error = %e,
                        "rate limit expression failed to parse; rule ignored"
                    );
                    return None;
                },
            }
        };
        let exception = if rule.exception_expression.trim().is_empty() {
            None
        } else {
            match parse_expression(&rule.exception_expression).and_then(
                |mut expr| {
                    expr.resolve_ip_groups(ip_groups)?;
                    Ok(expr)
                },
            ) {
                Ok(expr) => Some(expr),
                Err(e) => {
                    debug!(
                        rule = %rule.id,
                        error = %e,
                        "rate limit exception expression failed to parse; rule ignored"
                    );
                    return None;
                },
            }
        };
        let action = match rule.action {
            CacheWafAction::Log => RateAction::Log,
            CacheWafAction::Challenge | CacheWafAction::JsChallenge => {
                RateAction::Challenge
            },
            CacheWafAction::Block => RateAction::Block,
            // An allow rule is an explicit exception: matching requests stop
            // rate-limit evaluation. It must be compiled, not silently dropped.
            CacheWafAction::Allow => RateAction::Allow,
            // Basic auth is not a rate limit outcome.
            CacheWafAction::BasicAuth => return None,
        };
        let response_status_codes = match rule.counting_mode {
            0 => None,
            1 => {
                if rule.response_status_codes.is_empty()
                    || rule
                        .response_status_codes
                        .iter()
                        .any(|code| !(200..=599).contains(code))
                    || action == RateAction::Allow
                {
                    warn!(
                        rule = %rule.id,
                        "invalid response rate limit configuration; rule ignored"
                    );
                    return None;
                }

                let mut codes: Vec<u16> = rule
                    .response_status_codes
                    .iter()
                    .map(|code| *code as u16)
                    .collect();

                codes.sort_unstable();
                codes.dedup();
                Some(codes)
            },
            unknown => {
                warn!(
                    rule = %rule.id,
                    counting_mode = unknown,
                    "unknown rate limit counting mode; rule ignored"
                );
                return None;
            },
        };

        let response_config_fingerprint =
            response_status_codes.as_ref().map(|codes| {
                let mut digest = RateKeyDigest::new();

                digest.push("response");
                digest.push(&format!("{codes:?}"));
                digest.push(&rule.period_seconds.to_string());
                digest.push(&rule.threshold.to_string());
                digest.push(&rule.mitigation_timeout_seconds.to_string());
                digest.push(&format!("{action:?}"));
                digest.push(&rule.expression);
                digest.push(&rule.exception_expression);
                digest.push(&format!("{:?}", rule.characteristics));
                digest.push(&format!("{:?}", rule.characteristic_params));

                format!("{:032x}", digest.finish().0)
            });

        Some(Self {
            response_status_codes,
            response_config_fingerprint,
            id: rule.id.clone(),
            name: rule.name.clone(),
            expression,
            exception,
            chars,
            period_secs: u64::from(rule.period_seconds),
            threshold: rule.threshold,
            mitigation_secs: u64::from(rule.mitigation_timeout_seconds),
            action,
        })
    }

    /// Counter key for this rule and request: a digest of the rule id (a
    /// UUID, unique across sites) and the value of every tracked
    /// characteristic.
    ///
    /// The values are attacker-chosen and unbounded (a path, a header, a
    /// query value), so they are not stored: the table keeps 16 bytes per
    /// counter whatever the request looked like.
    pub(in crate::waf) fn counter_key(
        &self,
        request_data: &RequestData,
        host: &str,
        asn: Option<u32>,
    ) -> RateKey {
        let mut digest = RateKeyDigest::new();
        digest.push(&self.id);

        // Request and response counters must not share the same key.
        // Changing response counting parameters also starts a fresh counter.
        if let Some(fingerprint) = &self.response_config_fingerprint {
            digest.push("response");
            digest.push(fingerprint);
        }

        self.key_parts(request_data, host, asn, |part| digest.push(part));
        digest.finish()
    }

    /// Feeds `sink` the value of every tracked characteristic, in rule
    /// order. Requests missing a parameterized value (absent
    /// header/cookie/query) share the `-` bucket instead of bypassing the
    /// counter.
    pub(in crate::waf) fn key_parts(
        &self,
        request_data: &RequestData,
        host: &str,
        asn: Option<u32>,
        mut sink: impl FnMut(&str),
    ) {
        for c in &self.chars {
            match c {
                RateChar::Ip => sink(&request_data.client_ip),
                RateChar::Host => sink(host),
                RateChar::Path => sink(&request_data.path),
                RateChar::Country => {
                    sink(request_data.country_code.as_deref().unwrap_or("-"))
                },
                RateChar::Asn => match asn {
                    Some(n) => sink(&n.to_string()),
                    None => sink("-"),
                },
                RateChar::Header(name) => sink(
                    request_data
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim())
                        .unwrap_or("-"),
                ),
                RateChar::Cookie(name) => sink(
                    request_data
                        .headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                        .flat_map(|(_, v)| v.split(';'))
                        .find_map(|pair| {
                            let (n, v) = pair.trim().split_once('=')?;
                            (n == name.as_str()).then(|| v.trim())
                        })
                        .unwrap_or("-"),
                ),
                RateChar::Query(name) => sink(
                    request_data
                        .query
                        .split('&')
                        .find_map(|pair| {
                            let (n, v) = pair.split_once('=')?;
                            (n == name.as_str()).then_some(v)
                        })
                        .unwrap_or("-"),
                ),
            }
        }
    }
}

/// Fixed-size key of one rate limit counter (see
/// [`CompiledRateRule::counter_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::waf) struct RateKey(pub(in crate::waf) u128);

/// Two independently keyed 64-bit hashes make up a [`RateKey`]. The keys are
/// drawn once per process, so a client cannot compute two requests that land
/// on the same counter, and 128 bits put an accidental collision (one client
/// inheriting another's count or ban) out of reach at any table size.
static RATE_KEY_HASHERS: LazyLock<
    [std::collections::hash_map::RandomState; 2],
> = LazyLock::new(Default::default);

struct RateKeyDigest {
    high: std::collections::hash_map::DefaultHasher,
    low: std::collections::hash_map::DefaultHasher,
}

impl RateKeyDigest {
    fn new() -> Self {
        use std::hash::BuildHasher;
        let [high, low] = &*RATE_KEY_HASHERS;
        Self {
            high: high.build_hasher(),
            low: low.build_hasher(),
        }
    }

    /// `str` hashes as its bytes plus a terminator, so the parts stay
    /// delimited: ("ab", "c") and ("a", "bc") give different keys.
    fn push(&mut self, part: &str) {
        use std::hash::Hash;
        part.hash(&mut self.high);
        part.hash(&mut self.low);
    }

    fn finish(self) -> RateKey {
        use std::hash::Hasher;
        RateKey(
            (u128::from(self.high.finish()) << 64)
                | u128::from(self.low.finish()),
        )
    }
}
