//! Independent browser, verified crawler and AI crawler policies.

use super::*;

/// What bot protection does with a non-browser user agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BotAction {
    Log,
    Challenge,
    Block,
}

/// Bot protection compiled from the site bundle: verified-bot user agent
/// substrings normalised for case-insensitive matching, trusted crawler IP
/// ranges, and the action for everything that does not look like a browser.
pub(super) struct BotPolicy {
    pub(super) whitelist: Vec<String>,
    pub(super) methods: pingwaf_agent::cache::BotMethods,
    pub(super) blocked_tls: HashSet<[u8; 32]>,
    pub(super) action: BotAction,
    /// Client IPs inside any of these ranges count as verified bots without
    /// further inspection. The control plane expands the configured IP group
    /// and only fills this when IP verification is enabled.
    pub(super) verified_ranges: Vec<IpNet>,
    /// When set, user agents claiming a well-known crawler family are only
    /// trusted after a DNS reverse + forward confirmation of the client IP.
    pub(super) dns_verification: bool,
}

/// Outcome of classifying one request's user agent.
pub(super) enum BotDecision {
    /// Verified bot or real browser: continue.
    Pass,
    /// Stop the request with the challenge or block page.
    Deny(Denial),
    /// Record a security event but let the request through.
    LogOnly(Denial),
}

impl BotPolicy {
    /// `None` for the `allow` action: nothing is enforced or recorded, so
    /// there is no policy to run.
    pub(super) fn build(cfg: &CacheBotProtection) -> Option<Self> {
        let action = match cfg.action {
            CacheWafAction::Allow => return None,
            CacheWafAction::Log => BotAction::Log,
            CacheWafAction::Challenge | CacheWafAction::JsChallenge => {
                BotAction::Challenge
            },
            _ => BotAction::Block,
        };
        Some(Self {
            methods: cfg.methods.clone(),
            blocked_tls: cfg
                .blocked_tls_fingerprints
                .iter()
                .filter_map(|hex| {
                    let mut bytes = [0; 32];
                    hex::decode_to_slice(hex, &mut bytes).ok().map(|_| bytes)
                })
                .collect(),
            whitelist: cfg
                .known_bots_whitelist
                .iter()
                .map(|ua| ua.trim().to_lowercase())
                .filter(|ua| !ua.is_empty())
                .collect(),
            action,
            verified_ranges: cfg
                .verified_bot_ranges
                .iter()
                .filter_map(|range| {
                    let raw = range.trim();
                    // A range written in the IPv4-mapped form is the IPv4
                    // network it stands for; the peer is compared in
                    // canonical form below.
                    raw.parse::<IpNet>()
                        .map(canonical_net)
                        .or_else(|_| {
                            raw.parse::<IpAddr>()
                                .map(|ip| IpNet::from(ip.to_canonical()))
                        })
                        .ok()
                })
                .collect(),
            dns_verification: cfg.dns_verification_enabled,
        })
    }

    pub(super) fn denial(&self, detail: String) -> Denial {
        Denial {
            rule_id: "bot_protection".to_string(),
            rule_name: "Bot protection".to_string(),
            detail,
            challenge: self.action == BotAction::Challenge,
            basic_auth: false,
        }
    }

    fn decide(&self, denial: Denial) -> BotDecision {
        match self.action {
            BotAction::Log => BotDecision::LogOnly(denial),
            _ => BotDecision::Deny(denial),
        }
    }

    /// Classifies one request. Verified bots pass first — by trusted IP
    /// range, then by DNS-confirmed crawler family — followed by
    /// user-agent whitelisted bots and real browsers; everything else
    /// receives the configured action. User-agent matching is ASCII
    /// case-insensitive without lowercasing, so the common pass-through
    /// path allocates nothing.
    #[cfg(test)]
    pub(super) async fn evaluate(
        &self,
        client_ip: Option<IpAddr>,
        user_agent: &str,
    ) -> BotDecision {
        self.classify(client_ip, user_agent, &traffic::Signals::default())
            .await
    }

    pub(super) async fn classify(
        &self,
        client_ip: Option<IpAddr>,
        user_agent: &str,
        signals: &traffic::Signals,
    ) -> BotDecision {
        if let Some(ip) = client_ip
            // The ranges are stored canonical (`canonical_net`), so a mapped
            // peer has to be collapsed to its IPv4 form before the check.
            && self
                .verified_ranges
                .iter()
                .any(|range| range.contains(&ip.to_canonical()))
        {
            return BotDecision::Pass;
        }
        // A claim of a well-known crawler family is only trusted when the
        // client IP proves it; a resolver outage degrades to the
        // user-agent-only verdict instead of blocking on it.
        if self.dns_verification
            && let Some(ip) = client_ip
            && let Some((token, _)) = known_bot_family(user_agent)
        {
            match bot_dns_verifier().verify(ip, token).await {
                DnsVerdict::Confirmed => return BotDecision::Pass,
                DnsVerdict::Refuted => {
                    return self.decide(self.denial(format!(
                        "user agent claims to be a '{token}' crawler but {ip} does not resolve to its network"
                    )));
                },
                DnsVerdict::Unknown => {},
            }
        }
        if self
            .whitelist
            .iter()
            .any(|bot| contains_ignore_case(user_agent, bot))
        {
            return BotDecision::Pass;
        }
        let browser = is_browser_ua(user_agent);
        if self.methods.tls_fingerprint
            && let Some(digest) = signals.tls
        {
            // Generic OpenSSL DEFAULT offered by a client claiming to be a
            // modern browser is inconsistent. A generic library fingerprint
            // alone is not evidence against a machine-to-machine client.
            const OPENSSL_DEFAULT: [u8; 32] = [
                0x97, 0x7b, 0x16, 0x1d, 0xa4, 0x6b, 0xf8, 0x5d, 0x0c, 0xa4,
                0xd8, 0x9d, 0x7a, 0x0c, 0x3f, 0xb9, 0x05, 0x88, 0x9b, 0x33,
                0xa0, 0x5e, 0x30, 0x1e, 0xcd, 0x1a, 0x04, 0x4f, 0x25, 0x5a,
                0x59, 0x9c,
            ];
            if self.blocked_tls.contains(&digest)
                || (browser && digest == OPENSSL_DEFAULT)
            {
                let mut denial = self.denial(format!(
                    "TLS ClientHello cipher fingerprint {}",
                    hex::encode(digest)
                ));
                denial.rule_id = "bot_tls".into();
                return self.decide(denial);
            }
        }
        if self.methods.behavioral_analysis && signals.automated() {
            let mut denial = self.denial(format!(
                "{} requests, {} consecutive hits to one route in 10s",
                signals.hits, signals.repeats
            ));
            denial.rule_id = "bot_behavior".into();
            return self.decide(denial);
        }
        // An SDK need not look like a browser. Still enforce DNS spoofing,
        // configured TLS blocks and abusive behavior above.
        if signals.llm_gateway {
            return BotDecision::Pass;
        }
        if !self.methods.ua_analysis.unwrap_or(true) || browser {
            // Missing JS proof is a reason to ask for proof, never a
            // positive bot verdict. Do not turn API requests into HTML.
            if self.methods.js_detection && signals.html && !signals.cleared {
                let mut denial = self.denial(
                    "HTML navigation needs browser verification".into(),
                );
                denial.challenge = true;
                denial.rule_id = "bot_js".into();
                return self.decide(denial);
            }
            return BotDecision::Pass;
        }
        let detail = if user_agent.is_empty() {
            "the request carries no user agent".to_string()
        } else {
            format!(
                "user agent '{user_agent}' is neither a verified bot nor a browser"
            )
        };
        self.decide(self.denial(detail))
    }
}

/// What the site does with one AI crawler family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AiAction {
    Allow,
    Monitor,
    Block,
}

/// One AI crawler family the site distinguishes: the user-agent patterns the
/// control plane sent with the bundle, and the action to apply.
pub(super) struct AiBotRule {
    pub(super) id: String,
    pub(super) category: String,
    pub(super) patterns: Vec<String>,
    pub(super) action: AiAction,
}

impl AiBotRule {
    pub(super) fn matches(&self, user_agent: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| contains_ignore_case(user_agent, pattern))
    }

    pub(super) fn denial(&self) -> Denial {
        Denial {
            rule_id: "ai_bot".to_string(),
            rule_name: format!("AI crawler: {}", self.id),
            detail: format!(
                "AI crawler '{}' ({}) matched the site policy",
                self.id, self.category
            ),
            challenge: false,
            basic_auth: false,
        }
    }
}

/// Compiles the site's AI crawler policy. `enabled = false` (or no policy)
/// yields no rules, so the feature costs nothing when it is off.
pub(super) fn ai_bot_rules(ai: Option<&CacheAiCrawlConfig>) -> Vec<AiBotRule> {
    let Some(ai) = ai.filter(|cfg| cfg.enabled) else {
        return Vec::new();
    };
    ai.policies
        .iter()
        .filter_map(|policy| {
            let action = match policy.action.as_str() {
                "allow" => AiAction::Allow,
                "monitor" => AiAction::Monitor,
                "block" => AiAction::Block,
                _ => return None,
            };
            let patterns: Vec<String> = policy
                .ua_substrings
                .iter()
                .map(|pattern| pattern.trim().to_lowercase())
                .filter(|pattern| !pattern.is_empty())
                .collect();
            if patterns.is_empty() {
                return None;
            }
            Some(AiBotRule {
                id: policy.id.clone(),
                category: policy.category.clone(),
                patterns,
                action,
            })
        })
        .collect()
}

/// Loose fingerprint of a real browser user agent: browsers declare
/// `Mozilla/5.0` plus a concrete engine token, while scripting clients,
/// scanners and empty agents do not.
fn is_browser_ua(ua: &str) -> bool {
    contains_ignore_case(ua, "mozilla/5.0")
        && (contains_ignore_case(ua, "chrome/")
            || contains_ignore_case(ua, "safari/")
            || contains_ignore_case(ua, "firefox/")
            || contains_ignore_case(ua, "trident/")
            || contains_ignore_case(ua, "edg/")
            || contains_ignore_case(ua, "opr/")
            || contains_ignore_case(ua, "samsungbrowser/"))
}

/// ASCII case-insensitive `contains`: user agents are ASCII in practice, and
/// this spares the classification path a `to_lowercase` allocation per
/// request.
pub(crate) fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|window| {
            window
                .iter()
                .zip(needle)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
}
