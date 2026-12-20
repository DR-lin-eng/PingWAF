//! Shared IP sets and first-match IP / country / ASN policies.

use super::*;

/// Compiled IP/CIDR ranges shared by content, keyed by the normalised range
/// strings. Many sites (or rules within one site) repeat the same
/// range list — e.g. the same allowlist uploaded per site — and without this
/// cache each copy parsed its ranges and kept a private `IpRules`. The cache
/// collapses those into one parse and one allocation per distinct set.
///
/// Mirrors `PATH_EXCEPTION_CACHE`: entries are never invalidated individually;
/// when the map exceeds the cap it is cleared wholesale, and a stale hit costs
/// nothing because identical content always re-derives an identical
/// `IpRules`.
static IP_RULES_CACHE: LazyLock<DashMap<String, Arc<IpRules>>> =
    LazyLock::new(DashMap::new);

/// Returns the `IpRules` compiled from `ranges`, shared process-wide with
/// every identical range set. The key is the whitespace-trimmed, `\0`-joined
/// range list, so equal content always maps to one entry and distinct
/// content never collides into a wrong share. Callers must treat the result
/// as immutable.
pub(super) fn shared_ip_rules(ranges: &[String]) -> Arc<IpRules> {
    let key = ranges_cache_key(ranges);
    if let Some(cached) = IP_RULES_CACHE.get(&key) {
        return Arc::clone(&cached);
    }
    if IP_RULES_CACHE.len() > 1024 {
        IP_RULES_CACHE.clear();
    }
    Arc::clone(
        &IP_RULES_CACHE
            .entry(key)
            .or_insert_with(|| Arc::new(IpRules::new(ranges))),
    )
}

/// Cache key: whitespace-trimmed, sorted, `\0`-joined range list. Sorting makes
/// the key order-independent, so `["a","b"]` and `["b","a"]` share one entry.
fn ranges_cache_key(ranges: &[String]) -> String {
    let mut trimmed: Vec<&str> = ranges.iter().map(|r| r.trim()).collect();
    trimmed.sort_unstable();
    trimmed.join("\u{0}")
}

/// Like `shared_ip_rules`, but reuses an already-parsed `IpRules` so the caller
/// does not pay for a second parse (used after `IpRules::try_new` validated the
/// input).
fn shared_ip_rules_parsed(ranges: &[String], parsed: IpRules) -> Arc<IpRules> {
    let key = ranges_cache_key(ranges);
    if let Some(cached) = IP_RULES_CACHE.get(&key) {
        return Arc::clone(&cached);
    }
    if IP_RULES_CACHE.len() > 1024 {
        IP_RULES_CACHE.clear();
    }
    Arc::clone(
        &IP_RULES_CACHE
            .entry(key)
            .or_insert_with(|| Arc::new(parsed)),
    )
}

/// Embedded GeoIP database backing country/ASN facts: it feeds geo
/// restrictions, the `ip.src.country` rule variable and the country reported
/// with access logs.
pub(super) static GEO_DB: LazyLock<Arc<GeoipDb>> =
    LazyLock::new(GeoipDb::new_embedded);

/// Country code (ISO 3166-1 alpha-2) of `ip`, when the database knows it.
pub(crate) fn lookup_country(ip: &str) -> Option<String> {
    ip.parse().ok().and_then(lookup_country_addr)
}

/// Same as [`lookup_country`] for an already parsed address, so the request
/// hot path parses the client ip once for every consumer.
pub(crate) fn lookup_country_addr(addr: IpAddr) -> Option<String> {
    if let Some(country) =
        PingWafAgent::instance().and_then(|a| a.rule_cache.assets.country(addr))
    {
        return Some(country);
    }
    GEO_DB
        .lookup_country_code(addr)
        .map(|code| code.as_ref().to_string())
}

pub(super) fn lookup_asn_addr(addr: IpAddr) -> Option<u32> {
    PingWafAgent::instance()
        .and_then(|a| a.rule_cache.assets.asn(addr))
        .or_else(|| GEO_DB.lookup_asn(addr))
}

/// Parses a configured ASN, which operators write either bare or with an `AS`
/// prefix (`13335`, `AS13335`).
fn parse_asn(value: &str) -> Option<u32> {
    let trimmed = value.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    digits.parse::<u32>().ok()
}

/// What an IP access rule does when the client IP matches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpRuleAction {
    Allow,
    Challenge,
    Block,
    /// The matching client must pass the site's basic auth gate.
    BasicAuth,
}

/// One IP access rule with its ranges parsed once.
struct IpRule {
    id: String,
    name: String,
    action: IpRuleAction,
    /// Shared with every identical range set in the process
    /// (see [`shared_ip_rules`]).
    ranges: Arc<IpRules>,
    /// Empty scope = the whole site.
    path: Option<PathFilter>,
}

/// Geo restrictions with the country and ASN lists normalised once.
struct GeoRule {
    enabled: bool,
    blocked_countries: HashSet<String>,
    allowed_countries: HashSet<String>,
    blocked_asns: HashSet<u32>,
    block_unknown: bool,
    challenge: bool,
    /// The policy answers with a basic auth prompt instead of a block page.
    basic_auth: bool,
    /// Empty scope = the whole site.
    path: Option<PathFilter>,
}

/// Why a request was denied, and by which rule.
pub(super) struct Denial {
    pub(super) rule_id: String,
    pub(super) rule_name: String,
    pub(super) detail: String,
    pub(super) challenge: bool,
    /// The request must pass the site's basic auth gate to proceed.
    pub(super) basic_auth: bool,
}

/// What the access restrictions decided for one request.
pub(super) enum PolicyOutcome {
    /// No rule matched; the request continues.
    NoMatch,
    /// An explicit `allow` rule matched: the client is trusted, so the
    /// site-wide basic auth gate is skipped along with the rules below it.
    Allowed,
    /// A rule stopped the request.
    Denied(Denial),
}

impl PolicyOutcome {
    /// The denial, when the request was stopped.
    pub(super) fn denial(&self) -> Option<&Denial> {
        match self {
            Self::Denied(denial) => Some(denial),
            _ => None,
        }
    }
}

/// Access restrictions of one site: IP rules plus the geo policy.
///
/// IP rules are evaluated first-match-wins in the order the control plane sent
/// them (priority ascending), so an `Allow` rule placed above a catch-all
/// `Block` yields a whitelist and sits below a blacklist. An explicit `Allow`
/// match short-circuits every rule below it — and the site-wide basic auth
/// gate with them; when nothing matches, the request continues.
#[derive(Default)]
pub(super) struct AccessPolicy {
    ip_rules: Vec<IpRule>,
    geo: Option<GeoRule>,
}

impl AccessPolicy {
    pub(super) fn build(site_rules: &CacheSiteRules) -> Self {
        let ip_rules = site_rules
            .ip_access_rules
            .iter()
            .filter(|rule| rule.enabled && !rule.ip_ranges.is_empty())
            .filter_map(|rule| {
                let action = match rule.action {
                    CacheIpAccessAction::Allow => IpRuleAction::Allow,
                    CacheIpAccessAction::Challenge
                    | CacheIpAccessAction::JsChallenge => {
                        IpRuleAction::Challenge
                    },
                    CacheIpAccessAction::Block => IpRuleAction::Block,
                    CacheIpAccessAction::BasicAuth => IpRuleAction::BasicAuth,
                };
                let path = match PathFilter::compile(&rule.path, &rule.match_type)
                {
                    Ok(filter) => filter,
                    Err(err) => {
                        // A broken scope must not widen an allow rule; a denial
                        // keeps enforcing site-wide (fail-closed).
                        warn!(
                            rule = %rule.name,
                            path = %rule.path,
                            error = %err,
                            "ip access rule path failed to compile; using a safe default"
                        );
                        if action == IpRuleAction::Allow {
                            return None;
                        }
                        None
                    },
                };
                // Malformed entries (`10.0.0.0/33`, `/abc`, …) are dropped
                // silently by `IpRules::new`, which made a block rule
                // degrade without a trace; the control plane now rejects
                // them at write time, so landing here means legacy or
                // out-of-band data — warn with the offending values and
                // keep enforcing the valid remainder.
                let ranges = match IpRules::try_new(&rule.ip_ranges) {
                    Ok(parsed) => shared_ip_rules_parsed(&rule.ip_ranges, parsed),
                    Err(err) => {
                        warn!(
                            site_id = %site_rules.site_id,
                            rule_id = %rule.id,
                            rule_name = %rule.name,
                            error = %err,
                            "ip access rule contains invalid IP ranges; \
                             they are ignored"
                        );
                        let valid: Vec<String> = rule
                            .ip_ranges
                            .iter()
                            .filter(|r| {
                                let r = r.trim();
                                r.parse::<IpNet>().is_ok()
                                    || r.parse::<IpAddr>().is_ok()
                            })
                            .cloned()
                            .collect();
                        shared_ip_rules(&valid)
                    },
                };
                Some(IpRule {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                    action,
                    ranges,
                    path,
                })
            })
            .collect();
        Self {
            ip_rules,
            geo: site_rules.geo_config.as_ref().map(GeoRule::build),
        }
    }

    /// Decides whether `ip` — and the country it resolves to — may proceed.
    /// `addr` is the same address already parsed by the caller; IP rules are
    /// skipped when it could not be parsed.
    pub(super) fn evaluate(
        &self,
        ip: &str,
        addr: Option<IpAddr>,
        country: Option<&str>,
        path: &str,
    ) -> PolicyOutcome {
        if let Some(addr) = addr {
            for rule in &self.ip_rules {
                if !rule.path.as_ref().is_none_or(|scope| scope.matches(path)) {
                    continue;
                }
                if !rule.ranges.is_match_addr(&addr) {
                    continue;
                }
                return match rule.action {
                    IpRuleAction::Allow => PolicyOutcome::Allowed,
                    IpRuleAction::Block => PolicyOutcome::Denied(Denial {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        // The reason reaches the visitor's block page, so it
                        // names the rule (what the site operator recognises);
                        // the opaque id stays in the event/log record only.
                        detail: format!(
                            "client ip {ip} matched block rule '{}'",
                            rule.name
                        ),
                        challenge: false,
                        basic_auth: false,
                    }),
                    IpRuleAction::Challenge => PolicyOutcome::Denied(Denial {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        detail: format!(
                            "client ip {ip} matched challenge rule '{}'",
                            rule.name
                        ),
                        challenge: true,
                        basic_auth: false,
                    }),
                    IpRuleAction::BasicAuth => PolicyOutcome::Denied(Denial {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        detail: format!(
                            "client ip {ip} matched basic auth rule '{}'",
                            rule.name
                        ),
                        challenge: false,
                        basic_auth: true,
                    }),
                };
            }
        }

        let Some(geo) = self.geo.as_ref().filter(|geo| geo.enabled) else {
            return PolicyOutcome::NoMatch;
        };
        // A path scope limits the whole geo policy, not individual countries.
        if !geo.path.as_ref().is_none_or(|scope| scope.matches(path)) {
            return PolicyOutcome::NoMatch;
        }
        let asn_denied = !geo.blocked_asns.is_empty()
            && addr.is_some_and(|addr| {
                lookup_asn_addr(addr)
                    .is_some_and(|asn| geo.blocked_asns.contains(&asn))
            });
        let country_denied = match country {
            Some(code) => {
                geo.blocked_countries.contains(code)
                    || (!geo.allowed_countries.is_empty()
                        && !geo.allowed_countries.contains(code))
            },
            None => geo.block_unknown,
        };
        if !asn_denied && !country_denied {
            return PolicyOutcome::NoMatch;
        }
        PolicyOutcome::Denied(Denial {
            rule_id: "geo_restriction".to_string(),
            rule_name: "Geo restriction".to_string(),
            detail: match (country, asn_denied) {
                (Some(code), true) => {
                    format!("country {code} and its network are restricted")
                },
                (Some(code), false) => {
                    format!("country {code} is restricted for this site")
                },
                (None, true) => "the client network is restricted".to_string(),
                (None, false) => {
                    "the country of the client could not be determined"
                        .to_string()
                },
            },
            challenge: geo.challenge,
            basic_auth: geo.basic_auth,
        })
    }
}

impl GeoRule {
    pub(super) fn build(cfg: &CacheGeoConfig) -> Self {
        let country_set = |list: &[String]| -> HashSet<String> {
            list.iter()
                .map(|code| code.trim().to_uppercase())
                .filter(|code| !code.is_empty())
                .collect()
        };
        Self {
            enabled: cfg.enabled,
            blocked_countries: country_set(&cfg.blocked_countries),
            allowed_countries: country_set(&cfg.allowed_countries),
            blocked_asns: cfg
                .blocked_asns
                .iter()
                .filter_map(|asn| parse_asn(asn))
                .collect(),
            block_unknown: cfg.block_unknown,
            challenge: matches!(
                cfg.action,
                CacheWafAction::Challenge | CacheWafAction::JsChallenge
            ),
            basic_auth: matches!(cfg.action, CacheWafAction::BasicAuth),
            path: match PathFilter::compile(&cfg.path, &cfg.match_type) {
                Ok(filter) => filter,
                Err(err) => {
                    // Geo denials stay site-wide on a broken scope.
                    warn!(
                        path = %cfg.path,
                        error = %err,
                        "geo restriction path failed to compile; enforcing site-wide"
                    );
                    None
                },
            },
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Bot protection (user-agent classification)
// ─────────────────────────────────────────────────────────────

/// An IPv4-mapped prefix is the IPv4 network it stands for.
///
/// `::ffff:192.168.1.0/120` is `192.168.1.0/24`. The client address is
/// canonicalised before it is compared (a dual-stack listener reports an IPv4
/// client as `::ffff:a.b.c.d`), and an [`IpNet`] never contains an address of
/// the other family, so a configured range written in the mapped form has to
/// be stored as the IPv4 network or it matches nothing. A prefix shorter than
/// 96 also holds addresses that are not mapped, and stays IPv6. An IPv4
/// network is returned as it was written.
///
/// Keep this in sync with the other copies of `canonical_net` in the tree;
/// the `< 96` guard is load-bearing (a shorter prefix also covers non-mapped
/// addresses).
pub(super) fn canonical_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else {
        return net;
    };
    if v6.prefix_len() < 96 {
        return net;
    }
    let Some(addr) = v6.network().to_ipv4_mapped() else {
        return net;
    };
    // 96..=128 minus 96 is 0..=32, which an IPv4 prefix accepts.
    IpNet::V4(
        ipnet::Ipv4Net::new(addr, v6.prefix_len() - 96)
            .expect("mapped prefix is 0..=32"),
    )
}
