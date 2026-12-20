//! Shared, bounded evidence for bot classification and adaptive CC.
use super::*;
use pingwaf_agent::cache::{
    adaptive::{Evidence, InFlight, Meter, labels},
    url_cc::{Cause, Origin, Policies, Route},
};
use std::sync::Mutex;

pub(super) const TRACK: &str = "pingwaf.cc.origin";
pub(crate) const SKIP_CC: &str = "pingwaf.cc.skip";

pub(super) struct Exception {
    source: IpNet,
    method: String,
    path: String,
    skip_cc: bool,
}

impl Exception {
    pub(super) fn compile(cfg: Option<&CacheBotProtection>) -> Vec<Self> {
        cfg.into_iter()
            .flat_map(|c| &c.automation_exceptions)
            .take(64)
            .filter_map(|row| {
                let source = canonical_net(row.cidr.parse().ok()?);
                (source.prefix_len() != 0 && !row.path.is_empty()).then(|| {
                    Self {
                        source,
                        method: row.method.clone(),
                        path: row.path.clone(),
                        skip_cc: row.skip_cc,
                    }
                })
            })
            .collect()
    }

    pub(super) fn matches(
        &self,
        ip: Option<IpAddr>,
        req: &RequestData,
    ) -> bool {
        self.method == req.method
            && self.path == req.path
            && ip.is_some_and(|ip| self.source.contains(&ip.to_canonical()))
    }
    pub(super) fn skips_cc(&self) -> bool {
        self.skip_cc
    }
}

pub(super) struct Adaptive {
    meter: Option<Arc<Meter>>,
    urls: Option<Arc<Policies>>,
    config: pingwaf_agent::cache::ChallengeConfig,
}

pub(super) struct Scope<'a> {
    site: &'a Adaptive,
    pub(super) route: Option<&'a Route>,
}

pub(super) struct Decision {
    pub challenge: bool,
    pub cause: Cause,
    pub observe: bool,
    pub retry_after: u64,
    pub rule_id: String,
    pub name: String,
    pub detail: String,
}

impl Adaptive {
    pub(super) fn build(site: &CacheSiteRules) -> Option<Self> {
        let config = site.challenge_config.as_ref().filter(|c| {
            c.enabled && (c.adaptive_cc.is_some() || c.url_cc.is_some())
        })?;
        let agent = PingWafAgent::instance()?;
        let cache = &agent.rule_cache;
        Some(Self {
            meter: config
                .adaptive_cc
                .map(|_| cache.adaptive_meter(&site.site_id)),
            urls: config
                .url_cc
                .as_ref()
                .map(|policy| cache.url_policies(&site.site_id, policy)),
            config: config.clone(),
        })
    }
    // Do the lookup before collecting any visitor signals. A site that
    // protects only /orders incurs no per-IP accounting on unrelated URLs.
    pub(super) fn select(&self, req: &RequestData) -> Option<Scope<'_>> {
        if pingwaf_challenge::js_challenge::is_exempt_path(
            &self.config.exempt_paths,
            &req.path,
        ) {
            return None;
        }
        let route = self
            .urls
            .as_ref()
            .and_then(|p| p.find(&req.method, &req.path));
        (self.meter.is_some() || route.is_some())
            .then_some(Scope { site: self, route })
    }
}

#[derive(Default)]
struct Tracked {
    route: Option<Origin>,
    site: Option<InFlight>,
}

pub(super) fn source_key(site_id: &str, ip: IpAddr) -> u64 {
    HASH.hash_one((site_id, ip.to_canonical()))
}

impl Scope<'_> {
    pub(super) fn assess(
        &self,
        req: &RequestData,
        signals: &Signals,
        ctx: &mut Ctx,
        observe: bool,
    ) -> [Option<Decision>; 2] {
        let evidence = Evidence {
            source: signals.has_source.then_some(signals.key),
            route: signals.route,
            query: (!req.query.is_empty()).then(|| HASH.hash_one(&req.query)),
            repeated: signals.repeats >= 12 || signals.hits >= 50,
        };
        let mut tracked = Tracked::default();
        let mut decisions = [None, None];
        if let Some(route) = self.route {
            let admission = route.admit(
                evidence,
                signals.html,
                signals.read,
                signals.cleared,
                observe,
            );
            if let Some(hit) = admission.decision {
                decisions[0] = Some(Decision {
                    challenge: hit.challenge,
                    cause: hit.cause,
                    observe: hit.observe,
                    retry_after: hit.retry_after,
                    rule_id: route.event_id.clone(),
                    name: format!("URL CC · {}", route.rule.name),
                    detail: format!(
                        "{}; {} {} {}; signals={}",
                        hit.cause.label(),
                        route.rule.method,
                        route.rule.match_type,
                        route.rule.path,
                        labels(route.meter.flags()).join(",")
                    ),
                });
                // Only requests admitted by URL limits reach site metrics.
                // An observed decision must never suppress site enforcement.
                if !hit.observe {
                    return decisions;
                }
            }
            tracked.route = admission.guard;
        }
        if let (Some(meter), Some(cfg)) =
            (&self.site.meter, self.site.config.adaptive_cc)
        {
            let level = meter.record(cfg, evidence);
            let overloaded_route =
                level >= 3 && !signals.has_session && meter.hot(signals.route);
            let challenge =
                signals.html && (evidence.repeated || overloaded_route);
            let throttle = signals.hits >= 100
                || signals.repeats >= if level >= 3 { 12 } else { 30 }
                || (overloaded_route
                    && signals.read
                    && !challenge
                    && meter.shed_read());
            if level >= 2 && !signals.cleared && (challenge || throttle) {
                decisions[1] = Some(Decision {
                    challenge,
                    cause: Cause::Adaptive,
                    observe,
                    retry_after: 5,
                    rule_id: "adaptive_cc".into(),
                    name: "Adaptive CC".into(),
                    detail: format!(
                        "adaptive CC level {level}; signals={}",
                        labels(meter.flags()).join(",")
                    ),
                });
                if !observe {
                    meter.mitigated();
                    return decisions;
                }
                meter.observed();
            }
            tracked.site = Some(meter.track(signals.key, cfg.latency_ms));
        }
        if tracked.route.is_some() || tracked.site.is_some() {
            ctx.features
                .get_or_insert_with(Default::default)
                .plugin_state
                .get_or_insert_with(Default::default)
                .insert(TRACK, Box::new(tracked));
        }
        decisions
    }
}

pub(super) fn record_cached(ctx: &mut Ctx, status: u16) {
    if let Some(tracked) = ctx
        .features
        .as_mut()
        .and_then(|f| f.plugin_state.as_mut())
        .and_then(|states| states.remove(TRACK))
        .and_then(|item| item.downcast::<Tracked>().ok())
        && let Some(mut guard) = tracked.route
    {
        guard.served(status);
    }
}

pub(super) fn record_origin(ctx: &mut Ctx, status: u16) {
    let Some(guards) = ctx
        .features
        .as_mut()
        .and_then(|f| f.plugin_state.as_mut())
        .and_then(|states| states.remove(TRACK))
        .and_then(|item| item.downcast::<Tracked>().ok())
    else {
        return;
    };
    let latency = ctx.timing.upstream_processing.map(|v| v.max(0) as u64);
    if let Some(route) = guards.route {
        route.response(status, latency);
    }
    if let Some(site) = guards.site {
        site.response(status, latency);
    }
}

/// A background/API request must not receive a browser verification page.
pub(super) fn rate_response(
    document: bool,
    request_id: &str,
    retry_after: u64,
) -> HttpResponse {
    if document {
        return rate_limit_page(request_id, "Too many requests", retry_after);
    }
    crate::challenge::json_limit(request_id, retry_after, "rate_limited")
}

#[derive(Default)]
pub(super) struct Signals {
    pub llm_gateway: bool,
    pub key: u64,
    pub has_source: bool,
    pub hits: u32,
    pub route: u64,
    pub read: bool,
    pub repeats: u32,
    pub html: bool,
    pub cleared: bool,
    pub has_session: bool,
    pub tls: Option<[u8; 32]>,
}

#[derive(Default, Clone, Copy)]
struct Visitor {
    key: u64,
    since: u64,
    last: u64,
    hits: u32,
    path: u64,
    repeats: u32,
}

// Four ways per set, 65536 slots across the entire process, no growing
// hash map, no full-table sweep. A collision can evict evidence but can
// never add another visitor's count to a decision.
static VISITORS: LazyLock<Box<[Mutex<[Visitor; 4]>]>> =
    LazyLock::new(|| (0..16_384).map(|_| Mutex::default()).collect());
static HASH: LazyLock<ahash::RandomState> =
    LazyLock::new(ahash::RandomState::new);

fn hit(slots: &mut [Visitor; 4], key: u64, path: u64, now: u64) -> Visitor {
    let idx = slots
        .iter()
        .position(|v| v.key == key)
        .or_else(|| {
            slots
                .iter()
                .position(|v| v.hits == 0 || now.saturating_sub(v.since) >= 10)
        })
        .unwrap_or_else(|| (0..4).min_by_key(|i| slots[*i].last).unwrap_or(0));
    let v = &mut slots[idx];
    if v.key != key || now.saturating_sub(v.since) >= 10 {
        *v = Visitor {
            key,
            since: now,
            ..Default::default()
        };
    }
    v.hits = v.hits.saturating_add(1);
    v.last = now;
    if v.path != path {
        v.repeats = 0;
        v.path = path;
    }
    v.repeats = v.repeats.saturating_add(1);
    *v
}

impl Signals {
    pub(super) fn collect(
        site: &SiteContext,
        site_id: &str,
        req: &RequestData,
        ip: Option<IpAddr>,
        ctx: &Ctx,
        scope: Option<&Scope<'_>>,
        bot: Option<&BotPolicy>,
    ) -> Self {
        let mut s = Self {
            llm_gateway: req.llm_route.is_some(),
            ..Self::default()
        };
        let methods = bot.map(|b| &b.methods);
        if methods.is_some_and(|m| m.tls_fingerprint)
            && !site.proxy_trust.enabled
        {
            s.tls = ctx.conn.tls_client_hello;
        }
        let count_visits = scope.is_some_and(|c| c.site.meter.is_some())
            || methods.is_some_and(|m| m.behavioral_analysis);
        if scope.is_some() || count_visits {
            s.route = HASH.hash_one((&req.method, &req.path));
            s.read = matches!(req.method.as_str(), "GET" | "HEAD");
            if let Some(ip) = ip {
                s.key = source_key(site_id, ip);
                s.has_source = true;
                if count_visits {
                    let mut group = VISITORS[s.key as usize % VISITORS.len()]
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let v = hit(&mut group, s.key, s.route, unix_now());
                    s.hits = v.hits;
                    s.repeats = v.repeats;
                }
            }
        }
        if scope.is_some()
            || methods.is_some_and(|m| m.js_detection)
            || bot.is_some_and(|b| b.action == BotAction::Challenge)
        {
            s.cleared =
                clearance_valid(clearance_cookie(&req.headers), &req.host);
            s.html = is_document(req);
        }
        s.has_session = req.headers.iter().any(|(name, value)| {
            (name.eq_ignore_ascii_case("cookie")
                || name.eq_ignore_ascii_case("authorization"))
                && !value.is_empty()
        });
        s
    }
    pub(super) fn automated(&self) -> bool {
        self.hits >= 150
            || (self.repeats >= 60 && !self.has_session)
            || self.repeats >= 100
    }
}

pub(super) fn is_document(req: &RequestData) -> bool {
    req.llm_route.is_none()
        && crate::challenge::is_document(
            &req.method,
            req.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn automation_requires_exact_ip_path_and_method() {
        let node = Exception {
            source: "192.0.2.0/24".parse().unwrap(),
            path: "/report".into(),
            method: "POST".into(),
            skip_cc: true,
        };
        let mut req = RequestData::new("POST", "/report");
        let ip = Some("::ffff:192.0.2.7".parse().unwrap());
        assert!(node.matches(ip, &req));
        assert!(!node.matches(Some("198.51.100.2".parse().unwrap()), &req));
        req.path.push_str("/next");
        assert!(!node.matches(ip, &req));
        req.path = "/report".into();
        req.method = "GET".into();
        assert!(!node.matches(ip, &req));
    }

    #[test]
    fn visitor_window_expires_and_collisions_never_share_counts() {
        let mut group = [Visitor::default(); 4];
        for n in 1..=70 {
            assert_eq!(hit(&mut group, 1, 4, 100).repeats, n);
        }
        assert_eq!(hit(&mut group, 1, 3, 101).repeats, 1);
        assert_eq!(hit(&mut group, 1, 3, 110).hits, 1);
        for key in 2..5000 {
            assert_eq!(hit(&mut group, key, 3, 110).hits, 1);
        }
    }
    #[test]
    fn rate_response_preserves_api_contract() {
        let response = rate_response(false, "qa-1", 7);
        assert_eq!(response.status, http::StatusCode::TOO_MANY_REQUESTS);
        let body: serde_json::Value =
            serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["request_id"], "qa-1");
        assert_eq!(body["retry_after"], 7);
        let headers = response.headers.unwrap();
        assert!(
            headers
                .iter()
                .any(|(name, val)| name == http::header::RETRY_AFTER
                    && val == "7")
        );
        assert!(
            headers
                .iter()
                .any(|(name, val)| name == http::header::CONTENT_TYPE
                    && val == "application/json")
        );
    }

    #[test]
    fn js_probe_excludes_writes_api_and_assets() {
        let mut req = RequestData::new("GET", "/");
        assert!(!is_document(&req));
        req.headers.push(("accept".into(), "text/html, */*".into()));
        assert!(is_document(&req));
        req.method = "POST".into();
        assert!(!is_document(&req));
        req.method = "GET".into();
        req.headers.push(("sec-fetch-dest".into(), "script".into()));
        assert!(!is_document(&req));
    }
}
