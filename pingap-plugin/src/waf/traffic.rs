//! Shared, bounded evidence for bot classification and adaptive CC.
use super::*;
use pingwaf_agent::cache::{
    ChallengeConfig,
    adaptive::{InFlight, Meter},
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
    meter: Arc<Meter>,
    config: ChallengeConfig,
}

impl Adaptive {
    pub(super) fn build(site: &CacheSiteRules) -> Option<Self> {
        let config = site
            .challenge_config
            .as_ref()
            .filter(|c| c.enabled && c.adaptive_cc.is_some())?;
        let meter = PingWafAgent::instance()?
            .rule_cache
            .adaptive_meter(&site.site_id);
        Some(Self {
            meter,
            config: config.clone(),
        })
    }
    pub(super) fn applies(&self, path: &str) -> bool {
        !pingwaf_challenge::js_challenge::is_exempt_path(
            &self.config.exempt_paths,
            path,
        )
    }

    pub(super) fn assess(
        &self,
        signals: &Signals,
        ctx: &mut Ctx,
        observe: bool,
    ) -> Option<Mitigation> {
        let cfg = self.config.adaptive_cc?;
        let repeated = signals.repeats >= 12 || signals.hits >= 50;
        let level =
            self.meter.record(cfg, signals.key, signals.route, repeated);
        let overloaded_route =
            level >= 3 && !signals.has_session && self.meter.hot(signals.route);
        // API writes can never solve an HTML challenge. Leave occasional
        // requests alone, shed repeated requests with a short Retry-After.
        let mitigation = if level >= 2
            && signals.html
            && !signals.cleared
            && (repeated || overloaded_route)
        {
            Some(Mitigation::Challenge)
        } else if level >= 2
            && !signals.cleared
            && (signals.hits >= 100
                || signals.repeats >= if level >= 3 { 12 } else { 30 }
                || (overloaded_route && signals.read && self.meter.shed_read()))
        {
            Some(Mitigation::Throttle)
        } else {
            None
        };
        if mitigation.is_none() || observe {
            ctx.features
                .get_or_insert_with(Default::default)
                .plugin_state
                .get_or_insert_with(Default::default)
                .insert(TRACK, Box::new(self.meter.track(signals.key)));
        } else {
            self.meter.mitigated();
        }
        mitigation
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mitigation {
    Challenge,
    Throttle,
}

pub(super) fn record_origin(ctx: &mut Ctx, status: u16) {
    let Some(guard) = ctx
        .features
        .as_mut()
        .and_then(|f| f.plugin_state.as_mut())
        .and_then(|states| states.remove(TRACK))
        .and_then(|guard| guard.downcast::<InFlight>().ok())
    else {
        return;
    };
    guard.response(
        status,
        ctx.timing.upstream_processing.map(|v| v.max(0) as u64),
    );
}

#[derive(Default)]
pub(super) struct Signals {
    pub key: u64,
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
    ) -> Self {
        let mut s = Self::default();
        let methods = site.bot.as_ref().map(|b| &b.methods);
        if methods.is_some_and(|m| m.tls_fingerprint)
            && !site.proxy_trust.enabled
        {
            s.tls = ctx.conn.tls_client_hello;
        }
        if (site.adaptive.is_some()
            || methods.is_some_and(|m| m.behavioral_analysis))
            && let Some(ip) = ip
        {
            s.key = HASH.hash_one((site_id, ip.to_canonical()));
            let path = HASH.hash_one((&req.method, &req.path));
            s.route = path;
            s.read = matches!(req.method.as_str(), "GET" | "HEAD");
            let mut group = VISITORS[s.key as usize % VISITORS.len()]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let v = hit(&mut group, s.key, path, unix_now());
            s.hits = v.hits;
            s.repeats = v.repeats;
        }
        if site.adaptive.is_some()
            || methods.is_some_and(|m| m.js_detection)
            || site
                .bot
                .as_ref()
                .is_some_and(|b| b.action == BotAction::Challenge)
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

fn is_document(req: &RequestData) -> bool {
    if req.method != "GET" {
        return false;
    }
    let mut html = false;
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("accept") {
            html |= contains_ignore_case(value, "text/html");
        } else if (name.eq_ignore_ascii_case("sec-fetch-dest")
            && !matches!(value.as_str(), "document" | "iframe"))
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("authorization")
        {
            return false;
        }
    }
    html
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
