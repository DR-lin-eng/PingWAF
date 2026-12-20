use super::*;

fn fingerprint_fixture() -> CacheRateLimitRule {
    serde_json::from_value(serde_json::json!({
        "id": "rl-fingerprint",
        "name": "Fingerprint test",
        "expression": "",
        "exception_expression": "",
        "characteristics": ["ip"],
        "characteristic_params": [],
        "period_seconds": 60,
        "threshold": 30,
        "action": "block",
        "mitigation_timeout_seconds": 300,
        "enabled": false,
        "priority": 100,
        "counting_mode": 1,
        "response_enabled": true,
        "response_status_codes": [403, 404]
    }))
    .unwrap()
}

fn response_fingerprint(rule: &CacheRateLimitRule) -> String {
    CompiledRateRule::build(rule, &HashMap::new())
        .unwrap()
        .response_config_fingerprint
        .unwrap()
}

#[test]
fn response_rate_fingerprint_configuration_changes() {
    let base = fingerprint_fixture();
    let original = response_fingerprint(&base);

    let mut changed = base.clone();
    changed.threshold += 1;
    assert_ne!(original, response_fingerprint(&changed));

    let mut changed = base.clone();
    changed.period_seconds += 1;
    assert_ne!(original, response_fingerprint(&changed));

    let mut changed = base.clone();
    changed.mitigation_timeout_seconds += 1;
    assert_ne!(original, response_fingerprint(&changed));

    let mut changed = base.clone();
    changed.response_status_codes.push(405);
    assert_ne!(original, response_fingerprint(&changed));

    let mut changed = base.clone();
    changed.action = CacheWafAction::Log;
    assert_ne!(original, response_fingerprint(&changed));

    let mut changed = base.clone();
    changed.expression = r#"http.request.uri.path eq "/test""#.to_string();
    assert_ne!(original, response_fingerprint(&changed));

    let mut changed = base.clone();
    changed.exception_expression =
        r#"http.request.uri.path eq "/excluded""#.to_string();
    assert_ne!(original, response_fingerprint(&changed));

    let mut changed = base.clone();
    changed.characteristics.push("path".to_string());
    assert_ne!(original, response_fingerprint(&changed));
}

#[test]
fn response_rate_fingerprint_ignores_cosmetic_changes() {
    let base = fingerprint_fixture();
    let original = response_fingerprint(&base);

    let mut changed = base.clone();
    changed.name = "Renamed rule".to_string();
    changed.priority += 1;

    assert_eq!(original, response_fingerprint(&changed));
}

#[test]
fn response_rate_fingerprint_normalises_statuses() {
    let base = fingerprint_fixture();
    let original = response_fingerprint(&base);

    let mut changed = base.clone();
    changed.response_status_codes = vec![404, 403, 404];

    assert_eq!(original, response_fingerprint(&changed));
}

#[test]
fn response_rate_fingerprint_request_mode_is_unchanged() {
    let mut rule = fingerprint_fixture();

    rule.counting_mode = 0;
    rule.enabled = true;
    rule.response_enabled = false;
    rule.response_status_codes.clear();

    let compiled = CompiledRateRule::build(&rule, &HashMap::new()).unwrap();

    assert!(compiled.response_config_fingerprint.is_none());
}

/// Above the GC threshold the expired-counter sweep runs at most once per
/// interval instead of on every request: an attacker rotating unique keys
/// must not turn each request into an O(N) walk over the whole map.
#[test]
fn rate_counter_gc_is_throttled_above_the_threshold() {
    let policy = RateLimitPolicy {
        rules: vec![CompiledRateRule {
            response_status_codes: None,
            response_config_fingerprint: None,
            id: "rl-gc".to_string(),
            name: "gc".to_string(),
            expression: None,
            exception: None,
            chars: vec![RateChar::Ip],
            period_secs: 60,
            threshold: 1_000_000,
            mitigation_secs: 0,
            action: RateAction::Block,
        }],
        last_gc_sweep: AtomicU64::new(0),
    };
    let counters = RateCounters::default();

    // Fill the map past the GC threshold with already-expired entries.
    let now = unix_now();
    for i in 0..=RATE_COUNTERS_GC_THRESHOLD {
        counters.map.insert(
            RateKey(i as u128),
            RateCounter {
                window: 0,
                count: 1,
                blocked_until: 0,
                expires_at: now.saturating_sub(1),
            },
        );
    }

    let request = RequestData::new("GET", "/");
    let evaluate = |counters: &RateCounters| {
        policy.evaluate(counters, &request, "example.com", false, None)
    };

    // First evaluation above the threshold wins the CAS and sweeps the
    // expired entries; the one legitimate live counter survives.
    evaluate(&counters);
    assert_eq!(counters.len(), 1);

    // Re-arm the map with expired entries and pin the last sweep to
    // "now": the interval has not elapsed, so repeated evaluations must
    // not sweep — the map stays at threshold+1 entries.
    for i in 0..=RATE_COUNTERS_GC_THRESHOLD {
        counters.map.insert(
            RateKey(i as u128),
            RateCounter {
                window: 0,
                count: 1,
                blocked_until: 0,
                expires_at: now.saturating_sub(1),
            },
        );
    }
    policy
        .last_gc_sweep
        .store(unix_now(), std::sync::atomic::Ordering::Relaxed);
    for _ in 0..5 {
        evaluate(&counters);
    }
    assert_eq!(counters.len(), RATE_COUNTERS_GC_THRESHOLD + 2);

    // Once the interval has passed (last sweep pinned far in the past),
    // the next evaluation sweeps again.
    policy
        .last_gc_sweep
        .store(0, std::sync::atomic::Ordering::Relaxed);
    evaluate(&counters);
    assert_eq!(counters.len(), 1);
}

/// Below the GC threshold expired entries are still purged, just at a
/// much slower cadence: keys that stop receiving traffic (one-off
/// scanner combinations) must not accumulate forever.
#[test]
fn rate_counters_expire_below_the_threshold() {
    let policy = RateLimitPolicy {
        rules: vec![CompiledRateRule {
            response_status_codes: None,
            response_config_fingerprint: None,
            id: "rl-idle".to_string(),
            name: "idle".to_string(),
            expression: None,
            exception: None,
            chars: vec![RateChar::Ip],
            period_secs: 60,
            threshold: 1_000_000,
            mitigation_secs: 0,
            action: RateAction::Block,
        }],
        last_gc_sweep: AtomicU64::new(0),
    };
    let counters = RateCounters::default();

    let request = RequestData::new("GET", "/");
    let evaluate = |counters: &RateCounters| {
        policy.evaluate(counters, &request, "example.com", false, None)
    };
    let stale = |i: usize| {
        (
            RateKey(i as u128),
            RateCounter {
                window: 0,
                count: 1,
                blocked_until: 0,
                expires_at: unix_now().saturating_sub(1),
            },
        )
    };

    // First evaluation wins the CAS (last sweep = 0) and purges the
    // seeded expired entries; only the live counter this request
    // creates survives.
    for i in 0..3 {
        let (k, v) = stale(i);
        counters.map.insert(k, v);
    }
    evaluate(&counters);
    assert_eq!(counters.len(), 1);

    // Pin the last sweep to "now": within the idle interval repeated
    // evaluations must not sweep the small map.
    for i in 0..3 {
        let (k, v) = stale(i);
        counters.map.insert(k, v);
    }
    policy
        .last_gc_sweep
        .store(unix_now(), std::sync::atomic::Ordering::Relaxed);
    for _ in 0..5 {
        evaluate(&counters);
    }
    assert_eq!(counters.len(), 4);

    // Once the idle interval has elapsed, the next evaluation purges
    // the expired entries again.
    policy.last_gc_sweep.store(
        unix_now().saturating_sub(RATE_COUNTERS_IDLE_GC_INTERVAL_SECS),
        std::sync::atomic::Ordering::Relaxed,
    );
    evaluate(&counters);
    assert_eq!(counters.len(), 1);
}

/// A flood of unique keys inside one window cannot grow the table past
/// the cap: the single hits it consists of are the first to go, and the
/// counters that matter — bans, and clients on their way to one — stay.
#[test]
fn rate_counters_are_capped_and_shed_the_cheapest_first() {
    let counters = RateCounters::default();
    let now = unix_now();
    let live = now + 600;

    counters
        .map
        .insert(RateKey(u128::MAX), counter(1, live, live));
    counters
        .map
        .insert(RateKey(u128::MAX - 1), counter(40, 0, live));
    let mut next = 0u128;
    while counters.len() < RATE_COUNTERS_MAX_ENTRIES {
        counters.map.insert(RateKey(next), counter(1, 0, live));
        next += 1;
    }

    assert!(counters.admit(now), "shedding makes room for a new key");
    assert!(
        counters.len() <= RATE_COUNTERS_MAX_ENTRIES - RATE_COUNTERS_SHED_ROOM
    );
    assert!(
        counters.map.contains_key(&RateKey(u128::MAX)),
        "a running ban survives the shed"
    );
    assert!(
        counters.map.contains_key(&RateKey(u128::MAX - 1)),
        "a counter with real state outlives single hits"
    );
}

/// A table full of running bans has nothing cheaper than a new key: the
/// request goes uncounted, and the table is not walked again within the
/// same second.
#[test]
fn rate_counters_full_of_bans_refuse_new_keys() {
    let policy = RateLimitPolicy {
        rules: vec![CompiledRateRule {
            response_status_codes: None,
            response_config_fingerprint: None,
            id: "rl-cap".to_string(),
            name: "cap".to_string(),
            expression: None,
            exception: None,
            chars: vec![RateChar::Ip],
            period_secs: 60,
            threshold: 1,
            mitigation_secs: 600,
            action: RateAction::Block,
        }],
        // The expired-counter sweep is not what this test is about.
        last_gc_sweep: AtomicU64::new(unix_now()),
    };
    let counters = RateCounters::default();
    let live = unix_now() + 600;
    for i in 0..RATE_COUNTERS_MAX_ENTRIES {
        counters
            .map
            .insert(RateKey(i as u128), counter(2, live, live));
    }

    let mut request = RequestData::new("GET", "/");
    request.client_ip = "198.51.100.7".to_string();
    for _ in 0..3 {
        let outcome =
            policy.evaluate(&counters, &request, "s.test", false, None);
        assert!(outcome.deny.is_none(), "an uncounted request passes");
    }
    assert_eq!(counters.len(), RATE_COUNTERS_MAX_ENTRIES);
    assert_eq!(
        counters
            .uncounted
            .load(std::sync::atomic::Ordering::Relaxed),
        3
    );

    // A key that already has a counter is still enforced at the cap.
    let known = policy.rules[0].counter_key(&request, "s.test", None);
    counters.map.remove(&RateKey(0));
    counters.map.insert(known, counter(2, live, live));
    let outcome = policy.evaluate(&counters, &request, "s.test", false, None);
    assert!(outcome.deny.is_some(), "the ban of a known key holds");
}

#[test]
fn count_magnitude_steps_once_per_doubling() {
    let magnitudes: Vec<usize> = [0, 1, 2, 3, 4, 7, 8, u32::MAX]
        .into_iter()
        .map(count_magnitude)
        .collect();
    assert_eq!(magnitudes, [0, 1, 2, 2, 3, 3, 4, 32]);
}

#[test]
fn rate_policy_counts_per_key_and_expires() {
    let policy = RateLimitPolicy {
        rules: vec![CompiledRateRule {
            response_status_codes: None,
            response_config_fingerprint: None,
            id: "rl".to_string(),
            name: "per-ip".to_string(),
            expression: None,
            exception: None,
            chars: vec![RateChar::Ip],
            period_secs: 60,
            threshold: 1,
            mitigation_secs: 0,
            action: RateAction::Block,
        }],
        last_gc_sweep: AtomicU64::new(0),
    };
    let counters = RateCounters::default();
    let request = |ip: &str, path: &str| RequestData {
        llm_route: None,
        method: "GET".to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: Vec::new(),
        host: String::new(),
        body: None,
        client_ip: ip.to_string(),
        country_code: None,
        scheme: "http".to_string(),
        protocol: "HTTP/1.1".to_string(),
    };

    assert!(
        policy
            .evaluate(
                &counters,
                &request("1.1.1.1", "/"),
                "s.test",
                false,
                "1.1.1.1".parse().ok(),
            )
            .deny
            .is_none()
    );
    let outcome = policy.evaluate(
        &counters,
        &request("1.1.1.1", "/"),
        "s.test",
        false,
        "1.1.1.1".parse().ok(),
    );
    let deny = outcome.deny.expect("second request must trip");
    assert!(!deny.challenge);
    assert!(deny.retry_after > 0 && deny.retry_after <= 60);

    // A different key (IP or path dimension) keeps its own counter.
    assert!(
        policy
            .evaluate(
                &counters,
                &request("2.2.2.2", "/"),
                "s.test",
                false,
                "2.2.2.2".parse().ok(),
            )
            .deny
            .is_none()
    );
}
