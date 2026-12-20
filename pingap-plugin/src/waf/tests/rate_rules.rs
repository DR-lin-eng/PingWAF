use super::*;

#[test]
fn rate_rule_build_filters_unenforceable_rules() {
    let build = |rule: proto::RateLimitRule| {
        CompiledRateRule::build(
            &CacheRateLimitRule {
                response_enabled: false,
                counting_mode: 0,
                response_status_codes: Vec::new(),
                id: rule.id,
                name: rule.name,
                expression: rule.expression,
                exception_expression: rule.exception_expression,
                characteristics: rule
                    .characteristics
                    .iter()
                    .map(|c| {
                        format!(
                        "{:?}",
                        proto::RateLimitCharacteristics::try_from(*c)
                            .unwrap_or(
                                proto::RateLimitCharacteristics::RateLimitCharIp
                            )
                    )
                    })
                    .collect(),
                characteristic_params: Vec::new(),
                period_seconds: rule.period_seconds,
                threshold: rule.threshold,
                action: CacheWafAction::from(rule.action),
                mitigation_timeout_seconds: rule.mitigation_timeout_seconds,
                enabled: rule.enabled,
                priority: rule.priority,
            },
            &HashMap::new(),
        )
    };

    // Zero threshold or period would never trip (or trip everything).
    assert!(
        build(rate_rule(
            "a",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "",
            0,
            proto::WafAction::Block,
            60
        ))
        .is_none()
    );
    // Disabled rules are skipped.
    let mut disabled = rate_rule(
        "b",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        10,
        proto::WafAction::Block,
        0,
    );
    disabled.enabled = false;
    assert!(build(disabled).is_none());
    // Characteristics the edge cannot key on invalidate the whole rule.
    assert!(
        build(rate_rule(
            "c",
            vec![
                proto::RateLimitCharacteristics::RateLimitCharIp,
                proto::RateLimitCharacteristics::RateLimitCharJa3,
            ],
            "",
            10,
            proto::WafAction::Block,
            0
        ))
        .is_none()
    );
    // An allow action is an explicit exception and must compile, not be
    // silently dropped.
    let allow = build(rate_rule(
        "d",
        vec![proto::RateLimitCharacteristics::RateLimitCharIp],
        "",
        10,
        proto::WafAction::Allow,
        0,
    ))
    .unwrap();
    assert_eq!(RateAction::Allow, allow.action);
    // A parse failure leaves the rule out rather than matching nothing.
    assert!(
        build(rate_rule(
            "e",
            vec![proto::RateLimitCharacteristics::RateLimitCharIp],
            "http.request.uri.path ~~~",
            10,
            proto::WafAction::Block,
            0
        ))
        .is_none()
    );
    // The prost debug name of ip_nat normalises to the plain IP key.
    let nat = build(rate_rule(
        "f",
        vec![proto::RateLimitCharacteristics::RateLimitCharIpNat],
        "",
        10,
        proto::WafAction::Block,
        0,
    ))
    .unwrap();
    assert_eq!(vec![RateChar::Ip], nat.chars);
}

#[test]
fn rate_limit_exception_skips_counting() {
    let rule = CompiledRateRule {
        response_status_codes: None,
        response_config_fingerprint: None,
        id: "except".to_string(),
        name: "except".to_string(),
        expression: None,
        exception: Some(
            parse_expression("http.request.uri.path starts_with \"/api\"")
                .unwrap(),
        ),
        chars: vec![RateChar::Ip],
        period_secs: 60,
        threshold: 1,
        mitigation_secs: 0,
        action: RateAction::Block,
    };
    let policy = RateLimitPolicy {
        rules: vec![rule],
        last_gc_sweep: AtomicU64::new(0),
    };
    let counters = RateCounters::default();
    let request = RequestData::new("GET", "/api/x");
    let outcome = policy.evaluate(
        &counters,
        &request,
        "example.com",
        false,
        Some("203.0.113.7".parse().unwrap()),
    );
    assert!(outcome.deny.is_none());
    assert!(
        counters.map.is_empty(),
        "an excepted request must not be counted"
    );
}

#[test]
fn rate_rule_build_accepts_parameterized_characteristics() {
    let build = |characteristics: &[&str], params: &[&str]| {
        CompiledRateRule::build(
            &CacheRateLimitRule {
                response_enabled: false,
                counting_mode: 0,
                response_status_codes: Vec::new(),
                id: "p".to_string(),
                name: "rule-p".to_string(),
                expression: String::new(),
                exception_expression: String::new(),
                characteristics: characteristics
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                characteristic_params: params
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                period_seconds: 60,
                threshold: 10,
                action: CacheWafAction::Block,
                mitigation_timeout_seconds: 0,
                enabled: true,
                priority: 0,
            },
            &HashMap::new(),
        )
    };

    // Header names are matched case-insensitively, so the stored name is
    // lowercased; cookie and query names stay as configured.
    let header = build(&["RateLimitCharHeader"], &["X-Api-Key"]).unwrap();
    assert_eq!(
        vec![RateChar::Header("x-api-key".to_string())],
        header.chars
    );
    let cookie_query = build(
        &["RateLimitCharCookie", "RateLimitCharQuery"],
        &["Session", "lang"],
    )
    .unwrap();
    assert_eq!(
        vec![
            RateChar::Cookie("Session".to_string()),
            RateChar::Query("lang".to_string())
        ],
        cookie_query.chars
    );
    // A parameterized kind without a name cannot key a counter.
    assert!(build(&["RateLimitCharHeader"], &[]).is_none());
    assert!(build(&["RateLimitCharQuery"], &["  "]).is_none());
}

#[test]
fn rate_limit_keys_parameterized_characteristics() {
    let rule = CompiledRateRule {
        response_status_codes: None,
        response_config_fingerprint: None,
        id: "rl-h".to_string(),
        name: "per-key".to_string(),
        expression: None,
        exception: None,
        chars: vec![
            RateChar::Header("X-Api-Key".to_string()),
            RateChar::Cookie("Session".to_string()),
            RateChar::Query("lang".to_string()),
        ],
        period_secs: 60,
        threshold: 1,
        mitigation_secs: 0,
        action: RateAction::Block,
    };
    let request = |headers: Vec<(&str, &str)>, query: &str| RequestData {
        llm_route: None,
        method: "GET".to_string(),
        path: "/".to_string(),
        query: query.to_string(),
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        host: String::new(),
        body: None,
        client_ip: "1.1.1.1".to_string(),
        country_code: None,
        scheme: "http".to_string(),
        protocol: "HTTP/1.1".to_string(),
    };
    let parts = |request: &RequestData| {
        let mut parts = Vec::new();
        rule.key_parts(request, "s.test", None, |part| {
            parts.push(part.to_string())
        });
        parts
    };
    let key = |request: &RequestData| rule.counter_key(request, "s.test", None);

    let full = request(
        vec![("x-api-key", "v1"), ("Cookie", "a=1; Session=abc; b=2")],
        "lang=en&page=2",
    );
    assert_eq!(parts(&full), ["v1", "abc", "en"]);

    // Header matching is case-insensitive; a present-but-empty query
    // value keys as "" rather than the missing bucket.
    let mixed = request(vec![("X-API-KEY", "v1")], "lang=");
    assert_eq!(parts(&mixed), ["v1", "-", ""]);

    // Requests missing every parameterized value share the '-' bucket
    // instead of bypassing the counter.
    let empty = request(Vec::new(), "page=2");
    assert_eq!(parts(&empty), ["-", "-", "-"]);

    // Same values, same counter — however the request spelled them.
    let respelled = request(
        vec![("X-API-KEY", " v1 "), ("cookie", "Session=abc")],
        "page=2&lang=en",
    );
    assert_eq!(key(&full), key(&respelled));
    assert_ne!(key(&full), key(&mixed));
    assert_ne!(key(&mixed), key(&empty));
}

/// HTTP/2 clients may split the cookie jar over several `Cookie` fields
/// (RFC 9113 §8.2.3, exercised by Chromium). Both the cookie map and the
/// clearance extractor used to read only the first field, so a valid
/// clearance placed after the split point was invisible and every request
/// was challenged again (2026-11-24, issue #108).
#[test]
fn cookies_are_read_from_every_cookie_field() {
    let headers = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<Vec<(String, String)>>()
    };

    let split = headers(&[
        ("cookie", "app_id=12345; preferences=A=1|B=1"),
        ("cookie", "session_id=98765"),
        ("cookie", "__pingwaf_clearance=signed-token"),
    ]);
    let names: Vec<String> = parse_cookies(&split)
        .into_iter()
        .map(|(name, _)| name.to_string())
        .collect();
    assert_eq!(
        names,
        ["app_id", "preferences", "session_id", "__pingwaf_clearance"]
    );
    assert_eq!(clearance_cookie(&split).as_deref(), Some("signed-token"));

    // The layout must not matter: one joined field and a clearance in the
    // first field both resolve to the same value.
    let joined = headers(&[("Cookie", "app_id=1; __pingwaf_clearance=t; b=2")]);
    assert_eq!(clearance_cookie(&joined).as_deref(), Some("t"));
    let first = headers(&[
        ("Cookie", "__pingwaf_clearance=t2"),
        ("cookie", "app_id=1"),
    ]);
    assert_eq!(clearance_cookie(&first).as_deref(), Some("t2"));

    // No clearance anywhere stays None instead of matching something else.
    let none = headers(&[("cookie", "app_id=1"), ("cookie", "b=2")]);
    assert_eq!(clearance_cookie(&none), None);
}

/// The key is a digest, so what it must not lose is the boundary between
/// the parts and the rule they belong to.
#[test]
fn rate_key_keeps_parts_and_rules_apart() {
    let rule = |id: &str| CompiledRateRule {
        response_status_codes: None,
        response_config_fingerprint: None,
        id: id.to_string(),
        name: "k".to_string(),
        expression: None,
        exception: None,
        chars: vec![RateChar::Host, RateChar::Path],
        period_secs: 60,
        threshold: 1,
        mitigation_secs: 0,
        action: RateAction::Block,
    };
    let a = rule("rule-a");
    let key = |rule: &CompiledRateRule, host: &str, path: &str| {
        rule.counter_key(&RequestData::new("GET", path), host, None)
    };
    assert_eq!(key(&a, "a.test", "/x"), key(&a, "a.test", "/x"));
    assert_ne!(key(&a, "a.test", "/x"), key(&a, "a.tes", "t/x"));
    assert_ne!(
        key(&a, "a.test", "/x"),
        key(&rule("rule-b"), "a.test", "/x")
    );
    assert_eq!(std::mem::size_of::<RateKey>(), 16);
}
