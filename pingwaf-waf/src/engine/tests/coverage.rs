use super::*;

#[test]
fn small_bodies_reserve_kib_not_a_mib() {
    let mut request = req("POST", "/login", "");
    request.body = Some(bytes::Bytes::from(vec![b'a'; 1024]));
    let estimate = estimated_scan_bytes(&request);
    assert!(
        estimate < 1024 * 1024,
        "a small body must not reserve a 1 MiB floor: {estimate}"
    );
}

#[test]
fn exhausted_budget_skips_the_body_instead_of_blocking() {
    let engine = engine();
    let mut request = req("POST", "/login", "");
    request.body = Some(bytes::Bytes::from(b"username=1' OR '1'='1".to_vec()));
    let verdict = engine.inspect_without_body(&request, None);
    assert_ne!(
        verdict.action,
        WafAction::Block,
        "budget exhaustion must not fail closed: {}",
        verdict.details
    );
    assert!(
        verdict
            .matched_rules
            .iter()
            .any(|rule| rule == "scan_budget_body_skipped"),
        "the skipped body must be visible in the verdict: {}",
        verdict.details
    );
    assert!(verdict.details.contains("scan budget exhausted"));
}

#[test]
fn undecodable_body_encoding_is_visible_in_a_clean_verdict() {
    let engine = engine();
    let mut request = req("POST", "/api/login", "");
    request
        .headers
        .push(("Content-Encoding".into(), "br".into()));
    request.body = Some(bytes::Bytes::from(b"abc".to_vec()));
    let verdict = engine.inspect(&request);
    assert_eq!(verdict.action, WafAction::Pass);
    assert!(
        verdict.details.contains("body=uninspected"),
        "a clean pass must still say the body was not inspected: {}",
        verdict.details
    );
}

#[test]
fn passes_clean_request() {
    let e = engine();
    let v = e.inspect(&req("GET", "/api/users", "page=1&limit=20"));
    assert_eq!(v.action, WafAction::Pass, "details: {}", v.details);
    assert_eq!(v.score, 0);
    assert!(v.matched_rules.is_empty());
}

#[test]
fn managed_rules_set_to_off_are_not_evaluated() {
    let mut scanner = req("GET", "/", "");
    scanner
        .headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("User-Agent"));
    scanner
        .headers
        .push(("User-Agent".into(), "sqlmap/1.7".into()));
    // Without the override the scanner UA blocks through PINGWAF-1010.
    assert_eq!(engine().inspect(&scanner).action, WafAction::Block);

    // With the off override the rule is gone entirely: no verdict, no
    // event, no matched rule.
    let cfg = WafEngineConfig {
        disabled_managed_rules: ["PINGWAF-1010".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let v = WafEngine::new(&cfg).inspect(&scanner);
    assert_eq!(v.action, WafAction::Pass, "details: {}", v.details);
    assert!(v.matched_rules.is_empty());
    assert_eq!(v.breakdown.total, 0);

    // Other managed rules keep enforcing on the same engine.
    let r = req("GET", "/api/users", "id=1' OR 1=1 --");
    let v = WafEngine::new(&cfg).inspect(&r);
    assert_eq!(v.action, WafAction::Block);
    assert!(!v.matched_rules.is_empty());
}

#[test]
fn php_upload_progress_managed_rule_blocks_at_strict_only() {
    let body = concat!(
        "------B\r\n",
        "Content-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"",
        "\r\n\r\nx\r\n------B\r\n",
        "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"",
        "\r\n\r\nAAAA\r\n------B--\r\n",
    );
    let mut r = req("POST", "/index.php", "");
    // Wire header names reach the engine already lower-cased (the http
    // layer normalises them) and the expression looks them up verbatim.
    r.headers = vec![
        (
            "content-type".into(),
            "multipart/form-data; boundary=----B".into(),
        ),
        (
            "cookie".into(),
            "PHPSESSID=abcdefghijklmnopqrstuvwxyz".into(),
        ),
        // Kept so PINGWAF-1011 (empty UA) does not add a Challenge to the
        // monitored verdict under test.
        ("user-agent".into(), "Mozilla/5.0".into()),
    ];
    r.body = Some(bytes::Bytes::from(body.as_bytes().to_vec()));

    // Advanced-mode sites run Strict: the only level that ships the rule,
    // and the only one where `http.request.body` is ever populated.
    let strict = WafEngine::new(&WafEngineConfig {
        level: WafLevel::Strict,
        ..Default::default()
    });
    let v = strict.inspect(&r);
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    assert!(v.matched_rules.iter().any(|id| id == "PINGWAF-1070"));

    // A mixed-case media type is legal on the wire (RFC 2045) and must
    // still block.
    let mut upper = r.clone();
    upper.headers[0].1 = "MULTIPART/FORM-DATA; boundary=----B".to_string();
    let v = strict.inspect(&upper);
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);

    // Normal level does not ship it at all.
    let normal = WafEngine::new(&WafEngineConfig {
        level: WafLevel::Normal,
        ..Default::default()
    });
    let v = normal.inspect(&r);
    assert!(!v.matched_rules.iter().any(|id| id == "PINGWAF-1070"));

    // The per-rule monitor switch keeps detection but drops enforcement.
    let monitored = WafEngine::new(&WafEngineConfig {
        level: WafLevel::Strict,
        monitor_managed_rules: ["PINGWAF-1070".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    });
    let v = monitored.inspect(&r);
    assert_eq!(v.action, WafAction::Monitor, "details: {}", v.details);
    assert!(v.matched_rules.iter().any(|id| id == "PINGWAF-1070"));
}

#[test]
fn managed_off_override_cannot_be_reintroduced_by_update_rules() {
    let mut e = WafEngine::new(&WafEngineConfig {
        disabled_managed_rules: ["PINGWAF-1010".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    });
    // A hot rule update must not resurrect the disabled managed rule:
    // the drained managed set no longer contains it and user rules never
    // carry a `PINGWAF-` id.
    e.update_rules(Vec::new());
    let mut scanner = req("GET", "/", "");
    scanner
        .headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("User-Agent"));
    scanner
        .headers
        .push(("User-Agent".into(), "sqlmap/1.7".into()));
    let v = e.inspect(&scanner);
    assert_eq!(v.action, WafAction::Pass, "details: {}", v.details);
}

#[test]
fn monitored_managed_rule_downgrades_block_to_monitor() {
    let mut r = req("GET", "/", "");
    r.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("User-Agent"));
    r.headers.push(("User-Agent".into(), "sqlmap/1.7".into()));
    assert_eq!(engine().inspect(&r).action, WafAction::Block);

    let cfg = WafEngineConfig {
        monitor_managed_rules: ["PINGWAF-1010".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let v = WafEngine::new(&cfg).inspect(&r);
    // Still detected — rule surfaces in matched_rules, the score stays in
    // the aggregate — but nothing lands in the blocking subset.
    assert_eq!(v.action, WafAction::Monitor);
    assert!(v.matched_rules.contains(&"PINGWAF-1010".to_string()));
    assert_eq!(v.breakdown.block_total, 0);
    assert!(v.breakdown.total > 0);
    assert!(v.details.contains("[monitored]"));
}

#[test]
fn monitored_score_gate_downgrades_gate_verdict() {
    // With the critical fast path off, this request blocks only through
    // the SQLi family gate (PINGWAF-1002 fires on a sub-score of 60).
    let r = req("GET", "/api/users", "id=1' OR 1=1 --");
    let base = WafEngineConfig {
        fast_path_block_on_critical: false,
        ..Default::default()
    };
    assert_eq!(WafEngine::new(&base).inspect(&r).action, WafAction::Block);

    let cfg = WafEngineConfig {
        fast_path_block_on_critical: false,
        monitor_managed_rules: ["PINGWAF-1002".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let v = WafEngine::new(&cfg).inspect(&r);
    assert_eq!(v.action, WafAction::Monitor);
    assert!(v.matched_rules.contains(&"PINGWAF-1002".to_string()));
    assert!(v.breakdown.total > 0);
    assert!(v.details.contains("[monitored]"));

    // The production configuration enables the critical fast path; the
    // per-rule monitor switch must still win over it.
    let cfg = WafEngineConfig {
        monitor_managed_rules: ["PINGWAF-1002".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let v = WafEngine::new(&cfg).inspect(&r);
    assert_eq!(v.action, WafAction::Monitor);
    assert!(v.matched_rules.contains(&"PINGWAF-1002".to_string()));
    assert!(v.details.contains("[monitored]"));
}

/// A per-rule monitor switch may only suppress the fast path for the
/// category that rule belongs to (2026-11-13 audit, P1). The previous
/// implementation disabled the critical fast path for every family as
/// soon as any managed rule was monitored, so monitoring one noisy SQLi
/// rule silently downgraded command injection / traversal / SSRF /
/// deserialization to monitor-only.
#[test]
fn monitoring_one_family_keeps_the_critical_fast_path_for_others() {
    let cfg = WafEngineConfig {
        monitor_managed_rules: ["PINGWAF-1002".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let v =
        WafEngine::new(&cfg).inspect(&req("GET", "/api/users", "q=$(whoami)"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);

    // The monitored category itself still loses the fast path and is
    // decided by Stage 2 (PINGWAF-1002 is on monitor in this config).
    let v = WafEngine::new(&cfg).inspect(&req(
        "GET",
        "/api/users",
        "id=1' OR 1=1 --",
    ));
    assert_eq!(v.action, WafAction::Monitor, "details: {}", v.details);
}

/// Regression (2026-11-13 audit, P1): padding a form field past the old
/// 256-byte "bulk content" threshold used to demote the hit to a 2-point
/// weak signal. Filler is free, so that was a zero-cost bypass; typed body
/// fields are now never demoted by length.
#[test]
fn padded_body_field_probe_blocks() {
    for e in [engine(), strict_engine()] {
        let mut r = req("POST", "/login", "");
        r.headers.push((
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        ));
        r.body = Some(bytes::Bytes::from(format!(
            "password={}' OR 1=1 --",
            "A".repeat(300)
        )));
        let v = e.inspect(&r);
        assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    }
}

/// The soft deadline is a safety valve, not the primary bound: when it
/// trips, deep detection stops and the verdict says so instead of reading
/// as a clean pass.
#[test]
fn inspection_deadline_is_reported() {
    let cfg = WafEngineConfig {
        inspection_deadline: Duration::from_nanos(1),
        ..Default::default()
    };
    let v = WafEngine::new(&cfg).inspect(&req("GET", "/", "id=1' OR 1=1--"));
    assert!(v.details.contains("request=deadline"), "{}", v.details);
}

/// Regression (2026-11-13 audit, P1): a request whose scan surface was
/// truncated must carry that fact in the verdict. The old behaviour
/// dropped the bytes and returned a clean pass, so "pad the payload past
/// an internal cap" was a stable bypass.
#[test]
fn truncated_scan_surface_is_visible_in_the_verdict() {
    let e = engine();

    let query = (0..300)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    let v = e.inspect(&req("GET", "/", &query));
    assert!(
        v.details.contains("request=truncated(query-params)"),
        "{}",
        v.details
    );

    let body = (0..600)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    let mut form = req("POST", "/login", "");
    form.headers.push((
        "content-type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    form.body = Some(bytes::Bytes::from(body));
    let v = e.inspect(&form);
    assert!(
        v.details.contains("request=truncated(form-params)"),
        "{}",
        v.details
    );

    // A body past the parse/scan cap is reported, not silently cut.
    let mut big = req("POST", "/upload", "");
    big.headers.push((
        "content-type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    big.body =
        Some(bytes::Bytes::from(format!("q={}", "A".repeat(300 * 1024))));
    let v = e.inspect(&big);
    assert!(
        v.details.contains("request=truncated(")
            && v.details.contains("body-scan-cap"),
        "{}",
        v.details
    );
}

/// D17: the verdict names the request surface a hit came from instead of
/// merging query / header / body hits into one undifferentiated blob.
#[test]
fn verdict_details_name_the_hit_surface() {
    let e = engine();

    let query = e.inspect(&req("GET", "/api/users", "id=1' OR 1=1 --"));
    assert!(query.details.contains("surface=query"), "{}", query.details);

    let mut body_req = req("POST", "/api/users", "");
    body_req.body =
        Some(bytes::Bytes::from(b"q=<script>alert(1)</script>".to_vec()));
    let body = e.inspect(&body_req);
    assert!(body.details.contains("surface=body"), "{}", body.details);

    let mut header_req = req("GET", "/", "");
    header_req
        .headers
        .push(("X-Forwarded-Host".into(), "1' OR 1=1 --".into()));
    let header = e.inspect(&header_req);
    assert!(
        header.details.contains("surface=header"),
        "{}",
        header.details
    );

    let path = e.inspect(&req("GET", "/files/../../etc/passwd", ""));
    assert!(path.details.contains("surface=path"), "{}", path.details);
}

/// D17: a request hit on several surfaces aggregates them, so an operator
/// sees `surfaces=query,body` rather than only the first hit.
#[test]
fn several_hit_surfaces_are_aggregated() {
    let e = engine();
    let mut r = req("POST", "/api/users", "id=1' OR 1=1 --");
    r.body = Some(bytes::Bytes::from(b"q=<script>alert(1)</script>".to_vec()));
    let v = e.inspect(&r);
    assert!(v.details.contains("surface=query"), "{}", v.details);
    assert!(v.details.contains("surfaces=query,body"), "{}", v.details);
}

/// D17: the marker only ever carries fixed vocabulary words — never rule
/// internals or request content.
#[test]
fn surface_marker_leaks_no_rule_detail() {
    let e = engine();
    let v = e.inspect(&req("GET", "/api/users", "id=1' OR 1=1 --"));
    for part in v.details.split("; ") {
        if let Some(names) = part.strip_prefix("surfaces=") {
            for name in names.split(',') {
                assert!(
                    matches!(name, "query" | "header" | "body" | "path"),
                    "unexpected surface name {name}"
                );
            }
        }
    }
}
