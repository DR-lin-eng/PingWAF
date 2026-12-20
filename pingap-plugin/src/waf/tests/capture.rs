use super::*;

fn static_suffixes() -> Vec<String> {
    ["css", "js", "png"].into_iter().map(String::from).collect()
}

#[test]
fn static_path_matches_the_last_segment_extension() {
    let suffixes = static_suffixes();
    assert!(is_static_path("/assets/logo.PNG", &suffixes));
    assert!(is_static_path("/static/app.min.js", &suffixes));
    assert!(is_static_path("/a/b/style.css?ver=7", &suffixes));
    assert!(is_static_path("/a/b/pic.png#frag", &suffixes));
    // Not static: no extension, dotless last segment, unknown or
    // separator-bearing extension.
    assert!(!is_static_path("/", &suffixes));
    assert!(!is_static_path("/api/users", &suffixes));
    assert!(!is_static_path("/a.b/c", &suffixes));
    assert!(!is_static_path("/assets/logo.gif", &suffixes));
    assert!(!is_static_path("/assets/logo.png/x", &suffixes));
    assert!(!is_static_path("/file.", &suffixes));
    // The plain suffix without a dot separator is not a match.
    assert!(!is_static_path("/css", &suffixes));
}

#[test]
fn static_path_needs_a_non_empty_suffix_list() {
    assert!(!is_static_path("/logo.png", &[]));
}

/// A pending entry charged against `budget` instead of the shared pool,
/// so a test owns the numbers it asserts on.
fn budgeted_pending(budget: &'static BodyBudget) -> PendingAccess {
    PendingAccess {
        body_limit: 4096,
        body_charge: BodyCharge::new(budget),
        ..skip_pending("/upload", false)
    }
}

/// The pool's body budget decides whether a request-body prefix is kept:
/// one that does not fit leaves the entry in place, logged as truncated,
/// and the bytes come back when an entry leaves the pool.
#[test]
fn request_body_prefix_is_charged_against_the_pool_budget() {
    static BUDGET: BodyBudget = BodyBudget::new(1000);
    PENDING_ACCESS
        .insert("body-budget-a".to_string(), budgeted_pending(&BUDGET));
    PENDING_ACCESS
        .insert("body-budget-b".to_string(), budgeted_pending(&BUDGET));

    amend_pending_access_body(
        "body-budget-a",
        Some(vec![b'a'; 700]),
        700,
        false,
    );
    amend_pending_access_body(
        "body-budget-b",
        Some(vec![b'b'; 700]),
        700,
        false,
    );
    assert_eq!(700, BUDGET.held());
    {
        let kept = PENDING_ACCESS.get("body-budget-a").unwrap();
        assert_eq!(Some(700), kept.request_body.as_ref().map(Vec::len));
        assert!(!kept.request_body_truncated);
    }
    {
        let shed = PENDING_ACCESS.get("body-budget-b").unwrap();
        assert!(shed.request_body.is_none());
        assert!(shed.request_body_truncated);
        assert_eq!(700, shed.request_body_size);
    }

    PENDING_ACCESS.remove("body-budget-a");
    assert_eq!(0, BUDGET.held(), "a removed entry returns its bytes");

    amend_pending_access_body(
        "body-budget-b",
        Some(vec![b'b'; 700]),
        700,
        false,
    );
    assert_eq!(700, BUDGET.held());
    // A second amendment replaces the prefix; it is not charged twice.
    amend_pending_access_body(
        "body-budget-b",
        Some(vec![b'b'; 300]),
        300,
        false,
    );
    assert_eq!(300, BUDGET.held());
    {
        let entry = PENDING_ACCESS.get("body-budget-b").unwrap();
        assert_eq!(Some(300), entry.request_body.as_ref().map(Vec::len));
        assert!(!entry.request_body_truncated);
    }
    PENDING_ACCESS.remove("body-budget-b");
    assert_eq!(0, BUDGET.held());
}

/// A held response charges only the bytes it keeps, and stops capturing —
/// keeping what it has, marked truncated — once the pool is full.
#[test]
fn response_body_prefix_is_charged_against_the_pool_budget() {
    static BUDGET: BodyBudget = BodyBudget::new(1000);
    let capturing = || {
        let mut facts = ResponseFacts::generated(200);
        facts.capture_body = true;
        facts
    };

    let mut charge = BodyCharge::new(&BUDGET);
    let mut facts = capturing();
    facts.absorb_held(&[b'x'; 600], 4096, &mut charge);
    facts.absorb_held(&[b'x'; 600], 4096, &mut charge);
    facts.absorb_held(&[b'x'; 100], 4096, &mut charge);
    assert_eq!(Some(600), facts.body.as_ref().map(Vec::len));
    assert_eq!(1300, facts.body_size);
    assert!(facts.truncated());
    assert_eq!(600, BUDGET.held());

    // Nothing was kept for this one, yet its log still says a body was
    // there.
    let mut late_charge = BodyCharge::new(&BUDGET);
    let mut late = capturing();
    late.absorb_held(&[b'x'; 500], 4096, &mut late_charge);
    assert_eq!(Some(0), late.body.as_ref().map(Vec::len));
    assert!(late.truncated());
    assert_eq!(600, BUDGET.held());

    drop(charge);
    assert_eq!(0, BUDGET.held());

    // Only the kept prefix is charged, never the whole chunk; a response
    // whose body is not captured is charged nothing.
    let mut charge = BodyCharge::new(&BUDGET);
    let mut facts = capturing();
    facts.absorb_held(&[b'x'; 5000], 256, &mut charge);
    facts.absorb_held(&[b'x'; 5000], 256, &mut charge);
    assert_eq!(256, BUDGET.held());
    let mut uncaptured = ResponseFacts::generated(200);
    uncaptured.absorb_held(&[b'x'; 500], 4096, &mut charge);
    assert!(uncaptured.body.is_none());
    assert_eq!(256, BUDGET.held());
}

#[tokio::test]
async fn skip_decision_follows_settings_and_verdicts() {
    let dir = tempfile::tempdir().unwrap();
    let config = AgentConfig {
        cache_dir: dir.path().to_string_lossy().to_string(),
        fail_open: true,
        ..Default::default()
    };
    let (_guard, _agent, _dir) = install_test_agent_with(config, dir).await;
    let agent = PingWafAgent::instance().unwrap();

    // No log_settings at all: nothing is skipped (old control plane).
    assert!(!should_skip_access_log(
        &agent,
        &skip_pending("/logo.png", false)
    ));

    // Filter on: static paths without a security event are skipped…
    agent
        .rule_cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-1".to_string(),
            log_settings: Some(proto::LogSettings {
                skip_static_access_logs: Some(true),
                static_suffixes: static_suffixes(),
            }),
            ..Default::default()
        })
        .unwrap();
    assert!(should_skip_access_log(
        &agent,
        &skip_pending("/assets/logo.png?ver=1", false)
    ));
    // …but a request that triggered a rule is always logged…
    assert!(!should_skip_access_log(
        &agent,
        &skip_pending("/assets/logo.png", true)
    ));
    // …as are non-static paths…
    assert!(!should_skip_access_log(
        &agent,
        &skip_pending("/api/users", false)
    ));
    // …and an empty suffix list skips nothing.
    agent
        .rule_cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-2".to_string(),
            log_settings: Some(proto::LogSettings {
                skip_static_access_logs: Some(true),
                static_suffixes: Vec::new(),
            }),
            ..Default::default()
        })
        .unwrap();
    assert!(!should_skip_access_log(
        &agent,
        &skip_pending("/assets/logo.png", false)
    ));

    // Switch off: nothing is skipped again.
    agent
        .rule_cache
        .update_from_bundle(&proto::RuleBundle {
            site_id: "site-1".to_string(),
            config_hash: "hash-3".to_string(),
            log_settings: Some(proto::LogSettings {
                skip_static_access_logs: Some(false),
                static_suffixes: static_suffixes(),
            }),
            ..Default::default()
        })
        .unwrap();
    assert!(!should_skip_access_log(
        &agent,
        &skip_pending("/assets/logo.png", false)
    ));
}
