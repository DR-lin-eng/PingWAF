use super::*;

fn fixture() -> RateLimitRule {
    serde_json::from_value(serde_json::json!({
        "id": "rl-compatibility",
        "name": "Compatibility test",
        "expression": "",
        "characteristics": ["ip"],
        "period_seconds": 60,
        "threshold": 30,
        "action": "block",
        "mitigation_timeout_seconds": 300,
        "enabled": true,
        "priority": 100
    }))
    .unwrap()
}

/// Simulate the enabled field read by an older agent
/// that does not understand response counting.
#[derive(Deserialize)]
struct LegacyRule {
    enabled: bool,
}

#[test]
fn response_rate_cache_old_snapshot_defaults_to_request() {
    let rule = fixture();

    assert_eq!(rule.counting_mode, 0);
    assert!(rule.response_status_codes.is_empty());
    assert!(!rule.response_enabled);
    assert!(rule.is_enabled());
}

#[test]
fn response_rate_cache_enabled_response_is_legacy_safe() {
    let mut rule = fixture();

    rule.counting_mode = 1;
    rule.response_status_codes = vec![404];
    rule.enabled = false;
    rule.response_enabled = true;

    let bytes = serde_json::to_vec(&rule).unwrap();

    let legacy: LegacyRule = serde_json::from_slice(&bytes).unwrap();

    assert!(!legacy.enabled);

    let restored: RateLimitRule = serde_json::from_slice(&bytes).unwrap();

    assert!(restored.is_enabled());
    assert_eq!(restored.counting_mode, 1);
    assert_eq!(restored.response_status_codes, vec![404]);
}

#[test]
fn response_rate_cache_disabled_response_stays_disabled() {
    let mut rule = fixture();

    rule.counting_mode = 1;
    rule.response_status_codes = vec![404];
    rule.enabled = false;
    rule.response_enabled = false;

    assert!(!rule.is_enabled());
}

#[test]
fn response_rate_cache_unknown_mode_is_disabled() {
    let mut rule = fixture();

    rule.counting_mode = 99;
    rule.enabled = true;
    rule.response_enabled = true;

    assert!(!rule.is_enabled());
}

#[test]
fn response_rate_cache_request_mode_ignores_response_flag() {
    let mut rule = fixture();

    rule.enabled = false;
    rule.response_enabled = true;

    assert!(!rule.is_enabled());
}
