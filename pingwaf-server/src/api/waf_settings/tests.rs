use super::*;
use crate::api::error::ApiError;

#[test]
fn normalise_list_trims_lowercases_and_deduplicates() {
    let out = normalise_list(
        &[" SQLI ".into(), "sqli".into(), "SSTI".into(), "".into()],
        &CATEGORIES,
        "monitor_categories",
    )
    .unwrap();
    assert_eq!(out, vec!["sqli", "ssti"]);
}

#[test]
fn normalise_rule_ids_keeps_case_and_validates() {
    let out = normalise_rule_ids(
        &[" PINGWAF-1010 ".into(), "PINGWAF-1010".into()],
        "monitor_managed_rules",
    )
    .unwrap();
    assert_eq!(out, vec!["PINGWAF-1010"]);

    let err =
        normalise_rule_ids(&["PINGWAF-9999".into()], "monitor_managed_rules")
            .unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)));
    assert!(err.to_string().contains("PINGWAF-9999"));
}

#[test]
fn normalise_list_rejects_unknown_values() {
    let err = normalise_list(
        &["sqli".into(), "bogus".into()],
        &CATEGORIES,
        "monitor_categories",
    )
    .unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)));
    assert!(err.to_string().contains("bogus"));
}

#[test]
fn normalise_mode_trims_and_validates() {
    assert_eq!(normalise_mode(" Block ").unwrap(), "block");
    assert_eq!(normalise_mode("MONITOR").unwrap(), "monitor");
    assert_eq!(normalise_mode("off").unwrap(), "off");

    let err = normalise_mode("bogus").unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)));
    assert!(err.to_string().contains("bogus"));
    // D25: the rejection names every legal value so a caller can fix the
    // request without reading the source.
    assert!(err.to_string().contains("off|monitor|block"), "{err}");
}

#[test]
fn enforce_is_rejected_with_the_legal_enum() {
    // `enforce` is what the console copy calls the blocking mode; it was
    // never an API value. The 400 must say which value does the job.
    let err = normalise_mode("enforce").unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)));
    let message = err.to_string();
    assert!(message.contains("off|monitor|block"), "{message}");
    assert!(message.contains("use 'block'"), "{message}");
}

fn row_with_timeout(secs: i32) -> waf_settings::Model {
    waf_settings::Model {
        id: Uuid::new_v4(),
        site_id: Uuid::new_v4(),
        waf_enabled: true,
        mode: crate::models::mode::MONITOR.to_string(),
        paranoia_level: 2,
        advanced_mode: false,
        monitor_categories: Vec::new(),
        monitor_stacks: Vec::new(),
        monitor_managed_rules: Vec::new(),
        body_stage_timeout_secs: secs,
        auto_ban: serde_json::json!(WafAutoBan::RECOMMENDED),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

#[test]
fn body_stage_timeout_defaults_to_30() {
    // A row that predates the column (0 after a hand-rolled read) and a
    // lazily created row both report the data-plane default.
    assert_eq!(
        clamp_body_stage_timeout_secs(0),
        DEFAULT_BODY_STAGE_TIMEOUT_SECS
    );
    assert_eq!(DEFAULT_BODY_STAGE_TIMEOUT_SECS, 30);
    let response = WafSettingsResponse::from(row_with_timeout(0));
    assert_eq!(response.body_stage_timeout_secs, 30);
}

#[test]
fn body_stage_timeout_zero_resets_to_the_default() {
    // H2: `0` is the documented "unset / reset to the default" input in the
    // proto comment, the dashboard and the API. Sending it must be a 200
    // that reports (and stores) 30, not a 400 that contradicts the docs.
    assert_eq!(
        validate_body_stage_timeout_secs(0).unwrap(),
        DEFAULT_BODY_STAGE_TIMEOUT_SECS
    );
    assert_eq!(validate_body_stage_timeout_secs(0).unwrap(), 30);
    // A row that carries the normalised 0 reports the default too.
    assert_eq!(
        WafSettingsResponse::from(row_with_timeout(
            validate_body_stage_timeout_secs(0).unwrap()
        ))
        .body_stage_timeout_secs,
        30
    );
}

#[test]
fn body_stage_timeout_accepts_the_documented_range() {
    // Both in-range ends (1 and 30) are legal and stored verbatim.
    assert_eq!(validate_body_stage_timeout_secs(1).unwrap(), 1);
    assert_eq!(validate_body_stage_timeout_secs(30).unwrap(), 30);
    assert_eq!(
        WafSettingsResponse::from(row_with_timeout(1)).body_stage_timeout_secs,
        1
    );
    assert_eq!(
        WafSettingsResponse::from(row_with_timeout(30)).body_stage_timeout_secs,
        30
    );
}

#[test]
fn body_stage_timeout_rejects_values_outside_the_range() {
    // Only `0..=30` is accepted; `31`/`-1` (and anything wilder) is a 400.
    for bad in [31, -1, -30, i32::MIN, i32::MAX] {
        let err = validate_body_stage_timeout_secs(bad).unwrap_err();
        assert!(
            matches!(err, ApiError::BadRequest(_)),
            "{bad} must be a bad request, got {err:?}"
        );
        let message = err.to_string();
        assert!(message.contains("between 0 and 30"), "{bad}: {message}");
        assert!(
            message.contains("0 resets to the default"),
            "{bad}: {message}"
        );
    }
}

#[test]
fn body_stage_timeout_response_clamps_out_of_band_rows() {
    // The column is bounded by the API, but a row edited behind its back
    // must not report a window the data plane would never run with.
    assert_eq!(
        WafSettingsResponse::from(row_with_timeout(31)).body_stage_timeout_secs,
        30
    );
    assert_eq!(
        WafSettingsResponse::from(row_with_timeout(-1)).body_stage_timeout_secs,
        30
    );
}

#[test]
fn the_whitelists_cover_every_engine_name() {
    // Every whitelisted name must be parseable by the engine, so a value
    // accepted by the API is never silently ignored by the data plane.
    for name in CATEGORIES {
        assert!(
            pingwaf_waf::CategorySet::parse_name(name).is_some(),
            "{name} not parseable by CategorySet"
        );
    }
    for name in STACKS {
        assert!(
            pingwaf_waf::StackSet::parse_name(name).is_some(),
            "{name} not parseable by StackSet"
        );
    }
}
