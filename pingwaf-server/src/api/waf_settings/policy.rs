//! Translate the legacy JSON column to independently editable API
//! properties without requiring a new SeaORM migration for an additive option.

use pingwaf_proto::{
    HttpDefense, RandomPathConfig, RandomPathPolicy, WafAutoBan,
};

/// Keep the new control separate from HttpDefense: an older server that
/// rejects unknown nested fields must still be able to apply that policy.
pub(crate) fn read_random_path(
    value: &serde_json::Value,
) -> Option<RandomPathPolicy> {
    let policy: RandomPathPolicy =
        serde_json::from_value(value.get("random_path_cc")?.clone()).ok()?;
    policy.valid().then_some(policy)
}

pub(super) fn write_random_path(
    stored: &mut serde_json::Value,
    config: RandomPathConfig,
) {
    if read_random_path(stored)
        .is_some_and(|old| old.config.as_ref() == Some(&config))
    {
        return;
    }
    if config == RandomPathConfig::disabled() {
        if let Some(object) = stored.as_object_mut() {
            object.remove("random_path_cc");
        }
    } else {
        stored["random_path_cc"] = serde_json::json!(RandomPathPolicy {
            config: Some(config),
            revision: chrono::Utc::now().timestamp_micros(),
        });
    }
}

pub(crate) fn llm_gateway_enabled(value: &serde_json::Value) -> bool {
    value
        .get("llm_gateway_enabled")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
}

pub(super) fn write_llm_gateway(stored: &mut serde_json::Value, enabled: bool) {
    if enabled {
        stored["llm_gateway_enabled"] = true.into();
    } else if let Some(object) = stored.as_object_mut() {
        object.remove("llm_gateway_enabled");
    }
}

pub(crate) fn read_auto_ban(value: &serde_json::Value) -> WafAutoBan {
    serde_json::from_value::<WafAutoBan>(value.clone())
        .ok()
        .filter(WafAutoBan::is_valid)
        .unwrap_or(WafAutoBan::RECOMMENDED)
}

pub(crate) fn read_http_defense(
    value: &serde_json::Value,
) -> Option<HttpDefense> {
    let Some(extension) = value.get("http_defense") else {
        return Some(HttpDefense::default());
    };
    serde_json::from_value::<HttpDefense>(extension.clone())
        .ok()
        .filter(|d| d.validate().is_ok())
}

/// Keep the JSON readable by migration-132 servers. Only rewrite the
/// fields actually patched, preserving other extensions and older settings.
pub(super) fn merge_policy(
    mut stored: serde_json::Value,
    ban: Option<WafAutoBan>,
    defense: Option<HttpDefense>,
) -> serde_json::Value {
    if !stored.is_object() {
        stored = serde_json::json!(WafAutoBan::RECOMMENDED);
    }
    if let Some(ban) = ban {
        stored["enabled"] = ban.enabled.into();
        stored["threshold"] = ban.threshold.into();
        stored["window_secs"] = ban.window_secs.into();
        stored["duration_secs"] = ban.duration_secs.into();
    }
    if let Some(defense) = defense {
        if defense == HttpDefense::default() {
            if let Some(object) = stored.as_object_mut() {
                object.remove("http_defense");
            }
        } else {
            stored["http_defense"] = serde_json::json!(defense);
        }
    }
    stored
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_readers_see_their_policy_and_partial_updates_preserve_the_extension()
    {
        let old = serde_json::json!(WafAutoBan::LEGACY);
        assert_eq!(read_http_defense(&old), Some(HttpDefense::default()));
        let defense = HttpDefense {
            errors: Some(pingwaf_proto::ErrorShield {
                mode: "monitor".into(),
                include_success: false,
            }),
            ..Default::default()
        };
        let stored = merge_policy(old.clone(), None, Some(defense.clone()));
        assert_eq!(
            serde_json::from_value::<WafAutoBan>(stored.clone()).unwrap(),
            WafAutoBan::LEGACY
        );
        let stored = merge_policy(stored, Some(WafAutoBan::RECOMMENDED), None);
        assert_eq!(read_http_defense(&stored), Some(defense));
        assert_eq!(read_auto_ban(&stored), WafAutoBan::RECOMMENDED);
        let downgraded = merge_policy(
            stored,
            Some(WafAutoBan::LEGACY),
            Some(HttpDefense::default()),
        );
        assert_eq!(downgraded, old);
    }

    #[test]
    fn gateway_is_opt_in_and_reversible_across_policy_updates() {
        let mut stored = serde_json::json!(WafAutoBan::LEGACY);
        assert!(!llm_gateway_enabled(&stored));
        stored["llm_gateway_enabled"] = "true".into();
        assert!(!llm_gateway_enabled(&stored));
        write_llm_gateway(&mut stored, true);
        assert_eq!(read_auto_ban(&stored), WafAutoBan::LEGACY);
        let mut updated =
            merge_policy(stored, Some(WafAutoBan::RECOMMENDED), None);
        assert!(llm_gateway_enabled(&updated));
        write_llm_gateway(&mut updated, false);
        assert_eq!(updated, serde_json::json!(WafAutoBan::RECOMMENDED));
    }

    #[test]
    fn random_path_is_independent_of_http_and_legacy_policy_replacements() {
        let old = serde_json::json!(WafAutoBan::LEGACY);
        let mut json = old.clone();
        let mut policy = RandomPathConfig::disabled();
        policy.mode = "block".into();
        write_random_path(&mut json, policy.clone());
        let original = read_random_path(&json).unwrap();
        assert_eq!(read_auto_ban(&json), WafAutoBan::LEGACY);
        assert_eq!(read_http_defense(&json), Some(HttpDefense::default()));
        let mut json = merge_policy(
            json,
            Some(WafAutoBan::RECOMMENDED),
            Some(HttpDefense::default()),
        );
        write_random_path(&mut json, policy);
        assert_eq!(read_random_path(&json), Some(original));
        assert_eq!(read_auto_ban(&json), WafAutoBan::RECOMMENDED);
        json["random_path_cc"]["config"]["min_sources"] = serde_json::json!(77);
        assert!(read_random_path(&json).is_none());
        write_random_path(&mut json, RandomPathConfig::disabled());
        assert_eq!(json, serde_json::json!(WafAutoBan::RECOMMENDED));
    }
}
