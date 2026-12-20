//! Translate the legacy JSON column to two independently editable API
//! properties without requiring a new SeaORM migration for an additive option.

use pingwaf_proto::{HttpDefense, WafAutoBan};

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
}
