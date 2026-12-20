use super::*;
use crate::models::route_match_type;

mod certificates;
mod delivery;
mod origins;
mod protection;
mod response_rates;

fn ip_group_model(id: Uuid, ranges: &[&str]) -> ip_groups::Model {
    ip_groups::Model {
        id,
        name: "group".into(),
        group_key: "group-test".into(),
        description: None,
        ip_ranges: ranges.iter().map(|r| r.to_string()).collect(),
        action: "allow".into(),
        is_global: false,
        apply_access: true,
        subscription_kind: None,
        subscription_enabled: true,
        source_url: None,
        sync_interval_minutes: None,
        last_synced_at: None,
        last_sync_error: None,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}
