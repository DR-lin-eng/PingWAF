//! SeaORM entities for every table created by [`crate::migration`].
//!
//! Each table lives in an inner module named after the table (the shape
//! `DeriveEntityModel` generates: `Entity`, `Model`, `ActiveModel`, `Column`,
//! `Relation`). The inner modules are re-exported here under their singular
//! names so call sites read as `models::site::Entity` instead of
//! `models::sites::sites::Entity`.
//!
//! The inner module names necessarily match their file names (SeaORM's
//! `DeriveEntityModel` shape), so `module_inception` is expected here.
#![allow(clippy::module_inception)]

pub mod agent_blocked_ips;
pub mod agent_metrics;
pub mod agent_sites;
pub mod agents;
pub mod ai;
pub mod ai_crawl;
pub mod api_protection;
pub mod bot_protection;
pub mod cache_settings;
pub mod certificate_events;
pub mod certificate_links;
pub mod certificates;
pub mod challenge_settings;
pub mod config_backup_targets;
pub mod config_backups;
pub mod config_versions;
pub mod console_auth;
pub mod control_plane_boots;
pub mod control_plane_stops;
pub mod control_plane_tls;
pub mod defense_settings;
pub mod error_pages;
pub mod geo_rules;
pub mod host_samples;
pub mod instance_settings;
pub mod ip_access_rules;
pub mod ip_group_sites;
pub mod ip_groups;
pub mod log_retention;
pub mod login_histories;
pub mod mtls;
pub mod notifications;
pub mod oidc_providers;
pub mod origin_settings;
pub mod passkeys;
pub mod path_exceptions;
pub mod rate_limit_stats;
pub mod refresh_tokens;
pub mod rewrite_rules;
pub mod rule_subscriptions;
pub mod rules;
pub mod security_events;
pub mod site_basic_auth;
pub mod site_oidc;
pub mod site_visitors;
pub mod sites;
pub mod tls_settings;
pub mod tunnels;
pub mod users;
pub mod visitor_auth_states;
pub mod visitor_passkeys;
pub mod visitor_site_grants;
pub mod waf_settings;

pub use agent_blocked_ips::agent_blocked_ips as agent_blocked_ip;
pub use agent_metrics::agent_metrics as agent_metric;
pub use agents::{agent_status, agents as agent};
pub use ai::{
    ai_conversations as ai_conversation, ai_defaults,
    ai_messages as ai_message, ai_settings as ai_setting, message_role,
};
pub use ai_crawl::{site_ai_bot_policies, site_ai_crawl_settings};
pub use api_protection::{
    api_protection_settings as api_protection_setting,
    control_plane_access_logs as control_plane_access_log,
};
pub use certificates::site_certificates;
pub use config_backup_targets as config_backup_target;
pub use config_backups as config_backup;
pub use config_versions as config_version;
pub use console_auth::{
    console_auth_settings as console_auth_setting,
    console_oidc_codes as console_oidc_code,
    console_oidc_providers as console_oidc_provider,
    console_oidc_states as console_oidc_state,
    console_role_mappings as console_role_mapping,
    console_user_identities as console_user_identity,
};
pub use control_plane_boots::control_plane_boots as control_plane_boot;
pub use control_plane_stops::control_plane_stops as control_plane_stop;
pub use control_plane_tls::{
    control_plane_certificates as control_plane_certificate,
    source as tls_source,
};
pub use host_samples::host_samples as host_sample;
pub use instance_settings::instance_settings as instance_setting;
pub use login_histories::{geo_source, login_history};
pub use mtls::{
    ca_source, client_cert_status, mtls_cas as mtls_ca,
    mtls_client_certificates as mtls_client_certificate,
};
pub use notifications::{
    channel_kind, event_type, notification_channels as notification_channel,
    notification_events as notification_event, severity,
};
pub use oidc_providers::oidc_providers as oidc_provider;
pub use passkeys::{
    passkey_credentials as passkey_credential, passkey_states as passkey_state,
};
pub use refresh_tokens::refresh_token;
pub use rules::{
    action, cache_rules, characteristic, mode, rate_limit_rules, rule_groups,
    rules as rule,
};
pub use security_events::{
    access_logs as access_log, security_events as security_event,
};
pub use site_visitors::site_visitors as site_visitor;
pub use sites::{
    acme_challenge, pq_mode, route_match_type, site_routes, site_ssl,
    site_status, site_upstream_pools, site_upstreams, sites as site,
    tls_version, trusted_header, upstream_pq_mode, ResponseReplaceConfig,
    ResponseReplaceRule,
};
pub use tunnels::{
    tunnel_connectors as tunnel_connector, tunnel_sessions as tunnel_session,
    tunnel_settings as tunnel_setting, tunnel_status,
};
pub use users::{
    api_keys as api_key, auth_source, permission, role, users as user,
};
pub use visitor_auth_states::visitor_auth_states as visitor_auth_state;
pub use visitor_passkeys::{
    visitor_passkey_states as visitor_passkey_state,
    visitor_passkeys as visitor_passkey,
};
pub use visitor_site_grants::visitor_site_grants as visitor_site_grant;

/// Convenience alias used across the API and gRPC layers.
pub type DbErr = sea_orm::DbErr;
