//! Read the rule and routing rows needed to assemble one bundle.

use super::*;

/// Loads the WAF rule rows of a site, ordered by priority then name so that the
/// fingerprint does not change between otherwise identical configurations.
pub(super) async fn load_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rule::Model>, sea_orm::DbErr> {
    rule::Entity::find()
        .filter(rule::Column::SiteId.eq(site_id))
        .order_by_asc(rule::Column::Priority)
        .order_by_asc(rule::Column::Name)
        .all(db)
        .await
}

pub(super) async fn load_rule_groups(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rule_groups::Model>, sea_orm::DbErr> {
    rule_groups::Entity::find()
        .filter(rule_groups::Column::SiteId.eq(site_id))
        .order_by_asc(rule_groups::Column::Priority)
        .all(db)
        .await
}

pub(super) async fn load_rate_limits(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rate_limit_rules::Model>, sea_orm::DbErr> {
    rate_limit_rules::Entity::find()
        .filter(rate_limit_rules::Column::SiteId.eq(site_id))
        .order_by_asc(rate_limit_rules::Column::Priority)
        .all(db)
        .await
}

pub(super) async fn load_cache_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<cache_rules::Model>, sea_orm::DbErr> {
    cache_rules::Entity::find()
        .filter(cache_rules::Column::SiteId.eq(site_id))
        // The console numbers the list in this order; without an explicit
        // ORDER BY PostgreSQL is free to return rows in any order, so the
        // number would not match the data plane's first-match evaluation.
        .order_by_asc(cache_rules::Column::Name)
        .order_by_asc(cache_rules::Column::Id)
        .all(db)
        .await
}

pub(super) async fn load_upstreams(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<site_upstreams::Model>, sea_orm::DbErr> {
    site_upstreams::Entity::find()
        .filter(site_upstreams::Column::SiteId.eq(site_id))
        .order_by_desc(site_upstreams::Column::Weight)
        .all(db)
        .await
}

pub(super) async fn load_pools(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<site_upstream_pools::Model>, sea_orm::DbErr> {
    site_upstream_pools::Entity::find()
        .filter(site_upstream_pools::Column::SiteId.eq(site_id))
        .order_by_desc(site_upstream_pools::Column::IsDefault)
        .order_by_asc(site_upstream_pools::Column::CreatedAt)
        .all(db)
        .await
}

pub(super) async fn load_routes(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<site_routes::Model>, sea_orm::DbErr> {
    site_routes::Entity::find()
        .filter(site_routes::Column::SiteId.eq(site_id))
        .order_by_desc(site_routes::Column::Priority)
        .order_by_asc(site_routes::Column::CreatedAt)
        .all(db)
        .await
}

/// Enabled path exceptions for a site, in a stable order so the pushed bundle
/// hash only changes when the rules do.
pub(super) async fn load_path_exceptions(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<path_exceptions::Model>, sea_orm::DbErr> {
    path_exceptions::Entity::find()
        .filter(path_exceptions::Column::SiteId.eq(site_id))
        .filter(path_exceptions::Column::Enabled.eq(true))
        .order_by_asc(path_exceptions::Column::Path)
        .order_by_asc(path_exceptions::Column::Id)
        .all(db)
        .await
}

pub(super) fn path_match_type(raw: &str) -> i32 {
    match raw {
        "exact" => PathMatchType::PathMatchExact as i32,
        "wildcard" => PathMatchType::PathMatchWildcard as i32,
        // Unknown values (a row written by a newer control plane) fall back to
        // prefix, matching what an older agent does with the enum value.
        "regex" => PathMatchType::PathMatchRegex as i32,
        _ => PathMatchType::PathMatchPrefix as i32,
    }
}

pub(super) fn path_exceptions_to_proto(
    rows: &[path_exceptions::Model],
) -> Vec<PathException> {
    rows.iter()
        .map(|row| PathException {
            id: row.id.to_string(),
            path: row.path.clone(),
            match_type: path_match_type(&row.match_type),
            skip_layers: row.skip_layers.clone(),
            enabled: row.enabled,
            log_hits: row.log_hits,
            note: row.note.clone().unwrap_or_default(),
        })
        .collect()
}

pub(super) async fn load_ip_access_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<ip_access_rules::Model>, sea_orm::DbErr> {
    ip_access_rules::Entity::find()
        .filter(ip_access_rules::Column::SiteId.eq(site_id))
        .filter(ip_access_rules::Column::Enabled.eq(true))
        .order_by_asc(ip_access_rules::Column::Priority)
        .all(db)
        .await
}

/// Loads the enabled IP groups referenced by the given access rules.
///
/// Group-backed rules expand against these rows at bundle time, so a group
/// update reaches agents without touching the rules themselves.
pub(super) async fn load_referenced_groups(
    db: &DatabaseConnection,
    rules: &[ip_access_rules::Model],
) -> Result<HashMap<Uuid, ip_groups::Model>, sea_orm::DbErr> {
    let ids: Vec<Uuid> = rules.iter().filter_map(|r| r.group_id).collect();
    load_enabled_groups(db, ids).await
}

/// Loads the enabled IP groups gating the given routes. A group that is
/// missing or disabled expands to nothing, which drops the route from the
/// pushed config — the API refuses such writes, so this only happens after an
/// out-of-band change.
pub(super) async fn load_route_groups(
    db: &DatabaseConnection,
    routes: &[site_routes::Model],
) -> Result<HashMap<Uuid, ip_groups::Model>, sea_orm::DbErr> {
    let ids: Vec<Uuid> = routes.iter().filter_map(|r| r.ip_group_id).collect();
    load_enabled_groups(db, ids).await
}

pub(super) async fn load_enabled_groups(
    db: &DatabaseConnection,
    ids: Vec<Uuid>,
) -> Result<HashMap<Uuid, ip_groups::Model>, sea_orm::DbErr> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = ip_groups::Entity::find()
        .filter(ip_groups::Column::Enabled.eq(true))
        .filter(ip_groups::Column::Id.is_in(ids))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|g| (g.id, g)).collect())
}

pub(super) async fn load_geo_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<geo_rules::Model>, sea_orm::DbErr> {
    geo_rules::Entity::find()
        .filter(geo_rules::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

pub(super) async fn load_challenge_settings(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<challenge_settings::Model>, sea_orm::DbErr> {
    challenge_settings::Entity::find()
        .filter(challenge_settings::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

pub(super) async fn load_waf_settings(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<waf_settings::Model>, sea_orm::DbErr> {
    waf_settings::Entity::find()
        .filter(waf_settings::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

pub(super) async fn load_basic_auth(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<site_basic_auth::Model>, sea_orm::DbErr> {
    site_basic_auth::Entity::find()
        .filter(site_basic_auth::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

pub(super) async fn load_oidc(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<site_oidc::Model>, sea_orm::DbErr> {
    site_oidc::Entity::find()
        .filter(site_oidc::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

/// The site's gate together with the provider it points at.
///
/// Two reads rather than a join: the provider is a single row by primary key
/// and this runs once per site per config push, so the second query is
/// cheaper than the machinery a join would add to the entity.
pub(super) async fn load_oidc_with_provider(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<
    (Option<site_oidc::Model>, Option<oidc_provider::Model>),
    sea_orm::DbErr,
> {
    let row = load_oidc(db, site_id).await?;
    let provider = match row.as_ref().and_then(|row| row.provider_id) {
        Some(provider_id) => {
            oidc_provider::Entity::find_by_id(provider_id)
                .one(db)
                .await?
        },
        None => None,
    };
    Ok((row, provider))
}

pub(super) async fn load_rewrite_rules(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<rewrite_rules::Model>, sea_orm::DbErr> {
    rewrite_rules::Entity::find()
        .filter(rewrite_rules::Column::SiteId.eq(site_id))
        .filter(rewrite_rules::Column::Enabled.eq(true))
        .order_by_asc(rewrite_rules::Column::Priority)
        .all(db)
        .await
}

/// Loads the enabled global error pages.
///
/// Error pages are deployment-wide, so every site's bundle carries the same
/// list; the data plane picks the template matching the status code it is about
/// to return.
pub(super) async fn load_error_pages(
    db: &DatabaseConnection,
) -> Result<Vec<error_pages::Model>, sea_orm::DbErr> {
    error_pages::Entity::find()
        .filter(error_pages::Column::Enabled.eq(true))
        .order_by_asc(error_pages::Column::StatusCode)
        .all(db)
        .await
}
