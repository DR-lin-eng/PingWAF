//! WAF rule management: rule groups and the rules inside them.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Json;
use axum::Router;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set,
    TransactionTrait,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::common::{
    load_site_read, load_site_write, non_empty, parse_uuid, Page, Pagination,
};
use crate::api::error::ApiError;
use crate::api::sites::touch_site;
use crate::api::state::AppState;
use crate::api::validation::validate_waf_expression;
use crate::auth::AuthUser;
use crate::grpc::notify_config_changed;
use crate::models::{action, mode, rule, rule_groups};

/// Maximum number of rows a list endpoint returns.
const MAX_TAGS: usize = 32;
/// Phases a rule group may run in.
const PHASES: [&str; 3] = ["request", "response", "custom"];

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(flatten)]
    pub pagination: Pagination,
    pub group_id: Option<String>,
    pub enabled: Option<bool>,
    pub search: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default = "default_phase")]
    pub phase: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_phase() -> String {
    "request".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateGroupRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub phase: Option<String>,
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Rejecting unknown keys keeps a read-modify-write client honest: echoing a
/// server-owned field back (for example `managed_rule_id`) or a typo used to be
/// dropped silently, which looked like a successful edit that changed nothing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRuleRequest {
    pub name: String,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub expression: String,
    /// Scoped exception that skips only this specific managed or custom rule.
    #[serde(default)]
    pub skip_rule_id: Option<String>,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_severity")]
    pub severity: i32,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub priority: i32,
}

fn default_action() -> String {
    action::BLOCK.to_string()
}

fn default_severity() -> i32 {
    3
}

/// Default for a rule created without `mode`.
///
/// `block` is the enforcing value of the `off` | `monitor` | `block` enum —
/// there is no `enforce` alias — and it matches what the console's
/// "Prevention" label means.
fn default_mode() -> String {
    mode::BLOCK.to_string()
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct UpdateRuleRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    /// Setting this to `null` explicitly detaches the rule from its group.
    #[serde(default)]
    pub clear_group: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub expression: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub severity: Option<i32>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub priority: Option<i32>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/sites/{site_id}/rule-groups",
            get(list_groups).post(create_group),
        )
        .route(
            "/sites/{site_id}/rule-groups/{group_id}",
            put(update_group).delete(delete_group),
        )
        .route("/sites/{site_id}/rules", get(list_rules).post(create_rule))
        .route(
            "/sites/{site_id}/rules/{rule_id}",
            get(show_rule).put(update_rule).delete(delete_rule),
        )
        .route(
            "/sites/{site_id}/waf/defaults",
            axum::routing::post(seed_defaults),
        )
}

/// `POST /api/v1/sites/{site_id}/waf/defaults`
///
/// Re-adds any built-in rule that is missing from the site. Rules the operator
/// edited or deleted are left as they are — only absent ones come back.
async fn seed_defaults(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_write(&state.db, id, &current).await?;

    let inserted = crate::defaults::seed_waf_defaults(&state.db, id).await?;
    tracing::info!(site_id = %id, inserted, "built-in WAF rules restored");

    if inserted > 0 {
        touch_site(&state, id).await?;
        notify_config_changed(&state, id, Some(&current.email)).await;
    }

    Ok(Json(serde_json::json!({
        "inserted": inserted,
        "total": crate::defaults::waf_rules().len(),
    })))
}

/// Rejects an unknown rule mode, naming the whole enum.
///
/// `enforce` is the word operators (and old UI copy) reach for, but the API
/// value that enforces is `block`. A bare "unknown mode 'enforce'" left them
/// guessing, so the rejection lists `off` | `monitor` | `block` and spells the
/// confusion out when it recognises the near-miss.
pub(crate) fn validate_mode(rule_mode: &str) -> Result<(), ApiError> {
    if mode::is_valid(rule_mode) {
        return Ok(());
    }
    let hint = if matches!(
        rule_mode,
        "enforce" | "enforcement" | "prevent" | "prevention"
    ) {
        " ('enforce' is not an API value: use 'block' to enforce)"
    } else {
        ""
    };
    Err(ApiError::BadRequest(format!(
        "unknown mode '{rule_mode}'; allowed: {}{hint}",
        mode::ALL.join("|")
    )))
}

/// Validates and normalises a tag list.
fn normalise_tags(tags: &[String]) -> Result<Vec<String>, ApiError> {
    if tags.len() > MAX_TAGS {
        return Err(ApiError::BadRequest(format!(
            "a rule may carry at most {MAX_TAGS} tags"
        )));
    }
    let mut out = Vec::with_capacity(tags.len());
    for tag in tags {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 64 {
            return Err(ApiError::BadRequest(
                "tags must be at most 64 characters".to_string(),
            ));
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn validate_group(name: &str, phase: &str) -> Result<(), ApiError> {
    if name.trim().is_empty() || name.len() > 100 {
        return Err(ApiError::BadRequest(
            "group name must be 1-100 characters".to_string(),
        ));
    }
    if !PHASES.contains(&phase) {
        return Err(ApiError::BadRequest(format!(
            "unknown phase '{phase}'; expected one of request, response, custom"
        )));
    }
    Ok(())
}

/// Rejects action/mode pairs whose runtime meaning contradicts the label the
/// operator sees. `allow` short-circuits before every block rule, so pairing it
/// with `mode=block` promises enforcement that can never happen.
pub(crate) fn validate_action_mode(
    rule_action: &str,
    rule_mode: &str,
) -> Result<(), ApiError> {
    if rule_action != action::ALLOW {
        return Ok(());
    }
    match rule_mode {
        mode::MONITOR => Ok(()),
        mode::BLOCK => Err(ApiError::BadRequest(
            "action 'allow' cannot use mode 'block': an allow rule always \
             passes the request, so the block mode would never apply; use \
             'monitor'"
                .to_string(),
        )),
        mode::OFF => Err(ApiError::BadRequest(
            "action 'allow' cannot use mode 'off': off disables the rule and \
             its whitelist exemption, so later block rules run again; use \
             'monitor' to keep the allow rule active"
                .to_string(),
        )),
        _ => Ok(()),
    }
}

pub(crate) fn validate_rule(
    name: &str,
    expression: &str,
    rule_action: &str,
    rule_mode: &str,
    severity: i32,
) -> Result<(), ApiError> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(ApiError::BadRequest(
            "rule name must be 1-200 characters".to_string(),
        ));
    }
    // The length ceiling and the parser live in `validation`, shared with the
    // rate-limit and certificate paths: one implementation, so an update path
    // cannot drift away from its create counterpart (2026-10-19 audit).
    validate_waf_expression(expression, rule_action)?;
    if !action::is_valid(rule_action) {
        return Err(ApiError::BadRequest(format!(
            "unknown action '{rule_action}'"
        )));
    }
    validate_mode(rule_mode)?;
    validate_action_mode(rule_action, rule_mode)?;
    if !(1..=5).contains(&severity) {
        return Err(ApiError::BadRequest(
            "severity must be between 1 and 5".to_string(),
        ));
    }
    Ok(())
}

/// `GET /api/v1/sites/{site_id}/rule-groups`
async fn list_groups(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<rule_groups::Model>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;
    let pagination = query.pagination.normalise();

    let paginator = rule_groups::Entity::find()
        .filter(rule_groups::Column::SiteId.eq(id))
        .order_by_asc(rule_groups::Column::Priority)
        .order_by_asc(rule_groups::Column::Name)
        .paginate(&state.db, pagination.limit());

    let total = paginator.num_items().await?;
    let rows = paginator.fetch_page(pagination.index()).await?;
    Ok(Json(Page::new(rows, total, pagination)))
}

/// `POST /api/v1/sites/{site_id}/rule-groups`
async fn create_group(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Json(payload): Json<CreateGroupRequest>,
) -> Result<Response, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_write(&state.db, id, &current).await?;
    validate_group(&payload.name, &payload.phase)?;

    let timestamp = chrono::Utc::now();
    let model = rule_groups::ActiveModel {
        id: Set(Uuid::new_v4()),
        site_id: Set(id),
        name: Set(payload.name.trim().to_string()),
        phase: Set(payload.phase),
        priority: Set(payload.priority),
        enabled: Set(payload.enabled),
        created_at: Set(timestamp),
        updated_at: Set(timestamp),
    }
    .insert(&state.db)
    .await?;

    tracing::info!(site_id = %id, group_id = %model.id, "rule group created");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok((StatusCode::CREATED, Json(model)).into_response())
}

/// `PUT /api/v1/sites/{site_id}/rule-groups/{group_id}`
async fn update_group(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, group_id)): Path<(String, String)>,
    Json(payload): Json<UpdateGroupRequest>,
) -> Result<Json<rule_groups::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    let target = parse_uuid(&group_id, "group id")?;
    load_site_write(&state.db, id, &current).await?;

    let row = find_group(&state, id, target).await?;
    let mut active: rule_groups::ActiveModel = row.into();
    if let Some(name) = non_empty(&payload.name) {
        active.name = Set(name);
    }
    if let Some(phase) = non_empty(&payload.phase) {
        if !PHASES.contains(&phase.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "unknown phase '{phase}'"
            )));
        }
        active.phase = Set(phase);
    }
    if let Some(priority) = payload.priority {
        active.priority = Set(priority);
    }
    if let Some(enabled) = payload.enabled {
        active.enabled = Set(enabled);
    }
    active.updated_at = Set(chrono::Utc::now());

    let updated = active.update(&state.db).await?;
    tracing::info!(site_id = %id, group_id = %target, "rule group updated");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok(Json(updated))
}

/// `DELETE /api/v1/sites/{site_id}/rule-groups/{group_id}`
async fn delete_group(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, group_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    let target = parse_uuid(&group_id, "group id")?;
    load_site_write(&state.db, id, &current).await?;
    find_group(&state, id, target).await?;

    // Rules are cascade-deleted by `fk_rules_group_id`, which would take the
    // built-in overrides in the group with them.
    let managed_overrides = rule::Entity::find()
        .filter(rule::Column::SiteId.eq(id))
        .filter(rule::Column::GroupId.eq(target))
        .filter(rule::Column::ManagedRuleId.is_not_null())
        .count(&state.db)
        .await?;
    if managed_overrides > 0 {
        return Err(ApiError::BadRequest(
            "this group holds rules that control built-in managed rules and \
             cannot be deleted; disable the group or the individual rules \
             instead"
                .to_string(),
        ));
    }

    rule_groups::Entity::delete_by_id(target)
        .exec(&state.db)
        .await?;

    tracing::info!(site_id = %id, group_id = %target, "rule group deleted");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `GET /api/v1/sites/{site_id}/rules`
#[derive(serde::Serialize)]
struct RuleView {
    #[serde(flatten)]
    rule: rule::Model,
    skip_rule_name: Option<String>,
}

/// Resolve every custom target on this page in one site-scoped query. The
/// linked name follows renames, and an orphaned exception remains identifiable.
async fn rule_target_names(
    db: &DatabaseConnection,
    site_id: Uuid,
    rows: &[rule::Model],
) -> Result<HashMap<String, String>, ApiError> {
    let mut ids = HashSet::new();
    let mut managed = false;
    for target in rows.iter().filter_map(|row| row.skip_rule_id.as_deref()) {
        if let Ok(id) = Uuid::parse_str(target) {
            ids.insert(id);
        } else if target.starts_with("PINGWAF-") {
            managed = true;
        }
    }

    let mut names = HashMap::new();
    if !ids.is_empty() {
        let targets: Vec<(Uuid, String)> = rule::Entity::find()
            .filter(rule::Column::SiteId.eq(site_id))
            .filter(rule::Column::Id.is_in(ids))
            .select_only()
            .column(rule::Column::Id)
            .column(rule::Column::Name)
            .into_tuple()
            .all(db)
            .await?;
        names.extend(
            targets.into_iter().map(|(id, name)| (id.to_string(), name)),
        );
    }
    if managed {
        names.extend(
            pingwaf_waf::managed_rule_catalogue(pingwaf_waf::WafLevel::Strict)
                .into_iter()
                .map(|target| (target.id, target.name)),
        );
    }

    Ok(names)
}

impl RuleView {
    fn new(rule: rule::Model, names: &HashMap<String, String>) -> Self {
        let skip_rule_name = rule
            .skip_rule_id
            .as_ref()
            .and_then(|id| names.get(id).cloned());
        Self {
            rule,
            skip_rule_name,
        }
    }
}

async fn list_rules(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<RuleView>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;
    let pagination = query.pagination.normalise();

    let mut condition = Condition::all().add(rule::Column::SiteId.eq(id));
    if let Some(group) = non_empty(&query.group_id) {
        condition = condition
            .add(rule::Column::GroupId.eq(parse_uuid(&group, "group id")?));
    }
    if let Some(enabled) = query.enabled {
        condition = condition.add(rule::Column::Enabled.eq(enabled));
    }
    if let Some(search) = non_empty(&query.search) {
        let pattern = format!("%{}%", search.to_lowercase());
        condition = condition.add(
            Condition::any()
                .add(rule::Column::Name.like(&pattern))
                .add(rule::Column::Expression.like(&pattern)),
        );
    }

    let paginator = rule::Entity::find()
        .filter(condition)
        .order_by_asc(rule::Column::Priority)
        .order_by_asc(rule::Column::Name)
        .paginate(&state.db, pagination.limit());

    let total = paginator.num_items().await?;
    let rows = paginator.fetch_page(pagination.index()).await?;
    let names = rule_target_names(&state.db, id, &rows).await?;
    let views = rows
        .into_iter()
        .map(|row| RuleView::new(row, &names))
        .collect();
    Ok(Json(Page::new(views, total, pagination)))
}

fn validate_rule_exception(
    rule_action: &str,
    rule_mode: &str,
) -> Result<(), ApiError> {
    if rule_action != action::LOG || rule_mode != mode::MONITOR {
        return Err(ApiError::BadRequest(
            "a rule exception requires action=log and mode=monitor".into(),
        ));
    }
    Ok(())
}

async fn check_exception_agents(
    state: &AppState,
    site_id: Uuid,
) -> Result<(), ApiError> {
    use crate::api::capabilities::{
        ensure_scope_supported, WAF_RULE_EXCEPTION_REQUIREMENT,
    };
    ensure_scope_supported(
        &state.db,
        site_id,
        &[WAF_RULE_EXCEPTION_REQUIREMENT],
    )
    .await
}

async fn resolve_exception_target(
    state: &AppState,
    site_id: Uuid,
    rule_id: &str,
) -> Result<String, ApiError> {
    if let Ok(id) = Uuid::parse_str(rule_id) {
        let target = find_rule(state, site_id, id).await?;
        if target.action == action::BLOCK && target.skip_rule_id.is_none() {
            return Ok(target
                .managed_rule_id
                .unwrap_or_else(|| target.id.to_string()));
        }
    } else if pingwaf_waf::managed_rule_catalogue(pingwaf_waf::WafLevel::Strict)
        .iter()
        .any(|rule| rule.id == rule_id && rule.action == action::BLOCK)
    {
        return Ok(rule_id.to_string());
    }
    Err(ApiError::BadRequest(
        "the exception target must be a blocking WAF rule".into(),
    ))
}

/// `POST /api/v1/sites/{site_id}/rules`
async fn create_rule(
    State(state): State<AppState>,
    current: AuthUser,
    Path(site_id): Path<String>,
    Json(payload): Json<CreateRuleRequest>,
) -> Result<Response, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_write(&state.db, id, &current).await?;

    validate_rule(
        &payload.name,
        &payload.expression,
        &payload.action,
        &payload.mode,
        payload.severity,
    )?;
    let skip_rule_id = if let Some(target) = payload.skip_rule_id.as_deref() {
        validate_rule_exception(&payload.action, &payload.mode)?;
        check_exception_agents(&state, id).await?;
        Some(resolve_exception_target(&state, id, target).await?)
    } else {
        None
    };
    let tags = normalise_tags(&payload.tags)?;
    let group_id = match non_empty(&payload.group_id) {
        Some(raw) => {
            let parsed = parse_uuid(&raw, "group id")?;
            find_group(&state, id, parsed).await?;
            Some(parsed)
        },
        None => None,
    };

    let timestamp = chrono::Utc::now();
    let txn = state.db.begin().await?;
    super::ip_groups::validate_expression_groups(
        &txn,
        id,
        &[&payload.expression],
    )
    .await?;
    let model = rule::ActiveModel {
        id: Set(Uuid::new_v4()),
        group_id: Set(group_id),
        // `managed_rule_id` is control-plane-internal: the API never accepts
        // it from a client, so a custom rule can never claim to mirror a
        // managed rule (which would stop it being pushed as a custom rule).
        managed_rule_id: Set(None),
        skip_rule_id: Set(skip_rule_id),
        site_id: Set(id),
        name: Set(payload.name.trim().to_string()),
        description: Set(non_empty(&payload.description)),
        expression: Set(payload.expression),
        action: Set(payload.action),
        severity: Set(payload.severity),
        tags: Set(tags),
        enabled: Set(payload.enabled),
        mode: Set(payload.mode),
        priority: Set(payload.priority),
        created_at: Set(timestamp),
        updated_at: Set(timestamp),
    }
    .insert(&txn)
    .await?;
    txn.commit().await?;

    tracing::info!(site_id = %id, rule_id = %model.id, "rule created");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok((StatusCode::CREATED, Json(model)).into_response())
}

/// `GET /api/v1/sites/{site_id}/rules/{rule_id}`
async fn show_rule(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, rule_id)): Path<(String, String)>,
) -> Result<Json<RuleView>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    let target = parse_uuid(&rule_id, "rule id")?;
    load_site_read(&state.db, id, &current).await?;
    let row = find_rule(&state, id, target).await?;
    let names =
        rule_target_names(&state.db, id, std::slice::from_ref(&row)).await?;
    Ok(Json(RuleView::new(row, &names)))
}

/// `PUT /api/v1/sites/{site_id}/rules/{rule_id}`
async fn update_rule(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, rule_id)): Path<(String, String)>,
    Json(payload): Json<UpdateRuleRequest>,
) -> Result<Json<rule::Model>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    let target = parse_uuid(&rule_id, "rule id")?;
    load_site_write(&state.db, id, &current).await?;

    let row = find_rule(&state, id, target).await?;
    // A managed-linked seed row is now an override, not a custom rule: only
    // its enabled/mode switch is delivered. Reject silent no-op edits instead
    // of returning 200 while the expression/action never reach the edge.
    if row.managed_rule_id.is_some()
        && (payload.name.is_some()
            || payload.description.is_some()
            || payload.expression.is_some()
            || payload.action.is_some()
            || payload.severity.is_some()
            || payload.tags.is_some()
            || payload.priority.is_some()
            || payload.group_id.is_some()
            || payload.clear_group.is_some())
    {
        return Err(ApiError::BadRequest(
            "this rule controls a built-in managed rule; only enabled and mode can be changed"
                .to_string(),
        ));
    }
    // Effective values for the combination check: a PATCH that changes only one
    // side must still be validated against the stored other side.
    let is_exception = row.skip_rule_id.is_some();
    if payload.expression.is_some() || payload.action.is_some() {
        validate_waf_expression(
            non_empty(&payload.expression)
                .as_deref()
                .unwrap_or(&row.expression),
            non_empty(&payload.action).as_deref().unwrap_or(&row.action),
        )?;
    }
    let mut effective_action = row.action.clone();
    let mut effective_mode = row.mode.clone();
    let mut active: rule::ActiveModel = row.into();

    if let Some(name) = non_empty(&payload.name) {
        if name.len() > 200 {
            return Err(ApiError::BadRequest(
                "rule name must be at most 200 characters".to_string(),
            ));
        }
        active.name = Set(name);
    }
    if let Some(description) = payload.description {
        active.description = Set(non_empty(&Some(description)));
    }
    if let Some(expression) = non_empty(&payload.expression) {
        active.expression = Set(expression);
    }
    if let Some(rule_action) = non_empty(&payload.action) {
        if !action::is_valid(&rule_action) {
            return Err(ApiError::BadRequest(format!(
                "unknown action '{rule_action}'"
            )));
        }
        effective_action = rule_action.clone();
        active.action = Set(rule_action);
    }
    if let Some(severity) = payload.severity {
        if !(1..=5).contains(&severity) {
            return Err(ApiError::BadRequest(
                "severity must be between 1 and 5".to_string(),
            ));
        }
        active.severity = Set(severity);
    }
    if let Some(tags) = payload.tags {
        active.tags = Set(normalise_tags(&tags)?);
    }
    if let Some(enabled) = payload.enabled {
        active.enabled = Set(enabled);
    }
    if let Some(rule_mode) = non_empty(&payload.mode) {
        validate_mode(&rule_mode)?;
        effective_mode = rule_mode.clone();
        active.mode = Set(rule_mode);
    }
    validate_action_mode(&effective_action, &effective_mode)?;
    if is_exception {
        validate_rule_exception(&effective_action, &effective_mode)?;
        if payload.enabled != Some(false) {
            check_exception_agents(&state, id).await?;
        }
    }
    if let Some(priority) = payload.priority {
        active.priority = Set(priority);
    }
    if payload.clear_group == Some(true) {
        active.group_id = Set(None);
    } else if let Some(group) = non_empty(&payload.group_id) {
        let parsed = parse_uuid(&group, "group id")?;
        find_group(&state, id, parsed).await?;
        active.group_id = Set(Some(parsed));
    }
    active.updated_at = Set(chrono::Utc::now());

    let txn = state.db.begin().await?;
    if let Set(expression) = &active.expression {
        super::ip_groups::validate_expression_groups(&txn, id, &[expression])
            .await?;
    }
    let updated = active.update(&txn).await?;
    txn.commit().await?;
    tracing::info!(site_id = %id, rule_id = %target, "rule updated");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok(Json(updated))
}

/// `DELETE /api/v1/sites/{site_id}/rules/{rule_id}`
async fn delete_rule(
    State(state): State<AppState>,
    current: AuthUser,
    Path((site_id, rule_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    let target = parse_uuid(&rule_id, "rule id")?;
    load_site_write(&state.db, id, &current).await?;
    let row = find_rule(&state, id, target).await?;
    ensure_deletable(&row)?;

    rule::Entity::delete_by_id(target).exec(&state.db).await?;

    tracing::info!(site_id = %id, rule_id = %target, "rule deleted");
    touch_site(&state, id).await?;
    notify_config_changed(&state, id, Some(&current.email)).await;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A row linked to a managed rule is the only record of that rule's
/// disabled / monitor override: the data plane always loads the managed rule,
/// so deleting the row would silently put it back in blocking mode.
fn ensure_deletable(row: &rule::Model) -> Result<(), ApiError> {
    if row.managed_rule_id.is_some() {
        return Err(ApiError::BadRequest(
            "this rule controls a built-in managed rule and cannot be \
             deleted; disable it or set its mode to monitor instead"
                .to_string(),
        ));
    }
    Ok(())
}

/// Loads a rule group scoped to a site.
async fn find_group(
    state: &AppState,
    site_id: Uuid,
    group_id: Uuid,
) -> Result<rule_groups::Model, ApiError> {
    rule_groups::Entity::find_by_id(group_id)
        .filter(rule_groups::Column::SiteId.eq(site_id))
        .one(&state.db)
        .await?
        .ok_or_else(|| {
            ApiError::NotFound(format!("rule group {group_id} not found"))
        })
}

/// Loads a rule scoped to a site.
async fn find_rule(
    state: &AppState,
    site_id: Uuid,
    rule_id: Uuid,
) -> Result<rule::Model, ApiError> {
    rule::Entity::find_by_id(rule_id)
        .filter(rule::Column::SiteId.eq(site_id))
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("rule {rule_id} not found")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_trimmed_and_deduplicated() {
        let tags = normalise_tags(&[
            " sqli ".into(),
            "sqli".into(),
            "".into(),
            "owasp".into(),
        ])
        .unwrap();
        assert_eq!(tags, vec!["sqli".to_string(), "owasp".to_string()]);
        assert!(normalise_tags(&vec!["x".to_string(); MAX_TAGS + 1]).is_err());
    }

    #[test]
    fn managed_overrides_cannot_be_deleted() {
        let now = chrono::Utc::now();
        let custom = rule::Model {
            id: Uuid::new_v4(),
            group_id: None,
            site_id: Uuid::new_v4(),
            name: "r".to_string(),
            description: None,
            expression: r#"http.request.method eq "POST""#.to_string(),
            action: "block".to_string(),
            severity: 3,
            tags: Vec::new(),
            enabled: false,
            mode: "block".to_string(),
            priority: 10,
            managed_rule_id: None,
            skip_rule_id: None,
            created_at: now,
            updated_at: now,
        };
        assert!(ensure_deletable(&custom).is_ok());

        // Even a disabled override: removing it re-enables the managed rule.
        let managed = rule::Model {
            managed_rule_id: Some("PINGWAF-1010".to_string()),
            skip_rule_id: None,
            ..custom
        };
        assert!(matches!(
            ensure_deletable(&managed),
            Err(ApiError::BadRequest(message)) if message.contains("cannot be deleted")
        ));
    }

    #[test]
    fn group_validation_rejects_unknown_phases() {
        assert!(validate_group("default", "request").is_ok());
        assert!(validate_group("default", "response").is_ok());
        assert!(validate_group("default", "pre-request").is_err());
        assert!(validate_group("   ", "request").is_err());
    }

    #[test]
    fn rule_validation_covers_every_field() {
        assert!(validate_rule(
            "r",
            r#"http.request.method eq "POST""#,
            "block",
            "block",
            3
        )
        .is_ok());
        // `==` is not part of the expression grammar: such a rule used to be
        // accepted here and then silently dropped by the data plane.
        assert!(validate_rule("r", "ip.src == 1.2.3.4", "block", "block", 3)
            .is_err());
        assert!(validate_rule("r", "  ", "block", "block", 3).is_err());
        // A valid expression, so the rejections below come from the field
        // under test instead of the expression parser running first.
        const OK_EXPR: &str = r#"http.request.method eq "POST""#;
        assert!(validate_rule("r", OK_EXPR, "nuke", "block", 3).is_err());
        let err =
            validate_rule("r", OK_EXPR, "block", "enforce", 3).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("off|monitor|block"), "{message}");
        assert!(message.contains("use 'block'"), "{message}");
        assert!(validate_rule("r", OK_EXPR, "block", "block", 9).is_err());

        // An allow rule is the exemption itself: off would remove it and let
        // later block rules run, so only monitor is accepted.
        assert!(validate_rule("r", OK_EXPR, "allow", "off", 3).is_err());
        assert!(validate_rule("r", OK_EXPR, "allow", "monitor", 3).is_ok());
        assert!(validate_rule("r", OK_EXPR, "allow", "block", 3).is_err());
    }

    #[test]
    fn rule_payloads_reject_unknown_fields() {
        // A client that echoes a server-owned field back (or typos one) used to
        // have it silently dropped, which looked like a successful edit.
        assert!(serde_json::from_str::<CreateRuleRequest>(
            r#"{"name":"r","expression":"http.request.method eq \"GET\""}"#
        )
        .is_ok());
        assert!(
            serde_json::from_str::<CreateRuleRequest>(
                r#"{"name":"r","expression":"http.request.method eq \"GET\"","managed_rule_id":"PINGWAF-1002"}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<UpdateRuleRequest>(
            r#"{"enabled":false}"#
        )
        .is_ok());
        assert!(serde_json::from_str::<UpdateRuleRequest>(
            r#"{"enabled":false,"managed_rule_id":"PINGWAF-1002"}"#
        )
        .is_err());
    }

    #[test]
    fn defaults_match_the_schema() {
        assert_eq!(default_action(), action::BLOCK);
        assert_eq!(default_mode(), mode::BLOCK);
        assert_eq!(default_severity(), 3);
        assert_eq!(default_phase(), "request");
        assert!(default_true());
    }
}
