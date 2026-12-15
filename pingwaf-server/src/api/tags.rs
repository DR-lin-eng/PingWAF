//! Tag vocabulary for the agent and site editors.
//!
//! Tags are free-form on the wire but typed by hand in two places (the agent
//! editor and the site's delivery scope). This endpoint aggregates the distinct
//! values with counts so the console can offer suggestions instead of letting a
//! typo create a cluster nobody belongs to.

use std::collections::BTreeMap;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use sea_orm::EntityTrait;
use serde::Serialize;

use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::models::{agent, site};

#[derive(Debug, Serialize)]
pub struct TagSummary {
    pub tag: String,
    /// Agents carrying the tag, within the caller's visibility.
    pub agent_count: usize,
    /// Sites targeting the tag, within the caller's visibility.
    pub site_count: usize,
}

#[derive(Debug, Serialize)]
pub struct TagList {
    pub items: Vec<TagSummary>,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/tags", get(list_tags))
}

/// `GET /api/v1/tags` — the tag vocabulary with agent/site counts.
async fn list_tags(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<TagList>, ApiError> {
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    // Sites: admins see every site, everyone else their own.
    let sites = site::Entity::find().all(&state.db).await?;
    let owned_sites: Vec<uuid::Uuid> = sites
        .iter()
        .filter(|row| current.is_admin() || row.user_id == current.id)
        .map(|row| row.id)
        .collect();

    // Agents: an admin sees the fleet; everyone else sees the agents that
    // serve at least one of their sites (the same visibility the config push
    // uses, including all-scope and tag-targeted agents).
    let agents = agent::Entity::find().all(&state.db).await?;
    let visible_agent_ids: Option<std::collections::HashSet<uuid::Uuid>> =
        if current.is_admin() {
            None
        } else if owned_sites.is_empty() {
            Some(Default::default())
        } else {
            let map = crate::grpc::agent_visible_site_map(&state.db).await?;
            Some(
                map.into_iter()
                    .filter(|(_, ids)| {
                        ids.iter().any(|id| owned_sites.contains(id))
                    })
                    .map(|(agent_id, _)| agent_id)
                    .collect(),
            )
        };
    for row in agents {
        if visible_agent_ids
            .as_ref()
            .is_some_and(|ids| !ids.contains(&row.id))
        {
            continue;
        }
        for tag in row.tags {
            counts.entry(tag).or_default().0 += 1;
        }
    }

    for row in sites {
        if !owned_sites.contains(&row.id) {
            continue;
        }
        for tag in row.target_tags {
            counts.entry(tag).or_default().1 += 1;
        }
    }

    let items = counts
        .into_iter()
        .map(|(tag, (agent_count, site_count))| TagSummary {
            tag,
            agent_count,
            site_count,
        })
        .collect();
    Ok(Json(TagList { items }))
}
