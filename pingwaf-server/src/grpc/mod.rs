//! gRPC control plane service, agent registry and configuration builder.
//!
//! This module exposes three submodules:
//! - [`config`] — builds protocol messages from database rows
//! - [`control_plane`] — implements the `ControlPlane` gRPC service
//! - [`registry`] — in-memory map of live agent heartbeat streams
//!
//! The key integration point for the REST API is [`notify_config_changed`], which
//! pushes a fresh `SiteConfig` to every agent that serves the changed site.

pub mod cache_status;
pub mod config;
pub mod control_plane;
pub mod registry;
pub mod tunnel_registry;
pub mod visitor_auth;

pub use cache_status::{CacheStatusRegistry, SiteCacheStatus};
pub use control_plane::ControlPlaneService;
pub use registry::{
    AgentRegistry, ConfigDrift, ConnectedAgent, COMMAND_CHANNEL_CAPACITY,
};
pub use tunnel_registry::TUNNEL_CONNECTORS;

use pingwaf_proto::control_plane::{
    server_command::Payload, ServerCommand, SiteConfig, UpdateSiteCommand,
};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter,
};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

use crate::api::agents::command_type;
use crate::api::state::AppState;
use crate::config_history::{self, VersionScope};
use crate::grpc::config::{build_site_config, now_timestamp};
use crate::models::{agent, agent_sites, api_key, config_version, site};

/// Whether a site belongs to an agent's visible set.
///
/// A site with `target_tags` is delivered by tag match alone: the agent's
/// `site_scope` / `agent_sites` assignment is ignored, because the tags are
/// the explicit "this site runs on that cluster" declaration — otherwise
/// every new edge would need the site assigned to it by hand. A site without
/// target tags keeps the legacy scope decision (`scope_allows`).
pub(crate) fn site_is_visible(
    target_tags: &[String],
    agent_tags: &[String],
    scope_allows: bool,
) -> bool {
    if target_tags.is_empty() {
        return scope_allows;
    }
    target_tags
        .iter()
        .any(|tag| agent_tags.iter().any(|agent_tag| agent_tag == tag))
}

/// Whether the agent's own scope selects `site_id`, before the tag override.
///
/// `all` covers every site, `selected` covers the assignment rows, and the
/// legacy single binding covers that one site. Ownership of the site is never
/// part of this decision.
fn scope_allows_site(
    site_scope: &str,
    bound_site: Option<Uuid>,
    assigned: Option<&HashSet<Uuid>>,
    site_id: Uuid,
) -> bool {
    let scope_all = site_scope != "selected" && bound_site.is_none();
    let bound_allows = site_scope != "selected" && bound_site == Some(site_id);
    scope_all
        || bound_allows
        || assigned.is_some_and(|ids| ids.contains(&site_id))
}

/// Whether one site is delivered to the agent, given the agent's assignment
/// rows (only for `selected`).
fn site_visible_to_agent(
    agent_row: &agent::Model,
    assigned: Option<&HashSet<Uuid>>,
    row: &site::Model,
) -> bool {
    let scope_allows = scope_allows_site(
        &agent_row.site_scope,
        agent_row.site_id,
        assigned,
        row.id,
    );
    site_is_visible(&row.target_tags, &agent_row.tags, scope_allows)
}

/// A consistent snapshot of the inputs that decide which sites an agent
/// serves. Loading it once keeps fleet-wide callers (agent listing, tags,
/// system counts, purge targeting) from re-reading every site per agent.
pub(crate) struct VisibilitySnapshot {
    sites: Vec<site::Model>,
    assignments: HashMap<Uuid, HashSet<Uuid>>,
    keys: HashSet<Uuid>,
}

/// Loads the sites, agent-site assignments and API key ids used by the
/// visibility predicate.
pub(crate) async fn load_visibility_snapshot<C>(
    db: &C,
) -> Result<VisibilitySnapshot, DbErr>
where
    C: sea_orm::ConnectionTrait,
{
    let sites = site::Entity::find().all(db).await?;
    let mut assignments: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
    for row in agent_sites::Entity::find().all(db).await? {
        assignments
            .entry(row.agent_id)
            .or_default()
            .insert(row.site_id);
    }
    let keys = api_key::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|key| key.id)
        .collect();
    Ok(VisibilitySnapshot {
        sites,
        assignments,
        keys,
    })
}

impl VisibilitySnapshot {
    /// Whether the agent's API key still exists. Revoking a key leaves the
    /// agent serving nothing even before its next authentication attempt.
    fn has_key(&self, agent_row: &agent::Model) -> bool {
        agent_row
            .api_key_id
            .is_some_and(|key_id| self.keys.contains(&key_id))
    }

    /// The sites this agent serves, per the shared predicate.
    ///
    /// Delivery is bound to the agent, never to the account that created the
    /// site: `all` covers every site in the deployment, `selected` covers the
    /// rows in `agent_sites`, and a legacy single binding covers that one
    /// site. A site's `target_tags` outrank the agent's scope (see
    /// [`site_is_visible`]). The API key is checked only for existence — its
    /// owner is audit metadata, not an authorization input.
    pub(crate) fn visible_site_ids(
        &self,
        agent_row: &agent::Model,
    ) -> Vec<Uuid> {
        if !self.has_key(agent_row) {
            return Vec::new();
        }
        let assigned = if agent_row.site_scope == "selected" {
            self.assignments.get(&agent_row.id)
        } else {
            None
        };
        self.sites
            .iter()
            .filter(|row| site_visible_to_agent(agent_row, assigned, row))
            .map(|row| row.id)
            .collect()
    }
}

/// The sites an agent serves. See [`VisibilitySnapshot::visible_site_ids`].
///
/// Single-agent callers avoid the fleet-wide snapshot: only this agent's key
/// and assignment rows are read, so an RPC does not load every API key.
pub(crate) async fn agent_visible_sites<C>(
    db: &C,
    agent_row: &agent::Model,
) -> Result<Vec<site::Model>, DbErr>
where
    C: sea_orm::ConnectionTrait,
{
    let Some(key_id) = agent_row.api_key_id else {
        return Ok(Vec::new());
    };
    if api_key::Entity::find_by_id(key_id).one(db).await?.is_none() {
        return Ok(Vec::new());
    }
    let sites = site::Entity::find().all(db).await?;
    let assigned: Option<HashSet<Uuid>> = if agent_row.site_scope == "selected"
    {
        Some(
            agent_sites::Entity::find()
                .filter(agent_sites::Column::AgentId.eq(agent_row.id))
                .all(db)
                .await?
                .into_iter()
                .map(|row| row.site_id)
                .collect(),
        )
    } else {
        None
    };
    Ok(sites
        .into_iter()
        .filter(|row| site_visible_to_agent(agent_row, assigned.as_ref(), row))
        .collect())
}

/// The ids of [`agent_visible_sites`].
pub(crate) async fn agent_visible_site_ids<C>(
    db: &C,
    agent_row: &agent::Model,
) -> Result<Vec<Uuid>, DbErr>
where
    C: sea_orm::ConnectionTrait,
{
    Ok(agent_visible_sites(db, agent_row)
        .await?
        .into_iter()
        .map(|row| row.id)
        .collect())
}

/// Every agent's visible site ids, computed from one snapshot.
pub(crate) async fn agent_visible_site_map<C>(
    db: &C,
) -> Result<HashMap<Uuid, Vec<Uuid>>, DbErr>
where
    C: sea_orm::ConnectionTrait,
{
    let snapshot = load_visibility_snapshot(db).await?;
    let agents = agent::Entity::find().all(db).await?;
    Ok(agents
        .into_iter()
        .map(|row| {
            let ids = snapshot.visible_site_ids(&row);
            (row.id, ids)
        })
        .collect())
}

/// Ids of the agents that currently serve `site_id`, from one snapshot.
pub(crate) async fn agents_serving_site_map<C>(
    db: &C,
    site_id: Uuid,
) -> Result<Vec<Uuid>, DbErr>
where
    C: sea_orm::ConnectionTrait,
{
    let snapshot = load_visibility_snapshot(db).await?;
    let agents = agent::Entity::find().all(db).await?;
    Ok(agents
        .into_iter()
        .filter(|row| snapshot.visible_site_ids(row).contains(&site_id))
        .map(|row| row.id)
        .collect())
}

/// Removes ACME issuance material from a bundle an agent must not use to
/// issue.
///
/// A consumer keeps `cert_pem`/`key_pem` and serves TLS, but it never receives
/// the site's DNS provider credentials (`acme_dns_config`) and never starts an
/// order. The embedded all-in-one issuer keeps the full bundle.
pub(crate) fn scope_acme_for_agent(
    config: &mut SiteConfig,
    agent_id: Uuid,
    acme_issuer: bool,
) {
    let agent_id = agent_id.to_string();
    for site in &mut config.sites {
        let Some(rules) = site.rules.as_mut() else {
            continue;
        };
        let Some(ssl) = rules.ssl.as_mut() else {
            continue;
        };
        // A per-certificate designation wins over the agent-level flag: only
        // the named agent may issue that certificate. Without one, the agent
        // must be marked as an issuer.
        let designated = ssl.acme_issuer_agent_id.trim();
        let allowed = if designated.is_empty() {
            acme_issuer
        } else {
            designated == agent_id
        };
        if allowed {
            continue;
        }
        // Clearing ACME from a site that has no PEM leaves the edge with
        // nothing to present for that hostname: the listener still runs for
        // the other sites, so the failure is a failed handshake per request
        // (issue #132). The control plane keeps a generated leaf as the
        // fallback, so a non-empty PEM here is expected; an empty one means
        // the bundle cannot complete a handshake and the operator has to know.
        if ssl.cert_pem.trim().is_empty() {
            tracing::warn!(
                agent_id = %agent_id,
                site_id = %site.id,
                domain = %site.domain,
                "agent may not issue this site's certificate and the bundle carries no PEM; handshakes for the site will fail until a certificate is uploaded or an issuer is designated"
            );
        }
        ssl.acme_enabled = false;
        ssl.acme_email.clear();
        ssl.acme_challenge_type = 0;
        ssl.acme_dns_provider.clear();
        ssl.acme_dns_config.clear();
    }
}

/// Whether an agent understands the compact IP-group bundle
/// (`SiteConfig.ip_groups` + `RuleBundle.ip_group_keys`).
pub(crate) fn agent_wants_compact_ip_groups(version: Option<&str>) -> bool {
    version.is_some_and(|version| {
        crate::api::capabilities::version_supports(
            version,
            crate::api::capabilities::MIN_AGENT_COMPACT_IP_GROUPS,
        )
    })
}

/// Builds the `UpdateSite` payload one agent should receive for a change on
/// `site_id`: its bound site's bundle, or the full visible bundle for an
/// unbound agent. `None` when the agent does not serve the site.
async fn update_payload_for_agent(
    db: &DatabaseConnection,
    agent_row: &agent::Model,
    site_id: Uuid,
) -> Result<Option<SiteConfig>, DbErr> {
    let visible = agent_visible_site_ids(db, agent_row).await?;
    if !visible.contains(&site_id) {
        return Ok(None);
    }
    // Build for this agent's format: the single-site fast path used to clone
    // the caller's bundle, which cannot carry the per-agent compact decision.
    let compact = agent_wants_compact_ip_groups(agent_row.version.as_deref());
    let ids = if agent_row.site_scope != "selected"
        && visible.len() == 1
        && agent_row.site_id == Some(site_id)
    {
        vec![site_id]
    } else {
        // A selected or unbound agent carries every visible site: the payload
        // is authoritative, so it must list them all or the agent would drop
        // the sites it does not carry.
        visible
    };
    let mut config = build_site_config(db, Some(&ids), compact).await?;
    scope_acme_for_agent(&mut config, agent_row.id, agent_row.acme_issuer);
    Ok(Some(config))
}

/// The command that replaces an agent's configuration with `site_config`.
fn update_site_command(site_config: SiteConfig) -> ServerCommand {
    ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        r#type: command_type::UPDATE_SITE,
        issued_at: now_timestamp(),
        payload: Some(Payload::UpdateSite(UpdateSiteCommand {
            site_config: Some(site_config),
        })),
    }
}

/// Pushes one agent the configuration it should be running, built fresh.
///
/// This is the repair for a push that never arrived: the heartbeat handler
/// calls it when an agent keeps reporting a `config_hash` other than the one
/// last issued to it (see [`AgentRegistry::observe_config_hash`]). Returns
/// whether the command entered a live stream; `Ok(false)` also covers an agent
/// whose row is gone.
pub(crate) async fn repush_agent_config(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
    agent_id: Uuid,
) -> Result<bool, DbErr> {
    let Some(row) = agent::Entity::find_by_id(agent_id).one(db).await? else {
        return Ok(false);
    };
    let visible = agent_visible_site_ids(db, &row).await?;
    let mut config = build_site_config(
        db,
        Some(&visible),
        agent_wants_compact_ip_groups(row.version.as_deref()),
    )
    .await?;
    scope_acme_for_agent(&mut config, row.id, row.acme_issuer);
    Ok(registry
        .send_command(&agent_id, update_site_command(config))
        .await)
}

/// Notifies every connected agent that the configuration for `site_id` changed.
///
/// This is a best-effort operation: it logs failures but never propagates them
/// to the caller. The REST API handler has already committed the change; a push
/// that does not arrive is repaired from the heartbeat, which reports the hash
/// the agent runs — one that stays behind the hash issued here gets the
/// configuration pushed again (see [`repush_agent_config`]). Agents never pull.
///
/// A successful build also records a configuration version (unless the latest
/// version already carries this fingerprint), which is what makes the console
/// and the `pingwaf config` CLI able to list and roll back changes.
pub async fn notify_config_changed(
    state: &AppState,
    site_id: Uuid,
    actor: Option<&str>,
) {
    notify_config_changed_for(&state.db, &state.agents, site_id, actor).await;
}

/// The same push, for callers that hold the database and registry directly
/// (the gRPC plane has no REST `AppState`).
pub(crate) async fn notify_config_changed_for(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
    site_id: Uuid,
    actor: Option<&str>,
) {
    // Build the new configuration. If the database is unhappy there is nothing
    // worth sending, so bail out with a warning.
    let site_config = match build_site_config(db, Some(&[site_id]), false).await
    {
        Ok(config) => config,
        Err(err) => {
            tracing::warn!(%site_id, error = %err, "failed to build site config for push");
            return;
        },
    };

    // Record the version before the push: the database is already committed,
    // so the snapshot must land even if no agent is connected to receive it.
    // The ~19-table capture is best-effort and off the request path (same
    // detached-task pattern as notification delivery): a slow capture must
    // not stretch every API mutation. Hash-based dedup happens inside
    // record_version, so repeat pushes stay cheap even when two spawns race.
    let history_db = db.clone();
    let config_hash = site_config.config_hash.clone();
    let actor = actor.map(str::to_string);
    tokio::spawn(async move {
        if let Err(err) = config_history::record_version(
            &history_db,
            VersionScope::Site(site_id),
            config_version::source::API,
            actor.as_deref(),
            &config_hash,
        )
        .await
        {
            tracing::warn!(%site_id, error = %err, "could not record the configuration version");
        }
    });

    // Deliver to every agent that serves this site: bound agents, selected
    // agents, all-scope agents and tag-targeted agents.
    let agents = match agent::Entity::find().all(db).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(%site_id, error = %err, "failed to list agents for config push");
            return;
        },
    };

    let mut delivered = 0usize;
    for row in &agents {
        let payload = match update_payload_for_agent(db, row, site_id).await {
            Ok(payload) => payload,
            Err(err) => {
                tracing::warn!(
                    agent_id = %row.id,
                    %site_id,
                    error = %err,
                    "failed to build the config payload for an agent"
                );
                continue;
            },
        };
        let Some(site_config_for_agent) = payload else {
            continue;
        };
        let command = update_site_command(site_config_for_agent);
        if registry.send_command(&row.id, command).await {
            delivered += 1;
        }
    }

    if delivered == 0 {
        // A skipped push leaves the edge running stale configuration — an
        // agent-side task (like ACME issuance) that depends on this config
        // then never fires and the dashboard shows a wedged state. Surface
        // it loudly instead of at debug: this exact silence used to hide
        // agents auto-bound to a single site never learning about later
        // ones.
        tracing::warn!(
            %site_id,
            total = agents.len(),
            "no agent served this site, config change was not pushed — it \
             stays in the database until an agent syncs it"
        );
    } else {
        tracing::info!(
            %site_id,
            total = agents.len(),
            delivered,
            "config change pushed to agents"
        );
    }
}

/// Notifies every registered agent that a deployment-wide setting changed.
///
/// Meant for changes that land in *every* site's bundle (the global error
/// pages today): calling [`notify_config_changed`] per site would rebuild one
/// site at a time and fan a single edit out into as many database passes as
/// there are sites. Instead the affected site ids are collected from the agent
/// table and built in one pass; each agent then receives only its own site, the
/// same payload a normal push carries, so an agent's cache never grows beyond
/// the site it is bound to.
pub async fn notify_all_config_changed(state: &AppState, actor: Option<&str>) {
    let agents = match agent::Entity::find().all(&state.db).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(error = %err, "failed to list agents for config push");
            return;
        },
    };

    // The union of every agent's visible sites feeds the version snapshot.
    let mut visible_per_agent: HashMap<String, Vec<Uuid>> = HashMap::new();
    let mut all_site_ids: std::collections::HashSet<Uuid> =
        std::collections::HashSet::new();
    for row in &agents {
        match agent_visible_site_ids(&state.db, row).await {
            Ok(ids) => {
                all_site_ids.extend(ids.iter().copied());
                visible_per_agent.insert(row.id.to_string(), ids);
            },
            Err(err) => {
                tracing::warn!(
                    agent_id = %row.id,
                    error = %err,
                    "failed to resolve the sites of an agent"
                );
            },
        };
    }
    let site_ids: Vec<Uuid> = all_site_ids.into_iter().collect();
    let config = match build_site_config(&state.db, Some(&site_ids), false)
        .await
    {
        Ok(config) => config,
        Err(err) => {
            tracing::warn!(error = %err, "failed to build site config for push");
            return;
        },
    };

    // Global settings (defense mode, error pages) get their own version,
    // snapshotted from the tables that feed every site's bundle. Recorded
    // before the empty-registry bail-out: the change is committed either way.
    // Detached like the per-site path — the push must not wait on the
    // snapshot capture.
    let db = state.db.clone();
    let config_hash = config.config_hash.clone();
    let actor = actor.map(str::to_string);
    tokio::spawn(async move {
        if let Err(err) = config_history::record_version(
            &db,
            VersionScope::Global,
            config_version::source::API,
            actor.as_deref(),
            &config_hash,
        )
        .await
        {
            tracing::warn!(error = %err, "could not record the global configuration version");
        }
    });

    if agents.is_empty() {
        tracing::debug!("no agents registered, skipping config push");
        return;
    }

    // One bundle per distinct visibility set: agents with the same visible
    // sites share the same payload, so it is built once.
    let mut bundle_cache: HashMap<(Vec<Uuid>, bool), SiteConfig> =
        HashMap::new();
    let mut delivered = 0usize;
    for row in &agents {
        let Some(visible) = visible_per_agent.get(&row.id.to_string()) else {
            continue;
        };
        if push_visible_bundle(
            &state.db,
            &state.agents,
            row,
            visible,
            &mut bundle_cache,
        )
        .await
        {
            delivered += 1;
        }
    }

    tracing::info!(
        sites = site_ids.len(),
        total = agents.len(),
        delivered,
        "global config change pushed to agents"
    );
}

/// Pushes the current configuration to every registered agent.
///
/// Used by the gRPC pairing path, which has no `AppState` to hand to
/// [`notify_all_config_changed`]. No configuration version is recorded: pairing
/// changes no site, it only changes the tunnel policy a bundle carries.
pub async fn push_config_to_all(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
) -> usize {
    let agents = match agent::Entity::find().all(db).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(error = %err, "failed to list agents for config push");
            return 0;
        },
    };
    let mut bundle_cache: HashMap<(Vec<Uuid>, bool), SiteConfig> =
        HashMap::new();
    let mut delivered = 0usize;
    for row in &agents {
        let visible = match agent_visible_site_ids(db, row).await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(
                    agent_id = %row.id,
                    error = %err,
                    "failed to resolve the sites of an agent"
                );
                continue;
            },
        };
        if push_visible_bundle(db, registry, row, &visible, &mut bundle_cache)
            .await
        {
            delivered += 1;
        }
    }
    delivered
}

/// Pushes one connector's current policy, or a revocation, over its control
/// stream. Returns whether a live stream received it.
pub async fn notify_tunnel_connectors(
    db: &DatabaseConnection,
    tunnel_id: Uuid,
    revoked: Option<String>,
) -> bool {
    use pingwaf_proto::control_plane::{
        tunnel_connector_command, TunnelConnectorCommand,
        TunnelConnectorRevoked,
    };
    let command = match revoked {
        Some(message) => TunnelConnectorCommand {
            kind: Some(tunnel_connector_command::Kind::Revoked(
                TunnelConnectorRevoked { message },
            )),
        },
        None => {
            match crate::tunnel_policy::connector_config(db, tunnel_id).await {
                Ok(Some(config)) => TunnelConnectorCommand {
                    kind: Some(tunnel_connector_command::Kind::Config(config)),
                },
                Ok(None) => TunnelConnectorCommand {
                    kind: Some(tunnel_connector_command::Kind::Revoked(
                        TunnelConnectorRevoked {
                            message: "the tunnel was deleted".to_string(),
                        },
                    )),
                },
                Err(err) => {
                    tracing::warn!(%tunnel_id, error = %err, "failed to build the tunnel policy");
                    return false;
                },
            }
        },
    };
    TUNNEL_CONNECTORS.push(tunnel_id, command).await
}

/// Pushes the current policy to every connected connector (global settings
/// changed, ingress list changed).
pub async fn notify_all_tunnel_connectors(db: &DatabaseConnection) {
    let online: Vec<Uuid> =
        TUNNEL_CONNECTORS.online().await.keys().copied().collect();
    for tunnel_id in online {
        notify_tunnel_connectors(db, tunnel_id, None).await;
    }
}

/// Sends one agent the authoritative bundle of the sites it serves.
///
/// An empty visibility set is meaningful too: once an agent's last site is
/// gone it needs the empty bundle rather than silence, or it keeps serving the
/// deleted site. Returns whether the command reached a live stream.
async fn push_visible_bundle(
    db: &DatabaseConnection,
    registry: &AgentRegistry,
    row: &agent::Model,
    visible: &[Uuid],
    bundle_cache: &mut HashMap<(Vec<Uuid>, bool), SiteConfig>,
) -> bool {
    let compact = agent_wants_compact_ip_groups(row.version.as_deref());
    let cache_key = (visible.to_vec(), compact);
    let mut payload = match bundle_cache.get(&cache_key) {
        Some(config) => config.clone(),
        None => {
            let config =
                match build_site_config(db, Some(visible), compact).await {
                    Ok(config) => config,
                    Err(err) => {
                        tracing::warn!(
                            agent_id = %row.id,
                            error = %err,
                            "failed to build the config payload for an agent"
                        );
                        return false;
                    },
                };
            bundle_cache.insert(cache_key.clone(), config.clone());
            config
        },
    };
    scope_acme_for_agent(&mut payload, row.id, row.acme_issuer);
    registry
        .send_command(&row.id, update_site_command(payload))
        .await
}

/// Ids of the agents that currently serve `site_id`.
///
/// Must be resolved *before* the site row is deleted: afterwards a bound
/// agent's `site_id` is NULL (`ON DELETE SET NULL`) and the site is gone, so
/// nothing links the agent to it any more.
pub async fn agents_serving_site(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Vec<Uuid>, DbErr> {
    agents_serving_site_map(db, site_id).await
}

/// Tells the agents that served a deleted site what they serve now.
///
/// `agent_ids` comes from [`agents_serving_site`], taken before the delete.
/// [`notify_config_changed`] cannot do this: it addresses agents by the site
/// they serve, and no agent serves a site that no longer exists — the edge
/// kept proxying it until something else happened to trigger a full push.
/// Visibility is re-read here, after the delete, so a formerly bound agent
/// receives whatever its unbound state now covers.
pub async fn notify_site_deleted(
    state: &AppState,
    site_id: Uuid,
    agent_ids: &[Uuid],
) {
    if agent_ids.is_empty() {
        tracing::debug!(%site_id, "no agent served the deleted site");
        return;
    }
    let delivered = push_current_bundles(state, site_id, agent_ids).await;
    tracing::info!(
        %site_id,
        total = agent_ids.len(),
        delivered,
        "site removal pushed to agents"
    );
}

/// Tells the agents a site used to run on what they serve now, after the
/// site's `target_tags` changed the set.
///
/// [`notify_config_changed`] cannot do this: it addresses the agents that
/// serve the site *after* the edit, so an agent that just lost the tag match
/// would keep proxying the site from its cache until an unrelated full push.
/// `agent_ids` comes from [`agents_serving_site`], taken before the update.
pub async fn notify_site_retargeted(
    state: &AppState,
    site_id: Uuid,
    agent_ids: &[Uuid],
) {
    if agent_ids.is_empty() {
        tracing::debug!(%site_id, "no agent served the retargeted site");
        return;
    }
    let delivered = push_current_bundles(state, site_id, agent_ids).await;
    tracing::info!(
        %site_id,
        total = agent_ids.len(),
        delivered,
        "site retarget pushed to agents"
    );
}

/// Re-reads each agent's visibility and pushes its full current bundle.
///
/// Shared by the delete and retarget paths: both move sites between agents and
/// need the *destination* state, not the changed site alone. Bundles are
/// cached per visible set, so agents serving the same sites share one build.
async fn push_current_bundles(
    state: &AppState,
    site_id: Uuid,
    agent_ids: &[Uuid],
) -> usize {
    let agents = match agent::Entity::find()
        .filter(agent::Column::Id.is_in(agent_ids.iter().copied()))
        .all(&state.db)
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(%site_id, error = %err, "failed to list agents for a bundle push");
            return 0;
        },
    };

    let mut bundle_cache: HashMap<(Vec<Uuid>, bool), SiteConfig> =
        HashMap::new();
    let mut delivered = 0usize;
    for row in &agents {
        let visible = match agent_visible_site_ids(&state.db, row).await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(
                    agent_id = %row.id,
                    %site_id,
                    error = %err,
                    "failed to resolve the sites of an agent"
                );
                continue;
            },
        };
        if push_visible_bundle(
            &state.db,
            &state.agents,
            row,
            &visible,
            &mut bundle_cache,
        )
        .await
        {
            delivered += 1;
        }
    }
    delivered
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The compact bundle must only go to agents that understand it: an old
    /// agent ignores the top-level map and would silently lose the group
    /// ranges (a security regression), so it keeps the legacy form.
    #[test]
    fn compact_ip_groups_require_the_new_agent() {
        assert!(agent_wants_compact_ip_groups(Some("0.33.20")));
        assert!(agent_wants_compact_ip_groups(Some("0.34.0")));
        assert!(!agent_wants_compact_ip_groups(Some("0.33.19")));
        assert!(!agent_wants_compact_ip_groups(Some("0.33.18")));
        assert!(!agent_wants_compact_ip_groups(None));
        assert!(!agent_wants_compact_ip_groups(Some("")));
    }

    /// A tag-targeted site follows the tag match and nothing else; a site
    /// without target tags keeps the legacy scope decision.
    #[test]
    fn site_visibility_prefers_tags_over_the_agent_scope() {
        let hk = vec!["region:hk".to_string()];
        let edge = vec!["region:hk".to_string(), "role:edge".to_string()];

        // No target tags: the agent scope decides, as before.
        assert!(site_is_visible(&[], &edge, true));
        assert!(!site_is_visible(&[], &edge, false));

        // Target tags: the intersection decides, whatever the scope says.
        assert!(site_is_visible(&hk, &edge, false));
        assert!(site_is_visible(&hk, &edge, true));
        assert!(!site_is_visible(&hk, &["region:sg".to_string()], true));
        assert!(!site_is_visible(&hk, &[], true));

        // Multiple target tags are an OR (the union of the clusters).
        let both = vec!["region:hk".to_string(), "region:sg".to_string()];
        assert!(site_is_visible(&both, &["region:sg".to_string()], false));
        assert!(!site_is_visible(&both, &["role:edge".to_string()], true));
    }
    /// Scope selection is independent of who owns the site: `all` covers any
    /// site, `selected` covers only assigned rows, and a legacy binding covers
    /// its one site.
    #[test]
    fn agent_scope_selects_sites_without_an_owner() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let assigned: HashSet<Uuid> = [a].into_iter().collect();

        // all: every site, including a site created by another user.
        assert!(scope_allows_site("all", None, None, a));
        assert!(scope_allows_site("all", None, None, b));
        // selected: only the assignment rows.
        assert!(scope_allows_site("selected", None, Some(&assigned), a));
        assert!(!scope_allows_site("selected", None, Some(&assigned), b));
        // selected with an empty assignment set is idle.
        assert!(!scope_allows_site(
            "selected",
            None,
            Some(&HashSet::new()),
            a
        ));
        // Legacy single binding: exactly that site.
        assert!(scope_allows_site("all", Some(a), None, a));
        assert!(!scope_allows_site("all", Some(a), None, b));
        // A stale binding on a selected agent does not widen its scope.
        assert!(!scope_allows_site("selected", Some(b), Some(&assigned), b));
    }

    use pingwaf_proto::control_plane::{RuleBundle, SslConfig};

    fn bundle(acme: bool) -> SiteConfig {
        SiteConfig {
            sites: vec![pingwaf_proto::control_plane::Site {
                id: "site-1".to_string(),
                rules: Some(RuleBundle {
                    ssl: Some(SslConfig {
                        cert_pem: "CERT".to_string(),
                        key_pem: "KEY".to_string(),
                        acme_enabled: acme,
                        acme_email: "ops@example.com".to_string(),
                        acme_challenge_type: 1,
                        acme_dns_provider: "cf".to_string(),
                        acme_dns_config: [(
                            "token".to_string(),
                            "secret".to_string(),
                        )]
                        .into_iter()
                        .collect(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn consumer_bundle_keeps_pem_and_drops_acme_credentials() {
        let mut config = bundle(true);
        scope_acme_for_agent(&mut config, Uuid::new_v4(), false);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert_eq!(ssl.cert_pem, "CERT");
        assert_eq!(ssl.key_pem, "KEY");
        assert!(!ssl.acme_enabled);
        assert!(ssl.acme_email.is_empty());
        assert!(ssl.acme_dns_provider.is_empty());
        assert!(ssl.acme_dns_config.is_empty());
    }

    #[test]
    fn issuer_bundle_keeps_acme_credentials() {
        let mut config = bundle(true);
        scope_acme_for_agent(&mut config, Uuid::new_v4(), true);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(ssl.acme_enabled);
        assert_eq!(ssl.acme_dns_provider, "cf");
        assert_eq!(
            ssl.acme_dns_config.get("token"),
            Some(&"secret".to_string())
        );
    }

    /// Issue #132: a consumer agent gets the ACME material stripped from its
    /// bundle, so a site whose only source was a pending order carries nothing
    /// the data plane can present — `site_certificate_conf` returns `None`,
    /// the hostname never enters the SNI table, and every handshake for it
    /// fails (Cloudflare 525 / `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`).
    ///
    /// This pins the contract that makes that unreachable: the generated leaf
    /// stays in `cert_pem` as the fallback (see `site_cert::Replacement`), so
    /// stripping ACME never leaves the bundle empty.
    #[test]
    fn a_consumer_bundle_still_carries_the_fallback_pem() {
        let mut config = bundle(false);
        if let Some(ssl) = config.sites[0]
            .rules
            .as_mut()
            .and_then(|rules| rules.ssl.as_mut())
        {
            // The shape a pending ACME order has after the posture fix: the
            // generated leaf is what serves until issuance completes.
            ssl.cert_pem = "LEAF".to_string();
            ssl.key_pem = "LEAFKEY".to_string();
            ssl.acme_enabled = true;
            ssl.acme_email = "ops@example.com".to_string();
        }
        scope_acme_for_agent(&mut config, Uuid::new_v4(), false);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(!ssl.acme_enabled, "the order must not run on a consumer");
        assert_eq!(
            ssl.cert_pem, "LEAF",
            "the fallback leaf has to survive the ACME strip"
        );
        assert_eq!(ssl.key_pem, "LEAFKEY");
    }

    #[test]
    fn per_certificate_issuer_wins_over_the_agent_flag() {
        let designated = Uuid::new_v4();
        let other = Uuid::new_v4();

        // A flagged issuer that is not the designated one gets a consumer
        // bundle for this certificate.
        let mut config = bundle(true);
        config.sites[0]
            .rules
            .as_mut()
            .and_then(|rules| rules.ssl.as_mut())
            .expect("the test bundle carries TLS material")
            .acme_issuer_agent_id = designated.to_string();
        scope_acme_for_agent(&mut config, other, true);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(!ssl.acme_enabled);
        assert!(ssl.acme_dns_config.is_empty());

        // The designated agent keeps the material even without the agent-level
        // flag: the designation is the narrower permission.
        let mut config = bundle(true);
        config.sites[0]
            .rules
            .as_mut()
            .and_then(|rules| rules.ssl.as_mut())
            .expect("the test bundle carries TLS material")
            .acme_issuer_agent_id = designated.to_string();
        scope_acme_for_agent(&mut config, designated, false);
        let ssl = config.sites[0]
            .rules
            .as_ref()
            .and_then(|rules| rules.ssl.as_ref())
            .expect("the test bundle carries TLS material");
        assert!(ssl.acme_enabled);
        assert_eq!(ssl.acme_dns_provider, "cf");
    }
}
