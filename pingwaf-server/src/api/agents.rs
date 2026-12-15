//! Agent inventory: which agents are registered, whether they are currently
//! connected, and the commands the dashboard can push at them.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use axum::Router;
use chrono::{DateTime, Utc};
use pingwaf_proto::control_plane::{
    BlockIpCommand, FlushLogsCommand, PurgeCacheCommand, RestartAgentCommand,
    ServerCommand,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::common::{
    load_site_read, non_empty, normalise_tags, parse_optional_datetime,
    parse_uuid, require_write, scope_site, Page, Pagination, MAX_PURGE_URLS,
};
use crate::api::error::ApiError;
use crate::api::keys::mint_key;
use crate::api::state::AppState;
use crate::auth::AuthUser;
use crate::grpc::config::now_timestamp;
use crate::models::{
    agent, agent_sites, agent_status, control_plane_certificate, host_sample,
    permission, site, tls_source,
};

/// `pingwaf.CommandType` values, spelled out so the control plane does not depend
/// on prost's enum variant naming.
pub mod command_type {
    pub const RULE_UPDATE: i32 = 1;
    pub const CONFIG_RELOAD: i32 = 2;
    pub const BLOCK_IP: i32 = 3;
    pub const UNBLOCK_IP: i32 = 4;
    pub const PURGE_CACHE: i32 = 5;
    pub const UPDATE_SITE: i32 = 6;
    pub const RESTART_AGENT: i32 = 7;
    pub const FLUSH_LOGS: i32 = 8;
}

/// Upper bound on the `block_ip` duration a dashboard command may carry, in
/// seconds (365 days). `0` keeps its protocol meaning of "until unblocked" and
/// stays valid; anything beyond a year is a typo or an attempt to pin a block
/// nobody will remember to remove. Negative values are refused rather than
/// clamped, so a client that meant "forever" has to spell it `0`.
const MAX_BLOCK_DURATION_SECONDS: i64 = 86_400 * 365;

/// Cap on tag selectors in one command; nothing populates tags yet, so any
/// non-trivial list is a mistake.
const MAX_PURGE_TAGS: usize = 100;
/// Cap on one url or tag selector. The longest legitimate entry is an absolute
/// url with a long path and query string; 2 KiB is far past that and stops a
/// single string from bloating a command that is mirrored to every agent.
const MAX_PURGE_SELECTOR_LEN: usize = 2048;

/// Cap on an operator-visible agent label. Long enough for a descriptive
/// note, short enough that it cannot be used to smuggle a paragraph into the
/// inventory table.
const MAX_DISPLAY_NAME_LEN: usize = 100;

/// Agent row enriched with live connection information.
#[derive(Debug, Serialize)]
pub struct AgentResponse {
    pub id: Uuid,
    pub site_id: Option<Uuid>,
    pub site_domain: Option<String>,
    /// `all` (every site in the deployment, tag-targeted sites follow tags) or
    /// `selected` (the sites in `site_ids` plus tag matches).
    pub site_scope: String,
    /// Whether this agent may run ACME issuance and receive DNS provider
    /// credentials. Consumer-only edges are false: they serve the PEM without
    /// ever seeing the provider token.
    pub acme_issuer: bool,
    /// Operator-assigned cluster labels. A site whose `target_tags` intersect
    /// these is delivered to this agent regardless of its site scope.
    pub tags: Vec<String>,
    /// Sites assigned to a `selected` agent (empty for `all`).
    pub site_ids: Vec<Uuid>,
    /// Domains matching `site_ids`, in the same order.
    pub site_domains: Vec<String>,
    pub hostname: String,
    /// Operator-editable label; `null` means "use the hostname".
    ///
    /// The inventory stores one identity per row — `hostname` — and matches a
    /// re-registration on it, so this is a label, never an identity.
    pub display_name: Option<String>,
    /// Display name of the node, falling back to `hostname`.
    ///
    /// Emitted because the node view (`GET /system/nodes`) names the field
    /// `name`; carrying both keeps one shape for the console without breaking
    /// callers that already read `hostname`.
    pub name: String,
    pub ip_address: String,
    /// Egress address as seen from the public internet, empty when unknown.
    pub public_ip: Option<String>,
    /// First LAN address that is not loopback or a container/bridge interface.
    pub private_ip: Option<String>,
    /// Address the control plane accepted the agent's heartbeat stream from.
    ///
    /// Different from `public_ip`: that one is the agent's own guess at its
    /// egress address, while this is the TCP peer the control plane actually
    /// saw, so it survives NAT and a lying/broken probe.
    pub peer_ip: Option<String>,
    /// When `peer_ip` was last observed on a live stream.
    pub peer_ip_seen_at: Option<DateTime<Utc>>,
    pub version: Option<String>,
    pub os_info: Option<String>,
    pub cpu_cores: Option<i32>,
    /// Legacy single figure, still emitted for callers that read it: the
    /// capacity at registration, the usage from the first heartbeat on.
    pub memory_bytes: Option<i64>,
    /// RAM the node has, in bytes, as reported at registration. `None` for a
    /// row that has not re-registered since migration 000064 and had no probe
    /// sample to backfill from.
    pub total_memory_bytes: Option<i64>,
    /// RAM in use on the node, in bytes, as reported by the last heartbeat.
    /// `None` until the first heartbeat after migration 000064.
    pub used_memory_bytes: Option<i64>,
    /// RSS of the agent process itself, as reported by the last heartbeat.
    /// `None` = never reported (pre-field agent build); not zero.
    pub process_rss_bytes: Option<i64>,
    pub status: String,
    /// Why the node is `degraded`: the reload its data plane could not apply,
    /// as of the last heartbeat. `null` when the configuration is in effect
    /// or the node is not connected.
    pub status_reason: Option<String>,
    /// Access-log and security-event entries the node discarded since its
    /// agent process started, as of its last heartbeat: its queue overflowed
    /// while the control plane was unreachable, or the control plane refused
    /// to store them. `0` also for agents too old to report it.
    pub logs_dropped: u64,
    pub api_key_id: Option<Uuid>,
    pub config_hash: Option<String>,
    /// The configuration hash this control plane last issued to the agent.
    /// `None` when this process never issued one (for example right after a
    /// restart).
    pub expected_config_hash: Option<String>,
    /// Whether the agent reports the configuration that was last issued to it.
    /// `false` means the push was never applied; the agent's log carries the
    /// reason (the bundle may have failed to decode).
    pub config_in_sync: bool,
    pub last_heartbeat: Option<DateTime<Utc>>,
    /// Same instant as `last_heartbeat`, under the name the node view
    /// (`GET /system/nodes`) uses. `null` = the agent has never heartbeated.
    pub last_seen: Option<DateTime<Utc>>,
    /// When the agent last applied a full site config; null = never synced.
    pub last_config_sync_at: Option<DateTime<Utc>>,
    /// When the agent last applied a per-site rule bundle; null = never.
    pub last_policy_sync_at: Option<DateTime<Utc>>,
    pub registered_at: DateTime<Utc>,
    /// True while the agent holds an open heartbeat stream.
    pub connected: bool,
    /// Commands waiting for the agent to reconnect.
    pub pending_commands: usize,
    /// Whether the gRPC control plane the agents connect to serves TLS.
    /// `false` means plaintext traffic (degraded mode).
    pub grpc_tls: bool,
    /// Public `host:port` a tunnel connector dials to reach this node's tunnel
    /// listener; `null` = the node is not offered as a tunnel ingress.
    pub tunnel_ingress_addr: Option<String>,
    /// The address the node's tunnel listener actually bound; `null` = off.
    pub tunnel_listener_addr: Option<String>,
    /// Lower-case hex SHA-256 of the listener's certificate leaf, which
    /// connectors pin.
    pub tunnel_cert_sha256: Option<String>,
    /// Why a configured tunnel listener is not running; `null` when it is
    /// active or was never configured.
    pub tunnel_listener_error: Option<String>,
}

/// `PUT /agents/{agent_id}/sites` — narrow or widen an agent's site scope.
#[derive(Debug, Deserialize)]
pub struct UpdateSitesRequest {
    /// `all` (legacy behaviour) or `selected`.
    pub scope: String,
    #[serde(default)]
    pub site_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(flatten)]
    pub pagination: Pagination,
    pub site_id: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
}

/// Window and paging for the probe history endpoint.
#[derive(Debug, Deserialize)]
pub struct SamplesQuery {
    #[serde(flatten)]
    pub pagination: Pagination,
    /// Inclusive lower bound, RFC 3339.
    pub from: Option<String>,
    /// Exclusive upper bound, RFC 3339.
    pub to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CommandRequest {
    /// One of `restart`, `purge_cache`, `block_ip`, `unblock_ip`, `reload`.
    pub command: String,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub duration_seconds: Option<i64>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default = "default_graceful")]
    pub graceful: bool,
}

fn default_graceful() -> bool {
    true
}

/// Rename request: `display_name` is the label shown instead of the hostname.
///
/// Omitting the field, sending `null`, or sending an empty/blank string all
/// clear it, so the hostname shows again. The hostname itself is reported by
/// the agent and cannot be changed here — registration matches on it.
#[derive(Debug, Deserialize, Default)]
pub struct UpdateAgentRequest {
    /// Tri-state: absent leaves the stored label alone, `null` clears it, a
    /// string sets it. It used to be a plain `Option<String>`, which made an
    /// update that only touched another field silently clear the label.
    #[serde(default, deserialize_with = "deserialize_present_nullable")]
    pub display_name: Option<Option<String>>,
    /// Public `host:port` a tunnel connector should dial to reach this agent's
    /// tunnel listener. Absent leaves the stored value alone; an empty string
    /// clears it (the agent stops being offered as a tunnel ingress).
    #[serde(default)]
    pub tunnel_ingress_addr: Option<String>,
    /// Whether the agent may issue ACME certificates and receive DNS provider
    /// credentials. Absent leaves the stored value alone. Turning it off makes
    /// the agent a consumer: it keeps serving the distributed PEM but stops
    /// receiving `acme_dns_config` and stops opening orders.
    #[serde(default)]
    pub acme_issuer: Option<bool>,
    /// Replaces the whole tag list; absent leaves it alone, `[]` clears it.
    /// A change re-pushes the agent's bundle, because visibility (which sites
    /// a tag-targeted site delivers to) changes with it.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

/// Deserializes a present-but-nullable field into `Option<Option<T>>`.
///
/// serde only calls this when the key is present, so the outer `Option`
/// separates "absent" (`None`) from a JSON `null` (`Some(None)`).
pub(crate) fn deserialize_present_nullable<'de, D, T>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Normalises an operator-supplied tunnel ingress address.
///
/// It is the address a connector dials, so it is validated as `host:port` by
/// the same parser the tunnel data plane uses: an ingress the connector could
/// not dial would be advertised to every connector and fail every session.
fn normalise_ingress_addr(raw: &str) -> Result<Option<String>, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    pingwaf_tunnel::protocol::normalize_target(trimmed)
        .map(Some)
        .ok_or_else(|| {
            ApiError::BadRequest(format!(
                "tunnel_ingress_addr '{trimmed}' is not a host:port"
            ))
        })
}

/// Normalises an operator-supplied label: trimmed, blank becomes `None`, and
/// the length/control-character limits are enforced. Returns the value to
/// store.
fn normalise_display_name(
    raw: Option<String>,
) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_DISPLAY_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "display_name must be at most {MAX_DISPLAY_NAME_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "display_name must not contain control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Enrollment options. The minted key does not expire: a node is admitted as
/// long as the token is valid, and it is revoked by deleting the key.
#[derive(Debug, Deserialize, Default)]
pub struct EnrollRequest {
    /// Name recorded on the minted key, so it can be told apart in the key list.
    #[serde(default)]
    pub name: Option<String>,
    /// Control-plane address the agent should dial, e.g.
    /// `https://waf.example.com:9090`.
    ///
    /// Optional: the console pre-fills it with the dashboard address, and when
    /// it is absent the endpoint falls back to the host the operator reached
    /// the dashboard on. A value is accepted only when it is a bare
    /// `http(s)://host[:port]` — the string is embedded in a copy-pasted shell
    /// command, so anything that could change its meaning is rejected instead
    /// of escaped.
    #[serde(default)]
    pub server_url: Option<String>,
}

/// Everything the operator needs to bring a node online: the key, the endpoint
/// to connect to, and the command that uses both.
#[derive(Debug, Serialize)]
pub struct EnrollResponse {
    pub key_id: Uuid,
    /// Agent API key. Returned once — only its bcrypt hash is stored. It is
    /// already part of `install_command`; the console does not display it
    /// separately, but API callers may build their own command from it.
    pub token: String,
    /// gRPC endpoint the agent connects to.
    pub server_url: String,
    /// Installer command: downloads the script, installs the node and starts
    /// its service. When the control plane serves a self-signed certificate
    /// this is a multi-line block that first writes the trust anchor, so the
    /// command works on a fresh host without extra flags (issue: the old
    /// one-liner failed every new node with `unknown issuer` / name mismatch).
    pub install_command: String,
    /// `self_signed` or `uploaded`; `unknown` when no certificate row exists.
    pub certificate_source: String,
    /// Subject alternative names of the served certificate, for display.
    pub certificate_sans: Vec<String>,
    /// Trust anchor the agent has to pin (`--server-ca-cert`). Present only for
    /// a self-signed certificate; an uploaded public chain needs no pinning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_ca_pem: Option<String>,
    /// Name used for SNI and certificate verification (`--server-tls-name`)
    /// when the dialled host is not one of the certificate's SANs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_tls_name: Option<String>,
    /// Operator-facing note when the command could not be made to work as-is
    /// (for example a certificate that names no DNS host at all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_warning: Option<String>,
}

/// Installer published with the repository root, fetched over HTTPS so a bare
/// host needs nothing but `curl`.
const INSTALL_SCRIPT_URL: &str =
    "https://raw.githubusercontent.com/shuaiZend/PingWAF/main/install.sh";

/// Port assumed when the operator's address omits one.
const DEFAULT_GRPC_PORT: &str = "9090";

/// Where the embedded trust anchor is written before the installer copies it
/// to its durable location (`/etc/pingwaf/grpc-ca.pem`).
const CA_TEMP_PATH: &str = "/tmp/pingwaf-cp-ca.pem";

/// Heredoc delimiter for the embedded trust anchor. A PEM body is base64 and
/// can never contain this token, so the here-document cannot be terminated
/// early by the certificate itself.
const CA_HEREDOC_DELIMITER: &str = "PINGWAF_CP_CA_EOF";

/// A validated control-plane address.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ControlPlaneEndpoint {
    /// `scheme://host:port`, ready to be embedded in the command.
    url: String,
    /// Host alone (no brackets, no port), lower-cased for SAN comparison.
    host: String,
}

/// Validates and normalises the address an agent dials.
///
/// The value is embedded in a shell command, so only characters that are inert
/// in every shell are accepted: an `http(s)` scheme, a hostname or a bracketed
/// IPv6 literal, and an optional port. Paths, queries, credentials, whitespace,
/// quotes and metacharacters are rejected rather than escaped — a typo fails
/// here instead of on the node.
fn parse_server_url(raw: &str) -> Result<ControlPlaneEndpoint, ApiError> {
    let invalid = |reason: &str| {
        ApiError::BadRequest(format!("invalid server_url: {reason}"))
    };
    let value = raw.trim();
    if value.is_empty() {
        return Err(invalid("must not be empty"));
    }
    let (scheme, rest) = if let Some(rest) = value.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(invalid("must start with http:// or https://"));
    };

    let (host, port, ipv6) = if let Some(rest) = rest.strip_prefix('[') {
        // Bracketed IPv6 literal: `[2001:db8::1]` or `[2001:db8::1]:9090`.
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(invalid("unterminated IPv6 literal"));
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.')
        {
            return Err(invalid("invalid IPv6 literal"));
        }
        let port = match tail {
            "" => DEFAULT_GRPC_PORT.to_string(),
            tail => {
                let Some(port) = tail.strip_prefix(':') else {
                    return Err(invalid(
                        "unexpected characters after the IPv6 literal",
                    ));
                };
                parse_port(port)?
            },
        };
        (host.to_string(), port, true)
    } else {
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        };
        if host.is_empty() {
            return Err(invalid("missing host"));
        }
        if !host.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_'
        }) {
            return Err(invalid(
                "host may only contain letters, digits, '.', '-' and '_'",
            ));
        }
        if host.starts_with('.')
            || host.ends_with('.')
            || host.starts_with('-')
            || host.contains("..")
        {
            return Err(invalid("malformed host"));
        }
        let port = match port {
            Some(port) => parse_port(port)?,
            None => DEFAULT_GRPC_PORT.to_string(),
        };
        (host.to_string(), port, false)
    };

    let host_for_url = if ipv6 {
        format!("[{host}]")
    } else {
        host.clone()
    };
    Ok(ControlPlaneEndpoint {
        url: format!("{scheme}://{host_for_url}:{port}"),
        host: host.to_ascii_lowercase(),
    })
}

/// Parses a TCP port, rejecting zero and anything above `u16::MAX`.
fn parse_port(raw: &str) -> Result<String, ApiError> {
    let invalid = || {
        ApiError::BadRequest(
            "invalid server_url: port must be 1-65535".to_string(),
        )
    };
    if raw.is_empty()
        || raw.len() > 5
        || !raw.chars().all(|ch| ch.is_ascii_digit())
    {
        return Err(invalid());
    }
    let port: u16 = raw.parse().map_err(|_| invalid())?;
    if port == 0 {
        return Err(invalid());
    }
    Ok(port.to_string())
}

/// Whether one of the certificate's SANs names `host`.
///
/// IP literals are compared after parsing, so `[::1]` in the URL matches
/// `::1` in the certificate.
fn san_covers_host(sans: &[String], host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let host_ip = host.parse::<std::net::IpAddr>().ok();
    sans.iter().any(|san| {
        let san = san.trim().to_ascii_lowercase();
        if san == host {
            return true;
        }
        match (host_ip, san.parse::<std::net::IpAddr>().ok()) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        }
    })
}

/// Picks the name to verify the certificate against when the dialled host is
/// not one of its SANs.
///
/// Prefers the certificate's common name (when it is also a SAN, which is what
/// every generated pair carries), then the first non-`localhost` DNS SAN.
/// Returns `None` when the certificate names no DNS host at all — an IP-only
/// certificate cannot be verified under a hostname.
fn pick_tls_name(sans: &[String], common_name: Option<&str>) -> Option<String> {
    let is_dns_name = |name: &str| name.parse::<std::net::IpAddr>().is_err();
    let dns_sans: Vec<&str> = sans
        .iter()
        .map(|san| san.trim())
        .filter(|san| !san.is_empty() && is_dns_name(san))
        .collect();
    let common_name = common_name
        .map(str::trim)
        .filter(|cn| !cn.is_empty() && is_dns_name(cn));
    if let Some(common_name) = common_name {
        if dns_sans
            .iter()
            .any(|san| san.eq_ignore_ascii_case(common_name))
        {
            return Some(common_name.to_ascii_lowercase());
        }
    }
    dns_sans
        .iter()
        .find(|san| !san.eq_ignore_ascii_case("localhost"))
        .or_else(|| dns_sans.first())
        .map(|san| san.to_ascii_lowercase())
}

/// Builds the copy-paste installer command.
///
/// `ca_pem` is embedded as a here-document rather than referenced by path: the
/// operator pastes one block into a fresh host, and the installer copies the
/// file to `/etc/pingwaf/grpc-ca.pem` so the unit keeps working afterwards.
fn install_command_for(
    server_url: &str,
    token: &str,
    ca_pem: Option<&str>,
    tls_name: Option<&str>,
) -> String {
    let mut flags = format!("--mode agent --server-url {server_url}");
    if ca_pem.is_some() {
        flags.push_str(&format!(" --server-ca-cert {CA_TEMP_PATH}"));
    }
    if let Some(name) = tls_name {
        flags.push_str(&format!(" --server-tls-name {name}"));
    }
    flags.push_str(&format!(" --api-key {token}"));
    let install =
        format!("curl -fsSL {INSTALL_SCRIPT_URL} | sudo bash -s -- {flags}");
    match ca_pem {
        Some(pem) => format!(
            "cat > {CA_TEMP_PATH} <<'{CA_HEREDOC_DELIMITER}'\n{}\n{CA_HEREDOC_DELIMITER}\n{install}",
            pem.replace("\r\n", "\n").trim_end()
        ),
        None => install,
    }
}

/// The TLS facts an enrollment command needs, derived from the served
/// certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EnrollmentTls {
    certificate_source: String,
    certificate_sans: Vec<String>,
    server_ca_pem: Option<String>,
    server_tls_name: Option<String>,
    certificate_warning: Option<String>,
}

/// Derives the trust material for a given dialled host.
///
/// A self-signed certificate is its own trust anchor, so it is returned for the
/// agent to pin. An uploaded chain is treated as publicly trusted: pinning its
/// leaf would break the node at the next renewal.
fn enrollment_tls(
    host: &str,
    cert: Option<&control_plane_certificate::Model>,
) -> EnrollmentTls {
    let Some(cert) = cert else {
        return EnrollmentTls {
            certificate_source: "unknown".to_string(),
            certificate_sans: Vec::new(),
            server_ca_pem: None,
            server_tls_name: None,
            certificate_warning: Some(
                "the control plane has no stored certificate; the command \
                 assumes the gRPC endpoint is publicly trusted"
                    .to_string(),
            ),
        };
    };
    let sans = serde_json::from_value::<Vec<String>>(cert.sans.clone())
        .unwrap_or_default();
    let covered = san_covers_host(&sans, host);
    let self_signed = cert.source == tls_source::SELF_SIGNED;
    let tls_name = if covered {
        None
    } else {
        pick_tls_name(&sans, cert.common_name.as_deref())
    };
    let warning = if !covered && tls_name.is_none() {
        Some(format!(
            "the control plane certificate does not name {host} and carries \
             no DNS name to verify against; upload a certificate covering \
             {host}, or dial a name the certificate carries"
        ))
    } else {
        None
    };
    EnrollmentTls {
        certificate_source: cert.source.clone(),
        certificate_sans: sans,
        server_ca_pem: self_signed.then(|| cert.cert_pem.clone()),
        server_tls_name: tls_name,
        certificate_warning: warning,
    }
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/agents", get(list))
        .route("/agents/enroll", post(enroll))
        .route("/agents/{agent_id}", get(show).patch(update).delete(remove))
        .route("/agents/{agent_id}/sites", axum::routing::put(update_sites))
        .route("/agents/{agent_id}/samples", get(samples))
        .route("/agents/{agent_id}/commands", post(send_command))
        .route("/agents/flush-logs", post(flush_logs))
}

/// Permissions of the key an enrollment mints.
///
/// Only `agent`, deliberately: the token is pasted into the install command,
/// copied to the edge host and kept in its config, so it is the credential most
/// likely to leak. `agent` covers registration, heartbeats and log shipping;
/// anything more would hand the edge a control-plane credential. In particular
/// `read` must not be added: `/mcp` accepts a `read` key as a console read
/// grant. The key is owned by the hidden system principal and MCP rejects
/// system credentials; the permission set is still the first line of defence.
fn enroll_key_permissions() -> Vec<String> {
    vec![permission::AGENT.to_string()]
}

/// `POST /api/v1/agents/enroll` — mints an agent key and returns the command
/// line that installs and starts a node with it.
///
/// The agent registers itself over gRPC on first connect, so running the command
/// is all that is needed for the node to appear in the inventory.
async fn enroll(
    State(state): State<AppState>,
    current: AuthUser,
    headers: HeaderMap,
    Json(payload): Json<EnrollRequest>,
) -> Result<Response, ApiError> {
    require_write(&current)?;

    let name = non_empty(&payload.name).unwrap_or_else(|| {
        format!("agent-enrollment-{}", Utc::now().format("%Y%m%d-%H%M%S"))
    });
    if name.len() > 100 {
        return Err(ApiError::BadRequest(
            "name must be at most 100 characters".to_string(),
        ));
    }

    // Machine credentials belong to the hidden system principal, not to the
    // administrator who happened to click "Add node": disabling or renaming
    // that account must not strand the enrolled edge.
    let system = crate::seed_system_user(&state.db)
        .await
        .map_err(ApiError::internal)?;
    let (model, token) =
        mint_key(&state, system.id, name, enroll_key_permissions(), None)
            .await?;

    // The operator may override the address (a reverse proxy, a different
    // gRPC port, a name only the agents can resolve); otherwise it is derived
    // from the dashboard host exactly as before.
    let endpoint = match payload.server_url.as_deref() {
        Some(raw) => parse_server_url(raw)?,
        None => parse_server_url(&agent_server_url(&state, &headers))?,
    };
    let certificate = crate::api::system_tls::active_certificate(&state)
        .await
        .ok()
        .flatten();
    let tls = enrollment_tls(&endpoint.host, certificate.as_ref());
    let install_command = install_command_for(
        &endpoint.url,
        &token,
        tls.server_ca_pem.as_deref(),
        tls.server_tls_name.as_deref(),
    );

    tracing::info!(
        key_id = %model.id,
        requested_by = %current.id,
        server_url = %endpoint.url,
        certificate_source = %tls.certificate_source,
        tls_name = tls.server_tls_name.as_deref().unwrap_or_default(),
        "agent enrollment created"
    );

    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            key_id: model.id,
            token,
            server_url: endpoint.url,
            install_command,
            certificate_source: tls.certificate_source,
            certificate_sans: tls.certificate_sans,
            server_ca_pem: tls.server_ca_pem,
            server_tls_name: tls.server_tls_name,
            certificate_warning: tls.certificate_warning,
        }),
    )
        .into_response())
}

/// Best-effort gRPC endpoint for the agent to dial.
///
/// The control plane only knows its bind address (`0.0.0.0:9090`), which is not
/// routable from another server, so the port is combined with the host the
/// operator reached the dashboard on.
pub(crate) fn agent_server_url(
    state: &AppState,
    headers: &HeaderMap,
) -> String {
    let port = state
        .config
        .grpc_addr
        .rsplit(':')
        .next()
        .filter(|raw| !raw.is_empty())
        .unwrap_or("9090");
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(host_without_port)
        .filter(|host| !host.is_empty() && *host != "localhost")
        .unwrap_or("localhost");
    let scheme = request_scheme(
        headers,
        state.control_tls.is_enabled(),
        state.config.passkey_trust_forwarded_proto,
    );
    format!("{scheme}://{host}:{port}")
}

/// The scheme the browser used to reach the console.
///
/// The endpoint handed to an agent has to speak the same scheme the operator's
/// browser used: the gRPC listener serves TLS by default, so a hard-coded
/// `http://` produces a command whose plaintext h2 preface hits a TLS port and
/// fails the handshake (the agent only shows a cryptic h2 error). A reverse
/// proxy that terminates TLS hides the browser's scheme, so
/// `X-Forwarded-Proto` is believed first and the `Referer` — which is the
/// console page the operator is looking at — second. Only when neither is
/// usable does the listener decide.
///
/// This value only shapes a piece of copyable text; it never decides how a
/// connection is encrypted, and the endpoint still requires an authenticated
/// caller with write access.
///
/// `X-Forwarded-Proto` is believed only when the deployment opted into
/// trusting forwarded headers (`passkey_trust_forwarded_proto`), the same
/// switch the passkey origin check uses: a direct caller must not be able to
/// talk the control plane into advertising a scheme it never served.
fn request_scheme(
    headers: &HeaderMap,
    tls_enabled: bool,
    trust_forwarded_proto: bool,
) -> &'static str {
    fn known(raw: &str) -> Option<&'static str> {
        let raw = raw.trim();
        if raw.eq_ignore_ascii_case("https") {
            Some("https")
        } else if raw.eq_ignore_ascii_case("http") {
            Some("http")
        } else {
            None
        }
    }

    let forwarded = if trust_forwarded_proto {
        headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .and_then(known)
    } else {
        None
    };
    if let Some(scheme) = forwarded {
        return scheme;
    }
    if let Some(scheme) = headers
        .get(header::REFERER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once("://"))
        .and_then(|(scheme, _)| known(scheme))
    {
        return scheme;
    }
    if tls_enabled {
        "https"
    } else {
        "http"
    }
}

/// Strips the port from a `Host` header value, keeping IPv6 literals intact.
fn host_without_port(raw: &str) -> &str {
    if let Some(end) = raw.find(']') {
        return &raw[..=end];
    }
    match raw.rsplit_once(':') {
        Some((host, _)) if !host.is_empty() => host,
        _ => raw,
    }
}

/// `GET /api/v1/agents`
async fn list(
    State(state): State<AppState>,
    current: AuthUser,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<AgentResponse>>, ApiError> {
    let pagination = query.pagination.normalise();

    let site_filter = match non_empty(&query.site_id) {
        Some(raw) => Some(parse_uuid(&raw, "site id")?),
        None => None,
    };
    if let Some(id) = site_filter {
        // Enforces visibility even when the caller passes a site they cannot see.
        load_site_read(&state.db, id, &current).await?;
    }

    let mut condition = Condition::all();
    // Which agents may the caller see? Administrators see the fleet; other
    // accounts see the agents that serve at least one of their sites. A
    // site filter narrows that to the agents serving that one site.
    let visible_agent_ids: Option<Vec<Uuid>> = if current.is_admin() {
        None
    } else {
        let owned: Vec<Uuid> = site::Entity::find()
            .filter(site::Column::UserId.eq(current.id))
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| row.id)
            .collect();
        if owned.is_empty() {
            Some(Vec::new())
        } else {
            let map = crate::grpc::agent_visible_site_map(&state.db).await?;
            Some(
                map.into_iter()
                    .filter(|(_, sites)| {
                        sites.iter().any(|id| owned.contains(id))
                    })
                    .map(|(agent_id, _)| agent_id)
                    .collect(),
            )
        }
    };
    if let Some(ids) = &visible_agent_ids {
        condition = condition.add(if ids.is_empty() {
            // SeaORM renders an empty `IN` list inconsistently across
            // backends; an impossible id keeps the predicate explicit.
            agent::Column::Id.eq(Uuid::nil())
        } else {
            agent::Column::Id.is_in(ids.clone())
        });
    }
    if let Some(id) = site_filter {
        let serving = crate::grpc::agents_serving_site(&state.db, id).await?;
        condition = condition.add(if serving.is_empty() {
            agent::Column::Id.eq(Uuid::nil())
        } else {
            agent::Column::Id.is_in(serving)
        });
    }
    if let Some(status) = non_empty(&query.status) {
        if !agent_status::is_valid(&status) {
            return Err(ApiError::BadRequest(format!(
                "unknown agent status '{status}'"
            )));
        }
        condition = condition.add(agent::Column::Status.eq(status));
    }
    if let Some(search) = non_empty(&query.search) {
        let pattern = format!("%{}%", search.to_lowercase());
        condition = condition.add(
            Condition::any()
                .add(agent::Column::Hostname.like(&pattern))
                .add(agent::Column::DisplayName.like(&pattern))
                .add(agent::Column::IpAddress.like(&pattern)),
        );
    }

    let paginator = agent::Entity::find()
        .filter(condition)
        .order_by_desc(agent::Column::RegisteredAt)
        .paginate(&state.db, pagination.limit());

    let total = paginator.num_items().await?;
    let rows = paginator.fetch_page(pagination.index()).await?;
    let items = enrich(&state, rows, &current).await?;

    Ok(Json(Page::new(items, total, pagination)))
}

/// `GET /api/v1/agents/{agent_id}`
async fn show(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
) -> Result<Json<AgentResponse>, ApiError> {
    let id = parse_uuid(&agent_id, "agent id")?;
    let row = load_agent(&state, id, &current).await?;
    let mut items = enrich(&state, vec![row], &current).await?;
    Ok(Json(items.remove(0)))
}

/// `PATCH /api/v1/agents/{agent_id}` — set or clear the operator label.
///
/// Only the label changes: `hostname` is the agent's identity and stays as
/// reported. An empty or missing value clears the label, so the console falls
/// back to the hostname.
async fn update(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Json(payload): Json<UpdateAgentRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    let row = load_agent(&state, id, &current).await?;

    let ingress = payload
        .tunnel_ingress_addr
        .as_deref()
        .map(normalise_ingress_addr)
        .transpose()?;
    let previous_issuer = row.acme_issuer;
    let previous_tags = row.tags.clone();
    let mut active: agent::ActiveModel = row.into();
    let mut renamed = false;
    if let Some(display_name) = payload.display_name {
        let display_name = normalise_display_name(display_name)?;
        renamed = display_name.is_some();
        active.display_name = Set(display_name);
    }
    let mut ingress_changed = false;
    if let Some(ingress) = ingress {
        ingress_changed = true;
        active.tunnel_ingress_addr = Set(ingress);
    }
    let mut issuer_changed = false;
    if let Some(acme_issuer) = payload.acme_issuer {
        issuer_changed = previous_issuer != acme_issuer;
        active.acme_issuer = Set(acme_issuer);
    }
    let mut tags_changed = false;
    if let Some(tags) = payload.tags {
        let tags = normalise_tags(&tags)?;
        tags_changed = previous_tags != tags;
        active.tags = Set(tags);
    }
    active.update(&state.db).await?;

    tracing::info!(
        agent_id = %id,
        renamed,
        ingress_changed,
        issuer_changed,
        tags_changed,
        "agent updated"
    );

    // Both flags decide what the next bundle contains: the issuer scope picks
    // the ACME material, and the tags pick which tag-targeted sites the agent
    // may see. Either way the agent has to receive the new scope now.
    if issuer_changed || tags_changed {
        if let Err(err) =
            crate::grpc::repush_agent_config(&state.db, &state.agents, id).await
        {
            tracing::warn!(
                agent_id = %id,
                error = %err,
                "could not push the agent scope change"
            );
        }
    }

    // A connector dials the address recorded here, so a change has to reach
    // every connected connector now instead of on its next reconnect.
    if ingress_changed {
        crate::grpc::notify_all_tunnel_connectors(&state.db).await;
    }

    let row = load_agent(&state, id, &current).await?;
    let mut items = enrich(&state, vec![row], &current).await?;
    Ok(Json(items.remove(0)))
}

fn validate_site_scope(scope: &str) -> Result<(), ApiError> {
    if scope == "all" || scope == "selected" {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "scope must be 'all' or 'selected'".to_string(),
        ))
    }
}

/// `PUT /api/v1/agents/{agent_id}/sites` — set the agent's site scope.
///
/// `all` means every site in the deployment; `selected` limits the config
/// bundle to the listed sites, which is the memory win for a multi-site edge.
/// Assignments are bound to the agent, not to the site's creator: an
/// administrator may assign any site to any agent.
async fn update_sites(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Json(payload): Json<UpdateSitesRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    let row = load_agent(&state, id, &current).await?;

    let scope = payload.scope.trim();
    validate_site_scope(scope)?;

    let mut site_ids: Vec<Uuid> = Vec::new();
    if scope == "selected" {
        let mut seen = std::collections::HashSet::new();
        for site_id in payload.site_ids {
            if !seen.insert(site_id) {
                continue;
            }
            let _site = site::Entity::find_by_id(site_id)
                .one(&state.db)
                .await?
                .ok_or_else(|| {
                    ApiError::NotFound(format!("site {site_id} not found"))
                })?;
            // Assignment is bound to the agent, not to the site's creator:
            // an administrator may assign any site to any agent.
            site_ids.push(site_id);
        }
    }

    let txn = state.db.begin().await?;
    let mut active: agent::ActiveModel = row.into();
    active.site_scope = Set(scope.to_string());
    // The legacy single binding is superseded by the explicit scope.
    active.site_id = Set(None);
    active.update(&txn).await?;
    agent_sites::Entity::delete_many()
        .filter(agent_sites::Column::AgentId.eq(id))
        .exec(&txn)
        .await?;
    if scope == "selected" {
        for site_id in &site_ids {
            agent_sites::ActiveModel {
                agent_id: Set(id),
                site_id: Set(*site_id),
                created_at: Set(chrono::Utc::now()),
            }
            .insert(&txn)
            .await?;
        }
    }
    txn.commit().await?;

    if let Err(err) =
        crate::grpc::repush_agent_config(&state.db, &state.agents, id).await
    {
        tracing::warn!(%id, error = %err, "could not push the new site scope to the agent");
    }
    tracing::info!(
        agent_id = %id,
        scope,
        sites = site_ids.len(),
        requested_by = %current.id,
        "agent site scope updated"
    );

    let row = load_agent(&state, id, &current).await?;
    let mut items = enrich(&state, vec![row], &current).await?;
    Ok(Json(items.remove(0)))
}

/// `GET /api/v1/agents/{agent_id}/samples` — host probe history, newest first.
///
/// Cumulative counters (network and disk totals) are returned raw; the caller
/// differences consecutive rows to obtain rates.
async fn samples(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Query(query): Query<SamplesQuery>,
) -> Result<Json<Page<host_sample::Model>>, ApiError> {
    let id = parse_uuid(&agent_id, "agent id")?;
    load_agent(&state, id, &current).await?;

    let pagination = query.pagination.normalise();
    let from = parse_optional_datetime(&query.from, "from")?;
    let to = parse_optional_datetime(&query.to, "to")?;

    let mut condition =
        Condition::all().add(host_sample::Column::AgentId.eq(id));
    if let Some(at) = from {
        condition = condition.add(host_sample::Column::SampledAt.gte(at));
    }
    if let Some(at) = to {
        condition = condition.add(host_sample::Column::SampledAt.lt(at));
    }

    let paginator = host_sample::Entity::find()
        .filter(condition)
        .order_by_desc(host_sample::Column::SampledAt)
        .paginate(&state.db, pagination.limit());

    let total = paginator.num_items().await?;
    let items = paginator.fetch_page(pagination.index()).await?;

    Ok(Json(Page::new(items, total, pagination)))
}

/// `DELETE /api/v1/agents/{agent_id}` — de-registers an agent.
async fn remove(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    load_agent(&state, id, &current).await?;

    agent::Entity::delete_by_id(id).exec(&state.db).await?;
    state.agents.force_disconnect(&id).await;
    // The row is gone, so nothing will ever connect under this id again:
    // drop its queued commands now instead of waiting for a sweep that only
    // looks at rows which still exist (2026-10-19 review).
    state.agents.forget(&[id]).await;

    tracing::info!(agent_id = %id, requested_by = %current.id, "agent de-registered");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/v1/agents/{agent_id}/commands`
async fn send_command(
    State(state): State<AppState>,
    current: AuthUser,
    Path(agent_id): Path<String>,
    Json(payload): Json<CommandRequest>,
) -> Result<Response, ApiError> {
    require_write(&current)?;
    let id = parse_uuid(&agent_id, "agent id")?;
    load_agent(&state, id, &current).await?;

    let site_id = match non_empty(&payload.site_id) {
        Some(raw) => {
            let parsed = parse_uuid(&raw, "site id")?;
            load_site_read(&state.db, parsed, &current).await?;
            Some(parsed)
        },
        None => None,
    };

    let command = build_command(&payload, site_id)?;
    let delivered = state.agents.send_command(&id, command).await;

    tracing::info!(
        agent_id = %id,
        command = %payload.command,
        delivered,
        requested_by = %current.id,
        "command issued to agent"
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "agent_id": id,
            "command": payload.command,
            "delivered": delivered,
            "queued": !delivered,
        })),
    )
        .into_response())
}

/// `POST /api/v1/agents/flush-logs`
///
/// Asks every connected agent to flush its in-memory log buffer now. Offline
/// agents are counted but not queued: replaying "flush" after a reconnect has
/// no value and would only occupy a pending-command slot.
async fn flush_logs(
    State(state): State<AppState>,
    current: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_write(&current)?;

    let payload = CommandRequest {
        command: "flush_logs".to_string(),
        site_id: None,
        ip_addresses: Vec::new(),
        urls: Vec::new(),
        tags: Vec::new(),
        duration_seconds: None,
        reason: Some("requested from the log page".to_string()),
        graceful: true,
    };

    let connected = state.agents.snapshot().await;
    let mut delivered = 0usize;
    for agent in &connected {
        let command = build_command(&payload, None)?;
        if state.agents.send_command_now(&agent.id, command).await {
            delivered += 1;
        }
    }

    let registered = agent::Entity::find().count(&state.db).await? as usize;
    let offline = registered.saturating_sub(connected.len());
    tracing::info!(
        delivered,
        offline,
        requested_by = %current.email,
        "log flush broadcast"
    );

    Ok(Json(serde_json::json!({
        "delivered": delivered,
        "offline": offline,
    })))
}

/// Loads an agent and checks that `current` may see it.
pub async fn load_agent(
    state: &AppState,
    id: Uuid,
    current: &AuthUser,
) -> Result<agent::Model, ApiError> {
    let row = agent::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("agent {id} not found")))?;

    if !current.is_admin() {
        let owned: Vec<Uuid> = site::Entity::find()
            .filter(site::Column::UserId.eq(current.id))
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| row.id)
            .collect();
        let visible =
            crate::grpc::agent_visible_site_ids(&state.db, &row).await?;
        if !visible.iter().any(|site_id| owned.contains(site_id)) {
            return Err(ApiError::NotFound(format!("agent {id} not found")));
        }
    }
    Ok(row)
}

/// Attaches live connection state and site domain to agent rows.
///
/// Non-admin callers only see the site ids/domains they own, so an agent
/// shared across sites never reveals another tenant's domains.
async fn enrich(
    state: &AppState,
    rows: Vec<agent::Model>,
    current: &AuthUser,
) -> Result<Vec<AgentResponse>, ApiError> {
    let agent_ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let assignments: std::collections::HashMap<Uuid, Vec<Uuid>> =
        if agent_ids.is_empty() {
            Default::default()
        } else {
            let mut map: std::collections::HashMap<Uuid, Vec<Uuid>> =
                Default::default();
            for row in agent_sites::Entity::find()
                .filter(agent_sites::Column::AgentId.is_in(agent_ids))
                .all(&state.db)
                .await?
            {
                map.entry(row.agent_id).or_default().push(row.site_id);
            }
            map
        };

    let domains: std::collections::HashMap<Uuid, String> = {
        let mut ids: Vec<Uuid> =
            rows.iter().filter_map(|row| row.site_id).collect();
        for assigned in assignments.values() {
            ids.extend(assigned.iter().copied());
        }
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            Default::default()
        } else {
            site::Entity::find()
                .filter(site::Column::Id.is_in(ids))
                .all(&state.db)
                .await?
                .into_iter()
                .map(|row| (row.id, row.domain))
                .collect()
        }
    };

    let allowed_sites: Option<std::collections::HashSet<Uuid>> =
        if current.is_admin() {
            None
        } else {
            Some(
                site::Entity::find()
                    .filter(site::Column::UserId.eq(current.id))
                    .all(&state.db)
                    .await?
                    .into_iter()
                    .map(|row| row.id)
                    .collect(),
            )
        };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let connected = state.agents.is_connected(&row.id).await;
        let mut site_ids: Vec<Uuid> = if row.site_scope == "selected" {
            assignments.get(&row.id).cloned().unwrap_or_default()
        } else {
            row.site_id.into_iter().collect()
        };
        if let Some(allowed) = &allowed_sites {
            site_ids.retain(|id| allowed.contains(id));
        }
        let site_domains: Vec<String> = site_ids
            .iter()
            .filter_map(|id| domains.get(id).cloned())
            .collect();
        let expected_config_hash = state.agents.config_target(row.id).await;
        let config_in_sync = expected_config_hash
            .as_deref()
            .is_none_or(|target| row.config_hash.as_deref() == Some(target));
        out.push(AgentResponse {
            id: row.id,
            site_domain: row.site_id.and_then(|id| {
                allowed_sites
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(&id))
                    .then(|| domains.get(&id).cloned())
                    .flatten()
            }),
            site_id: row.site_id.filter(|id| {
                allowed_sites
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(id))
            }),
            site_scope: row.site_scope.clone(),
            acme_issuer: row.acme_issuer,
            tags: row.tags.clone(),
            site_ids,
            site_domains,
            name: row
                .display_name
                .clone()
                .unwrap_or_else(|| row.hostname.clone()),
            display_name: row.display_name,
            hostname: row.hostname,
            ip_address: row.ip_address,
            public_ip: row.public_ip,
            private_ip: row.private_ip,
            peer_ip: row.peer_ip,
            peer_ip_seen_at: row.peer_ip_seen_at,
            version: row.version,
            os_info: row.os_info,
            cpu_cores: row.cpu_cores,
            memory_bytes: row.memory_bytes,
            total_memory_bytes: row.total_memory_bytes,
            used_memory_bytes: row.used_memory_bytes,
            process_rss_bytes: row.process_rss_bytes,
            status: row.status,
            status_reason: state.agents.apply_error(&row.id).await,
            logs_dropped: state.agents.log_drops(&row.id).await,
            api_key_id: row.api_key_id,
            config_hash: row.config_hash,
            expected_config_hash,
            config_in_sync,
            last_heartbeat: row.last_heartbeat,
            last_seen: row.last_heartbeat,
            last_config_sync_at: row.last_config_sync_at,
            last_policy_sync_at: row.last_policy_sync_at,
            registered_at: row.registered_at,
            connected,
            pending_commands: state.agents.pending_count(&row.id).await,
            grpc_tls: state.config.grpc_tls_enabled(),
            tunnel_ingress_addr: row.tunnel_ingress_addr,
            tunnel_listener_addr: row.tunnel_listener_addr,
            tunnel_cert_sha256: row.tunnel_cert_sha256,
            tunnel_listener_error: row.tunnel_listener_error,
        });
    }
    Ok(out)
}

/// Bounds the `block_ip` duration (D12).
///
/// `None` and `0` both mean "permanent" in the protocol; a negative value used
/// to reach the agent as-is, and an absurdly large one pinned a block for
/// centuries. The value is rejected rather than clamped so a caller never gets
/// a silently different block lifetime than it asked for.
fn validate_block_duration(duration: Option<i64>) -> Result<i64, ApiError> {
    let duration = duration.unwrap_or(0);
    if !(0..=MAX_BLOCK_DURATION_SECONDS).contains(&duration) {
        return Err(ApiError::BadRequest(format!(
            "duration_seconds must be between 0 (permanent) and \
             {MAX_BLOCK_DURATION_SECONDS} (one year), got {duration}"
        )));
    }
    Ok(duration)
}

/// Bounds the url and tag selectors of a `purge_cache` command (D12).
///
/// The list is copied into one command per agent, so an unbounded list is
/// amplified by the fleet size. Blank entries are dropped (same tolerance as
/// `POST /cache/purge`), and the count and per-entry length are capped.
fn validate_purge_selectors(
    urls: &[String],
    tags: &[String],
) -> Result<(Vec<String>, Vec<String>), ApiError> {
    let clean = |items: &[String]| -> Vec<String> {
        items
            .iter()
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    };
    let urls = clean(urls);
    let tags = clean(tags);

    if urls.len() > MAX_PURGE_URLS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_PURGE_URLS} urls can be purged in one command"
        )));
    }
    if tags.len() > MAX_PURGE_TAGS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_PURGE_TAGS} tags can be purged in one command"
        )));
    }
    for item in urls.iter().chain(tags.iter()) {
        if item.len() > MAX_PURGE_SELECTOR_LEN {
            return Err(ApiError::BadRequest(format!(
                "a url or tag may be at most {MAX_PURGE_SELECTOR_LEN} \
                 characters, got {}",
                item.len()
            )));
        }
    }
    Ok((urls, tags))
}

/// Turns a dashboard command request into the protocol message.
pub fn build_command(
    payload: &CommandRequest,
    site_id: Option<Uuid>,
) -> Result<ServerCommand, ApiError> {
    let site = site_id.map(|id| id.to_string()).unwrap_or_default();
    let (kind, body) = match payload.command.as_str() {
        "restart" => (
            command_type::RESTART_AGENT,
            Some(server_command_payload::RestartAgent(RestartAgentCommand {
                reason: payload.reason.clone().unwrap_or_else(|| "requested from dashboard".to_string()),
                graceful: payload.graceful,
            })),
        ),
        "reload" => (command_type::CONFIG_RELOAD, None),
        "flush_logs" => (
            command_type::FLUSH_LOGS,
            Some(server_command_payload::FlushLogs(FlushLogsCommand {
                reason: payload
                    .reason
                    .clone()
                    .unwrap_or_else(|| "requested from dashboard".to_string()),
            })),
        ),
        "purge_cache" => {
            let (urls, tags) =
                validate_purge_selectors(&payload.urls, &payload.tags)?;
            (
                command_type::PURGE_CACHE,
                Some(server_command_payload::PurgeCache(PurgeCacheCommand {
                    site_id: site.clone(),
                    urls,
                    tags,
                })),
            )
        },
        "block_ip" => {
            if payload.ip_addresses.is_empty() {
                return Err(ApiError::BadRequest(
                    "ip_addresses must not be empty".to_string(),
                ));
            }
            // Reuse the manual-block guard: every entry goes through the
            // same /16 (v4) and /32 (v6) ceiling as `POST /blocked-ips/block`,
            // so a command can never blanket-ban `0.0.0.0/0`, and each entry
            // is written back in its normalised (host bits truncated,
            // mapped-v6 collapsed) form so agents key on one canonical
            // string.
            let normalized: Vec<String> = payload
                .ip_addresses
                .iter()
                .map(|raw| {
                    crate::api::blocked_ips::parse_block_target(raw)
                        .map(|target| target.as_stored())
                })
                .collect::<Result<_, _>>()?;
            (
                command_type::BLOCK_IP,
                Some(server_command_payload::BlockIp(BlockIpCommand {
                    site_id: site.clone(),
                    ip_addresses: normalized,
                    duration_seconds: validate_block_duration(
                        payload.duration_seconds,
                    )?,
                    reason: payload
                        .reason
                        .clone()
                        .unwrap_or_else(|| "blocked from dashboard".to_string()),
                })),
            )
        }
        "unblock_ip" => {
            if payload.ip_addresses.is_empty() {
                return Err(ApiError::BadRequest(
                    "ip_addresses must not be empty".to_string(),
                ));
            }
            // No width guard here — unblocking must never be stricter than
            // blocking — but the same normalisation, so the key matches the
            // one the block was stored under and the agent's exact removal
            // hits.
            let normalized: Vec<String> = payload
                .ip_addresses
                .iter()
                .map(|raw| crate::api::blocked_ips::parse_unblock_target(raw))
                .collect::<Result<_, _>>()?;
            (
                command_type::UNBLOCK_IP,
                Some(server_command_payload::UnblockIp(
                    pingwaf_proto::control_plane::UnblockIpCommand {
                        site_id: site.clone(),
                        ip_addresses: normalized,
                    },
                )),
            )
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "unknown command '{other}'; expected restart, reload, purge_cache, block_ip, \
                 unblock_ip or flush_logs"
            )))
        }
    };

    Ok(ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        r#type: kind,
        issued_at: now_timestamp(),
        payload: body,
    })
}

/// The generated `oneof payload` module of `ServerCommand`.
mod server_command_payload {
    pub use pingwaf_proto::control_plane::server_command::Payload::{
        BlockIp, FlushLogs, PurgeCache, RestartAgent, UnblockIp,
    };
}

/// Filters a site scope for the log endpoints, shared with [`crate::api::logs`].
pub fn resolve_site_scope(
    requested: &Option<String>,
    current: &AuthUser,
) -> Result<Option<Uuid>, ApiError> {
    let parsed = match non_empty(requested) {
        Some(raw) => Some(parse_uuid(&raw, "site id")?),
        None => None,
    };
    scope_site(parsed, current)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn request(command: &str) -> CommandRequest {
        CommandRequest {
            command: command.to_string(),
            site_id: None,
            ip_addresses: Vec::new(),
            urls: Vec::new(),
            tags: Vec::new(),
            duration_seconds: None,
            reason: None,
            graceful: true,
        }
    }

    /// The enrollment key is handed to the edge node (install command, agent
    /// config, shell history, `ps`), so it must carry `agent` and nothing else.
    /// A `read` bit here used to turn the data-plane credential into a console
    /// read grant through `/mcp` (see `mcp::auth::key_principal`).
    #[test]
    fn enroll_key_has_only_agent_permission() {
        assert_eq!(
            vec![permission::AGENT.to_string()],
            enroll_key_permissions()
        );
        // Not empty either: `key_allows_agent` treats an empty permission set
        // as an agent key, but an explicit `agent` is what the mint writes.
        assert!(!enroll_key_permissions().is_empty());
    }

    #[test]
    fn site_scope_accepts_only_all_or_selected() {
        assert!(validate_site_scope("all").is_ok());
        assert!(validate_site_scope("selected").is_ok());
        assert!(validate_site_scope("some").is_err());
        assert!(validate_site_scope("").is_err());
    }

    #[test]
    fn known_commands_build_messages() {
        let site = Uuid::new_v4();
        let command = build_command(&request("restart"), Some(site)).unwrap();
        assert_eq!(command.r#type, command_type::RESTART_AGENT);
        assert!(!command.command_id.is_empty());

        let command = build_command(&request("reload"), None).unwrap();
        assert_eq!(command.r#type, command_type::CONFIG_RELOAD);
        assert!(command.payload.is_none());
    }

    #[test]
    fn ip_commands_require_addresses() {
        assert!(build_command(&request("block_ip"), None).is_err());
        assert!(build_command(&request("unblock_ip"), None).is_err());

        let mut with_ips = request("block_ip");
        with_ips.ip_addresses = vec!["10.0.0.1".to_string()];
        let command = build_command(&with_ips, None).unwrap();
        assert_eq!(command.r#type, command_type::BLOCK_IP);
    }

    #[test]
    fn unknown_commands_are_rejected() {
        assert!(build_command(&request("self-destruct"), None).is_err());
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn enrollment_scheme_follows_the_browser() {
        // A trusted TLS-terminating proxy is authoritative about the scheme.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "https")]),
                false,
                true
            ),
            "https"
        );
        // A proxy chain reports the client-facing scheme first.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "https, http")]),
                false,
                true
            ),
            "https"
        );
        // Header values are case-insensitive, like the tokens they carry.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "HTTPS")]),
                false,
                true
            ),
            "https"
        );
        // Without the trust opt-in the same header must not be believed.
        assert_eq!(
            request_scheme(
                &headers(&[("x-forwarded-proto", "https")]),
                false,
                false
            ),
            "http"
        );
        // The console page the operator is looking at decides even when the
        // forwarded header is not trusted — a proxy may not set it at all.
        assert_eq!(
            request_scheme(
                &headers(&[("referer", "https://waf.example.com:9080/agents")]),
                false,
                false
            ),
            "https"
        );
        assert_eq!(
            request_scheme(
                &headers(&[("referer", "http://10.0.0.5:9080/agents")]),
                false,
                true
            ),
            "http"
        );
        // Junk in a header is ignored instead of being echoed into the command.
        assert_eq!(
            request_scheme(
                &headers(&[
                    ("x-forwarded-proto", "ftp"),
                    ("referer", "https://waf.example.com/")
                ]),
                false,
                true
            ),
            "https"
        );
        assert_eq!(
            request_scheme(&headers(&[("referer", "not a url")]), false, true),
            "http"
        );
        // Nothing usable: fall back to whether this listener serves TLS.
        assert_eq!(request_scheme(&HeaderMap::new(), true, false), "https");
        assert_eq!(request_scheme(&HeaderMap::new(), false, false), "http");
    }

    fn ips(command: &str, addresses: &[&str]) -> CommandRequest {
        let mut req = request(command);
        req.ip_addresses = addresses.iter().map(|s| s.to_string()).collect();
        req
    }

    fn block_payload(req: &CommandRequest) -> Vec<String> {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::BlockIp(cmd) => cmd.ip_addresses,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    fn unblock_payload(req: &CommandRequest) -> Vec<String> {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::UnblockIp(cmd) => cmd.ip_addresses,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn block_ip_rejects_cidrs_wider_than_the_manual_block_guard() {
        for raw in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/8",
            "2001:db8::/16",
            // /96 v6 numerically covers the whole IPv4-mapped space; it is
            // the mapped spelling of 0.0.0.0/0 and must hit the same guard.
            "::ffff:0:0/96",
        ] {
            let err = build_command(&ips("block_ip", &[raw]), None)
                .err()
                .unwrap_or_else(|| panic!("{raw} must be rejected"));
            assert!(err.to_string().contains("too broad"), "{raw}: {err}");
        }
    }

    #[test]
    fn block_ip_normalises_targets_like_the_manual_block_path() {
        assert_eq!(
            block_payload(&ips("block_ip", &["203.0.113.99/24"])),
            vec!["203.0.113.0/24".to_string()]
        );
        assert_eq!(
            block_payload(&ips("block_ip", &[" 203.0.113.7 "])),
            vec!["203.0.113.7".to_string()]
        );
        assert_eq!(
            block_payload(&ips(
                "block_ip",
                &["::ffff:203.0.113.0/120", "2001:db8::/32"]
            )),
            vec!["203.0.113.0/24".to_string(), "2001:db8::/32".to_string()]
        );
        // /104 on a mapped address maps to a v4 /8 — beyond the v4 ceiling.
        assert!(build_command(
            &ips("block_ip", &["::ffff:10.0.0.0/104"]),
            None
        )
        .is_err());
    }

    fn purge_payload(req: &CommandRequest) -> PurgeCacheCommand {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::PurgeCache(cmd) => cmd,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    fn block_duration(req: &CommandRequest) -> i64 {
        match build_command(req, None).unwrap().payload.unwrap() {
            server_command_payload::BlockIp(cmd) => cmd.duration_seconds,
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    /// D12: a negative duration used to reach the agent verbatim, and an
    /// absurd one pinned a block for centuries. `0` stays "permanent".
    #[test]
    fn block_ip_duration_is_bounded() {
        let mut req = ips("block_ip", &["203.0.113.7"]);

        req.duration_seconds = None;
        assert_eq!(block_duration(&req), 0, "absent means permanent");
        req.duration_seconds = Some(0);
        assert_eq!(block_duration(&req), 0, "zero means permanent");
        req.duration_seconds = Some(3600);
        assert_eq!(block_duration(&req), 3600);
        req.duration_seconds = Some(MAX_BLOCK_DURATION_SECONDS);
        assert_eq!(block_duration(&req), MAX_BLOCK_DURATION_SECONDS);

        for bad in [-1, -86_400, MAX_BLOCK_DURATION_SECONDS + 1, i64::MAX] {
            let mut req = ips("block_ip", &["203.0.113.7"]);
            req.duration_seconds = Some(bad);
            match build_command(&req, None) {
                Err(ApiError::BadRequest(message)) => {
                    assert!(
                        message.contains("duration_seconds"),
                        "{bad}: {message}"
                    );
                },
                other => panic!("{bad} must be refused, got {other:?}"),
            }
        }
    }

    /// D12: the url/tag lists are copied into one command per agent, so an
    /// unbounded list is amplified by the fleet. Blank entries are dropped,
    /// matching `POST /cache/purge`.
    #[test]
    fn purge_cache_selectors_are_bounded() {
        let mut req = request("purge_cache");
        req.urls = vec![" /a ".into(), "".into(), "/b".into()];
        req.tags = vec![" tag1 ".into()];
        let cmd = purge_payload(&req);
        assert_eq!(cmd.urls, vec!["/a".to_string(), "/b".to_string()]);
        assert_eq!(cmd.tags, vec!["tag1".to_string()]);

        let mut overflow = request("purge_cache");
        overflow.urls =
            (0..=MAX_PURGE_URLS).map(|_| "/x".to_string()).collect();
        assert!(matches!(
            build_command(&overflow, None),
            Err(ApiError::BadRequest(_))
        ));

        let mut too_many_tags = request("purge_cache");
        too_many_tags.tags =
            (0..=MAX_PURGE_TAGS).map(|i| format!("t{i}")).collect();
        assert!(matches!(
            build_command(&too_many_tags, None),
            Err(ApiError::BadRequest(_))
        ));

        let mut long_url = request("purge_cache");
        long_url.urls = vec!["a".repeat(MAX_PURGE_SELECTOR_LEN + 1)];
        assert!(matches!(
            build_command(&long_url, None),
            Err(ApiError::BadRequest(_))
        ));

        // Exactly at the limits is still accepted.
        let mut at_limit = request("purge_cache");
        at_limit.urls = vec!["a".repeat(MAX_PURGE_SELECTOR_LEN)];
        at_limit.tags = (0..MAX_PURGE_TAGS).map(|i| format!("t{i}")).collect();
        assert!(build_command(&at_limit, None).is_ok());
    }

    #[test]
    fn unblock_ip_is_normalised_but_not_width_guarded() {
        // Same normalisation as blocking, so the exact key matches.
        assert_eq!(
            unblock_payload(&ips(
                "unblock_ip",
                &["203.0.113.99/24", "::ffff:203.0.113.5"]
            )),
            vec!["203.0.113.0/24".to_string(), "203.0.113.5".to_string()]
        );
        // Invalid input is still rejected.
        assert!(build_command(&ips("unblock_ip", &["nonsense"]), None).is_err());
    }

    #[test]
    fn display_names_are_trimmed_and_bounded() {
        assert_eq!(normalise_display_name(None).unwrap(), None);
        assert_eq!(
            normalise_display_name(Some("   ".to_string())).unwrap(),
            None
        );
        assert_eq!(
            normalise_display_name(Some("  edge-hk-01  ".to_string())).unwrap(),
            Some("edge-hk-01".to_string())
        );
        // Exactly at the limit is accepted; one more is refused.
        let at_limit = "a".repeat(MAX_DISPLAY_NAME_LEN);
        assert_eq!(
            normalise_display_name(Some(at_limit)).unwrap(),
            Some("a".repeat(MAX_DISPLAY_NAME_LEN))
        );
        assert!(matches!(
            normalise_display_name(Some("a".repeat(MAX_DISPLAY_NAME_LEN + 1))),
            Err(ApiError::BadRequest(_))
        ));
        // Control characters would break the table and the access log.
        assert!(matches!(
            normalise_display_name(Some("edge\nhk".to_string())),
            Err(ApiError::BadRequest(_))
        ));
    }

    /* ── Enrollment command: the address, the certificate, the flags ──── */

    fn endpoint(url: &str) -> ControlPlaneEndpoint {
        parse_server_url(url).expect("valid control-plane address")
    }

    #[test]
    fn server_url_accepts_only_a_bare_endpoint() {
        assert_eq!(
            endpoint("https://waf.example.com:9090"),
            ControlPlaneEndpoint {
                url: "https://waf.example.com:9090".to_string(),
                host: "waf.example.com".to_string(),
            }
        );
        // A missing port gets the gRPC default; the host is lower-cased for
        // comparison but the command keeps a usable spelling.
        assert_eq!(
            endpoint("https://WAF.Example.com").url,
            "https://WAF.Example.com:9090"
        );
        assert_eq!(endpoint("https://WAF.Example.com").host, "waf.example.com");
        assert_eq!(
            endpoint("http://10.0.0.1:9091").url,
            "http://10.0.0.1:9091"
        );
        assert_eq!(
            endpoint("https://[2001:db8::1]:9090").url,
            "https://[2001:db8::1]:9090"
        );
        assert_eq!(endpoint("https://[2001:db8::1]").host, "2001:db8::1");
        assert_eq!(endpoint("https://[::1]").url, "https://[::1]:9090");
    }

    #[test]
    fn server_url_rejects_anything_that_could_change_the_command() {
        for raw in [
            "",
            "waf.example.com:9090",
            "ftp://waf.example.com",
            "https://waf.example.com:9090; rm -rf /",
            "https://waf.example.com:9090 && id",
            "https://waf.example.com:9090 | tee /tmp/x",
            "https://waf.example.com:9090 `id`",
            "https://waf.example.com:9090 $(id)",
            "https://waf.example.com:9090\nwhoami",
            "https://user:pass@waf.example.com:9090",
            "https://waf.example.com:9090/api",
            "https://waf.example.com:9090?x=1",
            "https://waf.example.com:9090#frag",
            "https://waf.example.com:0",
            "https://waf.example.com:70000",
            "https://waf.example.com:abc",
            "https://waf..example.com",
            "https://.example.com",
            "https://-example.com",
            "https://[::1",
            "https://[zzzz]",
        ] {
            assert!(parse_server_url(raw).is_err(), "must reject {raw:?}");
        }
    }

    #[test]
    fn a_san_matches_a_hostname_or_the_same_ip() {
        let sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "pingwaf".to_string(),
            "waf.example.com".to_string(),
        ];
        assert!(san_covers_host(&sans, "waf.example.com"));
        assert!(san_covers_host(&sans, "WAF.Example.COM"));
        assert!(san_covers_host(&sans, "pingwaf"));
        assert!(san_covers_host(&sans, "::1"));
        assert!(san_covers_host(&sans, "127.0.0.1"));
        assert!(!san_covers_host(&sans, "edge.example.com"));
        assert!(!san_covers_host(&sans, "10.0.0.1"));
    }

    #[test]
    fn the_verification_name_prefers_the_common_name_then_a_dns_san() {
        let sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "pingwaf".to_string(),
        ];
        assert_eq!(
            pick_tls_name(&sans, Some("pingwaf")).as_deref(),
            Some("pingwaf")
        );
        // The common name only counts when it is also a SAN.
        assert_eq!(
            pick_tls_name(&sans, Some("elsewhere.example.com")).as_deref(),
            Some("pingwaf")
        );
        // localhost is skipped while another DNS name exists.
        assert_eq!(
            pick_tls_name(&sans[..1], Some("localhost")).as_deref(),
            Some("localhost")
        );
        // An IP-only certificate has no name to verify against.
        assert_eq!(
            pick_tls_name(&["127.0.0.1".to_string(), "::1".to_string()], None),
            None
        );
    }

    fn cert_model(
        source: &str,
        sans: &[&str],
        common_name: Option<&str>,
    ) -> control_plane_certificate::Model {
        control_plane_certificate::Model {
            id: Uuid::new_v4(),
            source: source.to_string(),
            cert_pem:
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                    .to_string(),
            key_pem: String::new(),
            subject_dn: "CN=PingWAF Control Plane".to_string(),
            common_name: common_name.map(str::to_string),
            sans: serde_json::json!(sans),
            serial: "01".to_string(),
            fingerprint_sha256: "ab".repeat(32),
            not_before: Utc::now(),
            not_after: Utc::now(),
            is_active: true,
            created_by: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn a_self_signed_certificate_is_pinned_and_verified_by_a_san() {
        // Dialling the dashboard name: the certificate does not name it, so the
        // command pins the CA and verifies against the SAN the pair carries.
        let cert = cert_model(
            tls_source::SELF_SIGNED,
            &["localhost", "127.0.0.1", "::1", "pingwaf"],
            Some("PingWAF Control Plane"),
        );
        let tls = enrollment_tls("waf.pursearea.cn", Some(&cert));
        assert_eq!(tls.certificate_source, "self_signed");
        assert!(
            tls.server_ca_pem.is_some(),
            "a self-signed pair must be pinned"
        );
        assert_eq!(tls.server_tls_name.as_deref(), Some("pingwaf"));
        assert_eq!(tls.certificate_warning, None);

        // Dialling a name the certificate carries needs no tls-name override.
        let tls = enrollment_tls("pingwaf", Some(&cert));
        assert_eq!(tls.server_tls_name, None);
        assert!(tls.server_ca_pem.is_some());
    }

    #[test]
    fn an_uploaded_certificate_needs_no_pinning() {
        let cert = cert_model(
            tls_source::UPLOADED,
            &["waf.example.com"],
            Some("waf.example.com"),
        );
        let tls = enrollment_tls("waf.example.com", Some(&cert));
        assert_eq!(tls.certificate_source, "uploaded");
        assert_eq!(
            tls.server_ca_pem, None,
            "a public chain must not be pinned"
        );
        assert_eq!(tls.server_tls_name, None);
        assert_eq!(tls.certificate_warning, None);
    }

    #[test]
    fn a_certificate_without_a_usable_name_reports_a_warning() {
        // IP-only certificate dialled by hostname: nothing to verify against.
        let cert = cert_model(tls_source::SELF_SIGNED, &["127.0.0.1"], None);
        let tls = enrollment_tls("waf.example.com", Some(&cert));
        assert!(tls.server_tls_name.is_none());
        assert!(tls.server_ca_pem.is_some());
        assert!(tls.certificate_warning.is_some());

        // No certificate row at all.
        let tls = enrollment_tls("waf.example.com", None);
        assert_eq!(tls.certificate_source, "unknown");
        assert!(tls.certificate_warning.is_some());
    }

    #[test]
    fn the_command_embeds_the_ca_only_when_it_is_needed() {
        let plain = install_command_for(
            "https://waf.example.com:9090",
            "pwk_test",
            None,
            None,
        );
        assert_eq!(
            plain,
            "curl -fsSL https://raw.githubusercontent.com/shuaiZend/PingWAF/main/install.sh \
             | sudo bash -s -- --mode agent --server-url https://waf.example.com:9090 --api-key pwk_test"
        );

        let pinned = install_command_for(
            "https://waf.example.com:9090",
            "pwk_test",
            Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
            Some("pingwaf"),
        );
        assert!(pinned.starts_with(&format!(
            "cat > {CA_TEMP_PATH} <<'{CA_HEREDOC_DELIMITER}'\n"
        )));
        assert!(pinned.contains("--server-ca-cert /tmp/pingwaf-cp-ca.pem"));
        assert!(pinned.contains("--server-tls-name pingwaf"));
        assert!(pinned.contains("--api-key pwk_test"));
        // The heredoc body ends before the delimiter, then the installer runs.
        assert!(
            pinned.contains(&format!("\n{CA_HEREDOC_DELIMITER}\ncurl -fsSL "))
        );
        assert!(!pinned.ends_with('\n'));
    }
}
