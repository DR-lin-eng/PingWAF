// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::Error;
use crate::address_family::{AddressFamily, resolve_preferred};
use crate::backend_circuit_state::{
    BackendCircuitStates, CircuitBreakerConfig,
};
use crate::backend_stats::{BackendStats, WindowStats};
use crate::hash_strategy::HashStrategy;
use crate::peer_tracer::UpstreamPeerTracer;
use crate::{LOG_TARGET, UpstreamProvider, Upstreams};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytesize::ByteSize;
use derive_more::Debug;
use futures::FutureExt;
use http::StatusCode;
use pingap_config::Hashable;
use pingap_config::UpstreamConf;
use pingap_core::UpstreamInstance;
use pingap_core::{
    BackgroundTask, BackgroundTaskService, Error as ServiceError,
};
use pingap_core::{NotificationData, NotificationLevel, NotificationSender};
use pingap_discovery::{
    Discovery, TRANSPARENT_DISCOVERY, is_dns_discovery, is_docker_discovery,
    is_static_discovery, new_dns_discover_backends,
    new_docker_discover_backends, new_static_discovery,
};
use pingap_health::new_health_check;
use pingora::lb::Backend;
use pingora::lb::UpdateTimings;
use pingora::lb::health_check::{HealthObserve, HealthObserveCallback};
use pingora::lb::selection::{
    BackendIter, BackendSelection, Consistent, Random, RoundRobin,
};
use pingora::lb::{Backends, LoadBalancer};

use crate::least_connections::{InflightCounters, LeastConnections};
use pingora::protocols::ALPN;
use pingora::protocols::l4::ext::TcpKeepalive;
use pingora::protocols::tls::CaType;
use pingora::proxy::Session;
#[cfg(feature = "openssl")]
use pingora::tls::x509::X509;
use pingora::upstreams::peer::{
    H1UpgradePolicy, HttpPeer, HttpUpstreamRequestPolicy, Tracer,
};
#[cfg(feature = "tls-rustls")]
use pingora::utils::tls::{WrappedX509, parse_x509};
#[cfg(feature = "tls-rustls")]
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

/// Default number of candidate backends the selector tries per request.
/// Every rejected candidate re-enters the health/circuit filter, so a
/// too-small bound turns "several backends down" into an early 503 even
/// when healthy backends remain. Configurable via `lb_max_iterations`.
const DEFAULT_LB_MAX_ITERATIONS: usize = 8;

pub struct BackendObserveNotification {
    name: String,
    sender: Arc<NotificationSender>,
}

impl BackendObserveNotification {
    pub fn new(name: String, sender: Arc<NotificationSender>) -> Self {
        Self { name, sender }
    }
}

#[async_trait]
impl HealthObserve for BackendObserveNotification {
    async fn observe(&self, backend: &Backend, healthy: bool) {
        let addr = backend.addr.to_string();
        let template = format!("upstream {}({addr}) becomes ", self.name);
        let info = if healthy {
            (NotificationLevel::Info, template + "healthy")
        } else {
            (NotificationLevel::Error, template + "unhealthy")
        };

        self.sender
            .notify(NotificationData {
                category: "backend_status".to_string(),
                level: info.0,
                title: "Upstream backend status changed".to_string(),
                message: info.1,
            })
            .await;
    }
}

// SelectionLb represents different load balancing strategies:
// - RoundRobin: Distributes requests evenly across backends
// - LeastConnections: Picks the backend with the fewest in-flight requests
// - Random: Distributes requests randomly across backends
// - Consistent: Uses consistent hashing to map requests to backends
// - Transparent: Passes requests through without load balancing
enum SelectionLb {
    RoundRobin(LoadBalancer<RoundRobin>),
    LeastConnections {
        lb: LoadBalancer<LeastConnections>,
        inflight: Arc<InflightCounters>,
    },
    Random(LoadBalancer<Random>),
    Consistent {
        lb: LoadBalancer<Consistent>,
        hash: HashStrategy,
    },
    Transparent,
}

/// A `Duration` as a whole number of milliseconds, saturating at `u64::MAX`.
///
/// Used for the health-check/update frequencies so a sub-second interval is
/// not rounded away. `Duration::as_secs` turned `500ms` into `0`, and a zero
/// frequency is a zero divisor in the scheduling arithmetic below.
fn frequency_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `(update_frequency, health_check_frequency)` in milliseconds; `0` means
/// the upstream did not ask for that periodic job.
fn milli_frequencies(
    update_frequency: Option<Duration>,
    health_check_frequency: Option<Duration>,
) -> (u64, u64) {
    (
        frequency_millis(update_frequency.unwrap_or_default()),
        frequency_millis(health_check_frequency.unwrap_or_default()),
    )
}

impl SelectionLb {
    /// `(update_frequency, health_check_frequency)` in **milliseconds**;
    /// `0` means the upstream did not ask for that periodic job.
    fn get_health_frequency(&self) -> (u64, u64) {
        match self {
            SelectionLb::RoundRobin(lb) => milli_frequencies(
                lb.update_frequency,
                lb.health_check_frequency,
            ),
            SelectionLb::LeastConnections { lb, .. } => milli_frequencies(
                lb.update_frequency,
                lb.health_check_frequency,
            ),
            SelectionLb::Random(lb) => milli_frequencies(
                lb.update_frequency,
                lb.health_check_frequency,
            ),
            SelectionLb::Consistent { lb, .. } => milli_frequencies(
                lb.update_frequency,
                lb.health_check_frequency,
            ),
            SelectionLb::Transparent => (0, 0),
        }
    }
    async fn update(&self) -> pingora::Result<()> {
        match self {
            SelectionLb::RoundRobin(lb) => lb.update().await,
            SelectionLb::LeastConnections { lb, .. } => lb.update().await,
            SelectionLb::Random(lb) => lb.update().await,
            SelectionLb::Consistent { lb, .. } => lb.update().await,
            SelectionLb::Transparent => Ok(()),
        }
    }
    /// Timings of the latest backend refresh, `None` until one completed.
    fn last_update_timing(&self) -> Option<UpdateTimings> {
        match self {
            SelectionLb::RoundRobin(lb) => lb.last_update_timing(),
            SelectionLb::LeastConnections { lb, .. } => lb.last_update_timing(),
            SelectionLb::Random(lb) => lb.last_update_timing(),
            SelectionLb::Consistent { lb, .. } => lb.last_update_timing(),
            SelectionLb::Transparent => None,
        }
    }
    async fn run_health_check(&self) {
        match self {
            SelectionLb::RoundRobin(lb) => {
                lb.backends()
                    .run_health_check(lb.parallel_health_check)
                    .await
            },
            SelectionLb::LeastConnections { lb, .. } => {
                lb.backends()
                    .run_health_check(lb.parallel_health_check)
                    .await
            },
            SelectionLb::Random(lb) => {
                lb.backends()
                    .run_health_check(lb.parallel_health_check)
                    .await
            },
            SelectionLb::Consistent { lb, .. } => {
                lb.backends()
                    .run_health_check(lb.parallel_health_check)
                    .await
            },
            SelectionLb::Transparent => (),
        }
    }
}

#[derive(Debug)]
/// Represents a group of backend servers and their configuration for load balancing and connection management
pub struct Upstream {
    /// Unique identifier for this upstream group
    pub name: Arc<str>,

    /// Hash key used to detect configuration changes
    pub key: String,

    /// Whether to use TLS for connections to backend servers
    tls: bool,

    /// Server Name Indication value for TLS connections
    /// Special value "$host" means use the request's Host header
    sni: String,

    /// Load balancing strategy implementation:
    /// - RoundRobin: Distributes requests evenly
    /// - Consistent: Uses consistent hashing
    /// - Transparent: Direct passthrough
    #[debug("lb")]
    lb: SelectionLb,

    /// Maximum time to wait for establishing a connection
    connection_timeout: Option<Duration>,

    /// Maximum time for the entire connection lifecycle
    total_connection_timeout: Option<Duration>,

    /// Maximum time to wait for reading data
    read_timeout: Option<Duration>,

    /// Maximum time a connection can be idle before being closed
    idle_timeout: Option<Duration>,

    /// Maximum time to wait for writing data
    write_timeout: Option<Duration>,

    /// Whether to verify TLS certificates from backend servers
    verify_cert: Option<bool>,

    /// TLS 1.3 key-exchange groups advertised to the origin, in preference
    /// order. `None` keeps the backend default.
    curves: Option<Cow<'static, str>>,

    /// Application Layer Protocol Negotiation settings (H1, H2, H2H1)
    alpn: ALPN,

    /// How request headers are sanitized on the way to this upstream:
    /// pingora's standards-oriented default unless the config opts out.
    request_policy: HttpUpstreamRequestPolicy,

    /// CA bundle that replaces the system trust store when this upstream's
    /// certificate is verified; `None` keeps the system store.
    ca: Option<Arc<CaType>>,

    /// Connection-pool isolation key derived from `ca`; `0` when no CA is set.
    ca_key: u64,

    /// HTTP/2 per-stream flow-control window advertised to this upstream;
    /// `None` keeps pingora's default.
    h2_stream_window_size: Option<u32>,

    /// HTTP/2 connection-level flow-control window advertised to this
    /// upstream; `None` keeps pingora's default.
    h2_connection_window_size: Option<u32>,

    /// Maximum number of concurrent HTTP/2 streams per connection.
    /// When unset, Pingora's default (1) is used.
    max_h2_streams: Option<usize>,

    /// TCP keepalive configuration for maintaining persistent connections
    tcp_keepalive: Option<TcpKeepalive>,

    /// Size of TCP receive buffer in bytes
    tcp_recv_buf: Option<usize>,

    /// Whether to enable TCP Fast Open for reduced connection latency
    tcp_fast_open: Option<bool>,

    /// Which address family this upstream may connect over. Static discovery
    /// narrows its addresses to it before the backends are built, a
    /// transparent upstream resolves the request's host with it, and DNS
    /// discovery applies the equivalent `ipv4_only` filter.
    address_family: AddressFamily,

    /// Tracer for monitoring active connections to this upstream
    peer_tracer: Option<UpstreamPeerTracer>,

    /// Generic tracer interface for connection monitoring
    tracer: Option<Tracer>,

    /// Counter for number of requests currently being processed by this upstream
    processing: AtomicI32,

    /// Backend stats, success and fail count
    #[debug("backend_stats")]
    backend_stats: Option<BackendStats>,

    /// Circuit breaker states
    #[debug("circuit_breaker_states")]
    circuit_breaker_states: Option<BackendCircuitStates>,

    /// Max candidates the selector tries per request before giving up;
    /// each candidate runs through [`Upstream::accept_backend`]. Bounded
    /// by `lb_max_iterations`, default [`DEFAULT_LB_MAX_ITERATIONS`].
    lb_max_iterations: usize,

    /// When every candidate is rejected by the health check or the circuit
    /// breaker, retry the selection without the filter so traffic still
    /// flows through the least-bad backend instead of turning into 503.
    /// Enabled by `enable_unhealthy_fallback`.
    unhealthy_fallback: bool,
}

// Creates new backend servers based on discovery method (DNS/Docker/Static)
fn new_backends(
    discovery_category: &str,
    discovery: &Discovery,
) -> Result<Backends> {
    let (result, category) = match discovery_category {
        d if is_dns_discovery(d) => {
            (new_dns_discover_backends(discovery), "dns_discovery")
        },
        d if is_docker_discovery(d) => {
            (new_docker_discover_backends(discovery), "docker_discovery")
        },
        _ => (new_static_discovery(discovery), "static_discovery"),
    };
    result.map_err(|e| Error::Common {
        category: category.to_string(),
        message: e.to_string(),
    })
}

fn update_health_check_params<S>(
    mut lb: LoadBalancer<S>,
    name: &str,
    conf: &UpstreamConf,
    sender: Option<Arc<NotificationSender>>,
) -> Result<LoadBalancer<S>>
where
    S: BackendSelection + 'static,
    S::Iter: BackendIter,
{
    let mut update_frequency =
        Some(conf.update_frequency.unwrap_or(Duration::from_secs(60)));
    // Static discovery resolves nothing, so its backends are loaded right
    // here, once, and never refreshed.
    if is_static_discovery(&conf.guess_discovery()) {
        update_frequency = None;
        let static_error = |message: String| Error::Common {
            category: "static_discovery".to_string(),
            message,
        };
        lb.update()
            .now_or_never()
            .ok_or_else(|| {
                static_error("backend update did not complete".to_string())
            })?
            .map_err(|e| static_error(e.to_string()))?;
    }

    let observe: Option<HealthObserveCallback> = if let Some(sender) = sender {
        Some(Box::new(BackendObserveNotification::new(
            name.to_string(),
            sender.clone(),
        )))
    } else {
        None
    };

    // Set up health checking for the backends
    let (health_check_conf, hc) = new_health_check(
        name,
        conf.health_check.as_deref().unwrap_or_default(),
        observe,
    )
    .map_err(|e| Error::Common {
        message: e.to_string(),
        category: "health".to_string(),
    })?;
    // Configure health checking
    lb.parallel_health_check = health_check_conf.parallel_check;
    lb.set_health_check(hc);
    lb.update_frequency = update_frequency;
    lb.health_check_frequency = Some(health_check_conf.check_frequency);
    Ok(lb)
}

/// Creates a new load balancer instance based on the provided configuration
///
/// # Arguments
/// * `name` - Name identifier for the upstream service
/// * `conf` - Configuration for the upstream service
///
/// # Returns
/// * `Result<SelectionLb>` - Returns the load balancer
fn new_load_balancer(
    name: &str,
    conf: &UpstreamConf,
    sender: Option<Arc<NotificationSender>>,
) -> Result<SelectionLb> {
    // Validate that addresses are provided
    if conf.addrs.is_empty() {
        return Err(Error::Common {
            category: "new_upstream".to_string(),
            message: "upstream addrs is empty".to_string(),
        });
    }

    // Determine the service discovery method
    let discovery_category = conf.guess_discovery();
    // For transparent discovery, return early with no load balancing
    if discovery_category == TRANSPARENT_DISCOVERY {
        return Ok(SelectionLb::Transparent);
    }

    // Determine if TLS should be enabled based on SNI configuration
    let tls = conf
        .sni
        .as_ref()
        .map(|item| !item.is_empty())
        .unwrap_or_default();

    // Create backend servers using the configured addresses and discovery method.
    // The address family is resolved into a three-valued choice once (see
    // [`effective_family`]) and handed to the discovery layer, which applies
    // it where the addresses are actually resolved - so no blocking DNS on
    // this hot-reload path, and transparent upstreams get the same family.
    let address_family = effective_family(conf);
    let mut discovery = Discovery::new(conf.addrs.clone())
        .with_address_family(address_family)
        .with_tls(tls)
        .with_sender(sender.clone());
    if let Some(dns_server) = &conf.dns_server {
        discovery = discovery.with_dns_server(dns_server.clone());
    }
    if let Some(dns_domain) = &conf.dns_domain {
        discovery = discovery.with_domain(dns_domain.clone());
    }
    if let Some(dns_search) = &conf.dns_search {
        discovery = discovery.with_search(dns_search.clone());
    }
    let backends = new_backends(&discovery_category, &discovery)?;

    // The algorithm: `round_robin`, or `hash:<type>[:<key>]` such as
    // `hash:cookie:session_id`. An unknown name is an error rather than
    // silently round robin (or path hashing).
    let algo = conf.algo.as_deref().unwrap_or("round_robin");
    let invalid = |message: String| Error::Common {
        category: "new_upstream".to_string(),
        message,
    };
    let mut parts = algo.splitn(3, ':');
    match parts.next().unwrap_or_default().trim() {
        "" | "round_robin" => {
            let lb = update_health_check_params(
                LoadBalancer::<RoundRobin>::from_backends(backends),
                name,
                conf,
                sender,
            )?;
            Ok(SelectionLb::RoundRobin(lb))
        },
        // Least connections: the in-flight counters live outside the
        // selector, which pingora rebuilds on every backend refresh.
        "least_connections" => {
            let inflight = Arc::new(InflightCounters::default());
            let lb = update_health_check_params(
                LoadBalancer::<LeastConnections>::from_backends_with_config(
                    backends,
                    Some(Arc::clone(&inflight)),
                ),
                name,
                conf,
                sender,
            )?;
            Ok(SelectionLb::LeastConnections { lb, inflight })
        },
        "random" => {
            let lb = update_health_check_params(
                LoadBalancer::<Random>::from_backends(backends),
                name,
                conf,
                sender,
            )?;
            Ok(SelectionLb::Random(lb))
        },
        "hash" => {
            let hash_type = parts.next().unwrap_or_default().trim();
            let hash_key = parts.next().unwrap_or_default();
            let hash = HashStrategy::parse(hash_type, hash_key).ok_or_else(|| {
                invalid(format!(
                    "hash type {hash_type:?} of algo {algo:?} is invalid, expected ip, url, path, header, cookie or query"
                ))
            })?;
            let lb = update_health_check_params(
                LoadBalancer::<Consistent>::from_backends(backends),
                name,
                conf,
                sender,
            )?;
            Ok(SelectionLb::Consistent { lb, hash })
        },
        _ => Err(invalid(format!(
            "algo {algo:?} is invalid, expected round_robin, random, least_connections or hash:<type>[:<key>]"
        ))),
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpstreamStats {
    pub processing: i32,
    pub connected: Option<i32>,
    pub backend_stats: HashMap<String, WindowStats>,
    /// Circuit breaker state per backend address: 0 closed, 1 open, 2 half-open.
    pub circuit_states: HashMap<String, u8>,
    /// Time the latest backend refresh spent in service discovery; `None`
    /// before the first refresh and for transparent upstreams.
    pub discovery_duration: Option<Duration>,
    /// Time the latest backend refresh spent rebuilding the selector.
    pub selector_build_duration: Option<Duration>,
}

/// Builds the request-header policy pingora applies to every request sent
/// to this upstream. It starts from pingora's default - strip hop-by-hop
/// headers, strip and police `Connection` nominations, forward WebSocket
/// upgrades only - and flips exactly the fields the upstream config sets.
/// `h1_upgrade` names were validated by `UpstreamConf::validate`, so the
/// fallback arm is never reached with a real config.
fn new_request_policy(conf: &UpstreamConf) -> HttpUpstreamRequestPolicy {
    let mut policy = HttpUpstreamRequestPolicy::default();
    if let Some(value) = conf.strip_hop_by_hop {
        policy.strip_hop_by_hop = value;
    }
    if let Some(value) = conf.strip_connection_nominated {
        policy.strip_connection_nominated = value;
    }
    if let Some(value) = conf.reject_malformed_connection_nominations {
        policy.reject_malformed_connection_nominations = value;
    }
    if let Some(value) = &conf.h1_upgrade {
        policy.h1_upgrade = match value.to_lowercase().as_str() {
            "preserve" => H1UpgradePolicy::Preserve,
            "deny" => H1UpgradePolicy::Deny,
            _ => H1UpgradePolicy::WebSocketOnly,
        };
    }
    policy
}

/// Parses the configured CA bundle (a PEM file path, base64-encoded PEM or
/// raw PEM holding one or more certificates) into the certificate list that
/// pingora installs as the peer's verify store.
#[cfg(feature = "openssl")]
fn new_ca(conf: &UpstreamConf) -> Result<Option<Arc<CaType>>> {
    let Some(value) = &conf.ca else {
        return Ok(None);
    };
    let ca_error = |message: String| Error::Common {
        category: "ca".to_string(),
        message,
    };
    let mut certs = vec![];
    for pem in
        pingap_util::convert_pem(value).map_err(|e| ca_error(e.to_string()))?
    {
        let mut parsed =
            X509::stack_from_pem(&pem).map_err(|e| ca_error(e.to_string()))?;
        certs.append(&mut parsed);
    }
    if certs.is_empty() {
        return Err(ca_error("no certificate found in ca".to_string()));
    }
    Ok(Some(Arc::new(certs.into_boxed_slice())))
}

/// Parses the configured CA bundle (a PEM file path, base64-encoded PEM or
/// raw PEM holding one or more certificates) into the certificate list that
/// pingora installs as the peer's root store.
#[cfg(feature = "tls-rustls")]
fn new_ca(conf: &UpstreamConf) -> Result<Option<Arc<CaType>>> {
    let Some(value) = &conf.ca else {
        return Ok(None);
    };
    let ca_error = |message: String| Error::Common {
        category: "ca".to_string(),
        message,
    };
    let mut certs = vec![];
    for pem in
        pingap_util::convert_pem(value).map_err(|e| ca_error(e.to_string()))?
    {
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let der = cert.map_err(|e| ca_error(e.to_string()))?.to_vec();
            // pingora's wrapper parses eagerly and panics on malformed DER,
            // so check the certificate here first.
            x509_parser::parse_x509_certificate(&der)
                .map_err(|e| ca_error(e.to_string()))?;
            certs.push(WrappedX509::new(der, parse_x509));
        }
    }
    if certs.is_empty() {
        return Err(ca_error("no certificate found in ca".to_string()));
    }
    Ok(Some(Arc::from(certs.into_boxed_slice())))
}

/// Derives the pool-isolation key for a CA bundle. pingora's connection reuse
/// key covers the address, SNI and verify flags but not `ca`, so without this
/// an upstream could ride on a connection that another upstream at the same
/// address verified against a different CA (or that this upstream itself
/// could never have verified).
fn ca_group_key(conf: &UpstreamConf) -> u64 {
    conf.ca.as_ref().map_or(0, |ca| {
        let mut hasher = DefaultHasher::new();
        ca.hash(&mut hasher);
        hasher.finish()
    })
}

/// Narrows a configured HTTP/2 window to the `u32` pingora takes; the config
/// layer already rejects anything above RFC 9113's 2^31 - 1.
fn h2_window_size(size: Option<ByteSize>) -> Option<u32> {
    size.map(|v| u32::try_from(v.as_u64()).unwrap_or(u32::MAX))
}

/// Splits a `Host` value into name and port: `example.com`,
/// `example.com:8080`, `[::1]` or `[::1]:8080`.
fn split_host_port(host: &str, default_port: u16) -> (&str, u16) {
    let (name, port) = if host.starts_with('[') {
        match host.split_once(']') {
            Some((name, rest)) => (&name[1..], rest.strip_prefix(':')),
            None => (host, None),
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') => (name, Some(port)),
            _ => (host, None),
        }
    };
    let port = port
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(default_port);
    (name, port)
}

/// The host name part of a `Host` value, without a port or brackets.
fn host_name(host: &str) -> &str {
    split_host_port(host, 0).0
}

/// Why a `$host` SNI was refused or is suspicious. Neither variant blocks
/// the request: the first sends no SNI so `verify_cert` decides, the second
/// only warns because certificate verification still covers the origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SniWarning {
    /// The Host header is absent, malformed, or an IP literal.
    InvalidHost,
    /// The Host is a valid name but outside the site's domain set.
    OutsideSite,
}

/// Whether `host` is a name a TLS stack can carry as SNI: a non-empty
/// `[a-z0-9._-]` string of at most 255 bytes, with no empty label. Anything
/// else (a scheme, a port, userinfo, whitespace, control bytes, non-ASCII)
/// is a client-controlled header that must not reach the TLS layer.
fn is_sni_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
        })
}

/// Case-insensitive membership of a lowercased host in the site's domain
/// set. Entries may be exact domains or `*.suffix` wildcards; a wildcard
/// covers subdomains only, mirroring how a site matches request hosts.
fn site_is_known(host: &str, site_hosts: &[String]) -> bool {
    site_hosts.iter().any(|pattern| {
        let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        match pattern.strip_prefix("*.") {
            Some(suffix) => {
                !suffix.is_empty()
                    && host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            },
            None => host == pattern.as_str(),
        }
    })
}

/// Resolves the SNI a TLS peer presents to the origin.
///
/// # Security boundary
///
/// With `$host` the SNI follows the request, so it is chosen by the client.
/// Origin certificate verification (`verify_cert`, cascaded pool -> site ->
/// global) is then the *only* backstop: a client that names a host the
/// origin's certificate does not cover must fail the handshake, never pass
/// on the strength of the header alone. Unusable input (missing header,
/// IP literal, invalid characters) therefore resolves to an empty SNI, so
/// pingora sends no SNI and verification fails closed. A plaintext pool has
/// no SNI semantics at all; the control plane rejects a non-empty `sni`
/// for one at save time.
///
/// The returned marker is for the caller's `warn!`; it never blocks.
fn resolve_sni(
    configured: &str,
    host_header: Option<&str>,
    site_hosts: &[String],
) -> (String, Option<SniWarning>) {
    if configured != "$host" {
        return (configured.to_string(), None);
    }
    let host = host_header
        .map(str::trim)
        .map(host_name)
        .unwrap_or_default()
        .to_ascii_lowercase();
    // An IP literal is not a name a certificate can be issued for, and
    // sending one as SNI is rejected by TLS stacks (RFC 6066).
    if !is_sni_hostname(&host) || host.parse::<IpAddr>().is_ok() {
        return (String::new(), Some(SniWarning::InvalidHost));
    }
    if !site_hosts.is_empty() && !site_is_known(&host, site_hosts) {
        return (host, Some(SniWarning::OutsideSite));
    }
    (host, None)
}

/// Resolves the configured address family into one three-valued choice.
///
/// The three-value `address_family` spelling wins when the config carries
/// one; the legacy `ipv4_only` switch stays as the fallback for hand-written
/// configs (`ipv6` is a real pin, not a silent `auto`). Both the backends'
/// discovery layer and a transparent upstream's request-path resolution go
/// through this one function, so the two can never disagree about the
/// family a given upstream may connect over.
fn effective_family(conf: &UpstreamConf) -> AddressFamily {
    conf.address_family
        .as_deref()
        .and_then(AddressFamily::parse)
        .unwrap_or_else(|| AddressFamily::from_ipv4_only(conf.ipv4_only))
}

/// Resolves a `Host` value to a socket address. An IP literal is parsed; a
/// name is looked up on tokio's resolver and narrowed to `family`, with the
/// successful result cached (see [`resolve_preferred`]) so a transparent
/// upstream does not pay a lookup per request. `None` when the host does not
/// resolve, or has no address of the requested family.
async fn resolve_host(
    host: &str,
    default_port: u16,
    family: AddressFamily,
) -> Option<SocketAddr> {
    let (name, port) = split_host_port(host, default_port);
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    resolve_preferred(name, port, family)
        .await
        .map(|ip| SocketAddr::new(ip, port))
}

impl Upstream {
    /// Creates a new Upstream instance from the provided configuration
    ///
    /// # Arguments
    /// * `name` - Name identifier for the upstream service
    /// * `conf` - Configuration parameters for the upstream service
    ///
    /// # Returns
    /// * `Result<Self>` - New Upstream instance or error if creation fails
    pub fn new(
        name: &str,
        conf: &UpstreamConf,
        sender: Option<Arc<NotificationSender>>,
    ) -> Result<Self> {
        let lb = new_load_balancer(name, conf, sender)?;
        let key = conf.hash_key();
        let sni = conf.sni.clone().unwrap_or_default();
        let tls = !sni.is_empty();
        let invalid = |message: String| Error::Common {
            category: "new_upstream".to_string(),
            message,
        };

        let alpn = match conf.alpn.as_deref().map(str::to_uppercase).as_deref()
        {
            None | Some("") | Some("H1") => ALPN::H1,
            Some("H2") => ALPN::H2,
            Some("H2H1") => ALPN::H2H1,
            Some(other) => {
                return Err(invalid(format!(
                    "alpn {other:?} is invalid, expected h1, h2 or h2h1"
                )));
            },
        };

        let tcp_keepalive = if (conf.tcp_idle.is_some()
            && conf.tcp_probe_count.is_some()
            && conf.tcp_interval.is_some())
            || conf.tcp_user_timeout.is_some()
        {
            Some(TcpKeepalive {
                idle: conf.tcp_idle.unwrap_or_default(),
                count: conf.tcp_probe_count.unwrap_or_default(),
                interval: conf.tcp_interval.unwrap_or_default(),
                #[cfg(target_os = "linux")]
                user_timeout: conf.tcp_user_timeout.unwrap_or_default(),
            })
        } else {
            None
        };

        let peer_tracer = if conf.enable_tracer.unwrap_or_default() {
            Some(UpstreamPeerTracer::new(name))
        } else {
            None
        };
        let failure_status_codes = conf
            .backend_failure_status_code
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|code| !code.is_empty())
            .map(|code| {
                code.parse::<u16>()
                    .ok()
                    .filter(|code| StatusCode::from_u16(*code).is_ok())
                    .ok_or_else(|| {
                        invalid(format!(
                            "backend failure status code {code:?} is invalid"
                        ))
                    })
            })
            .collect::<Result<Vec<u16>>>()?;
        let tracer = peer_tracer
            .as_ref()
            .map(|peer_tracer| Tracer(Box::new(peer_tracer.to_owned())));
        let circuit_break_max_consecutive_failures = conf
            .circuit_break_max_consecutive_failures
            .unwrap_or_default();
        let circuit_break_max_failure_percent =
            conf.circuit_break_max_failure_percent.unwrap_or_default();
        let circuit_breaker_states = if circuit_break_max_consecutive_failures
            > 0
            || circuit_break_max_failure_percent > 0
        {
            Some(BackendCircuitStates::new(CircuitBreakerConfig {
                max_consecutive_failures:
                    circuit_break_max_consecutive_failures,
                max_failure_percent: circuit_break_max_failure_percent as f64,
                min_requests_threshold: conf
                    .circuit_break_min_requests_threshold
                    .unwrap_or(10),
                half_open_consecutive_success_threshold: conf
                    .circuit_break_half_open_consecutive_success_threshold
                    .unwrap_or(5),
                open_duration: conf
                    .circuit_break_open_duration
                    .unwrap_or(Duration::from_secs(10)),
            }))
        } else {
            None
        };

        // The circuit breaker reads its window failure rates and consecutive
        // counters from `BackendStats`; `update_state_after_request` early-
        // returns when stats are absent, so a breaker without stats would
        // silently stay Closed forever. Breaker thresholds implicitly turn
        // stats on, even when `enable_backend_stats` was left unset.
        let stats_enabled_by_breaker = circuit_breaker_states.is_some()
            && !conf.enable_backend_stats.unwrap_or_default();
        if stats_enabled_by_breaker {
            info!(
                target: LOG_TARGET,
                name,
                "backend stats is enabled implicitly: circuit breaker is configured"
            );
        }
        let backend_stats = if conf.enable_backend_stats.unwrap_or_default()
            || circuit_breaker_states.is_some()
        {
            Some(BackendStats::new(
                conf.backend_stats_interval
                    .unwrap_or_else(|| Duration::from_secs(60)),
                failure_status_codes,
            ))
        } else {
            None
        };

        let up = Self {
            name: name.into(),
            key,
            tls,
            sni,
            lb,
            alpn,
            request_policy: new_request_policy(conf),
            ca: new_ca(conf)?,
            ca_key: ca_group_key(conf),
            h2_stream_window_size: h2_window_size(conf.h2_stream_window_size),
            h2_connection_window_size: h2_window_size(
                conf.h2_connection_window_size,
            ),
            max_h2_streams: conf.max_h2_streams,
            connection_timeout: conf.connection_timeout,
            total_connection_timeout: conf.total_connection_timeout,
            read_timeout: conf.read_timeout,
            idle_timeout: conf.idle_timeout.or(Some(Duration::from_secs(60))),
            write_timeout: conf.write_timeout,
            verify_cert: conf.verify_cert,
            curves: conf.curves.clone().map(Cow::Owned),
            tcp_recv_buf: conf.tcp_recv_buf.map(|item| item.as_u64() as usize),
            tcp_keepalive,
            tcp_fast_open: conf.tcp_fast_open,
            address_family: effective_family(conf),
            peer_tracer,
            tracer,
            processing: AtomicI32::new(0),
            backend_stats,
            circuit_breaker_states,
            lb_max_iterations: conf
                .lb_max_iterations
                .unwrap_or(DEFAULT_LB_MAX_ITERATIONS),
            unhealthy_fallback: conf
                .enable_unhealthy_fallback
                .unwrap_or_default(),
        };
        debug!(
            target: LOG_TARGET,
            name = up.name.as_ref(),
            "new upstream: {up:?}"
        );
        Ok(up)
    }

    #[inline]
    fn accept_backend(&self, backend: &Backend, healthy: bool) -> bool {
        // 1. If the backend is marked unhealthy by the health check, always reject it.
        if !healthy {
            return false;
        }
        // if circuit breaking is not configured, accept any healthy backend.
        let Some(states) = &self.circuit_breaker_states else {
            return true;
        };
        states.is_backend_acceptable(&backend.addr)
    }

    /// Selects a backend through the health/circuit-breaker filter.
    ///
    /// At most [`Upstream::lb_max_iterations`] distinct candidates are
    /// tried. When nothing passes the filter and `unhealthy_fallback` is
    /// on, the selection is retried without the filter: forwarding to the
    /// least-bad backend beats an instant 503 once health checks or the
    /// breaker have rejected everything (they can be misjudged, and the
    /// request itself still feeds failure stats for a quicker recovery).
    fn select_backend<S>(
        &self,
        lb: &LoadBalancer<S>,
        key: &[u8],
    ) -> Option<Backend>
    where
        S: BackendSelection + 'static,
        S::Iter: BackendIter,
    {
        let backend =
            lb.select_with(key, self.lb_max_iterations, |backend, healthy| {
                self.accept_backend(backend, healthy)
            });
        if backend.is_some() || !self.unhealthy_fallback {
            return backend;
        }
        debug!(
            target: LOG_TARGET,
            name = self.name.as_ref(),
            "all backends are rejected by the health/circuit filter, falling back to unfiltered selection"
        );
        lb.select_with(key, self.lb_max_iterations, |_, _| true)
    }

    /// The authority the client sent: `:authority` for HTTP/2, the `Host`
    /// header for HTTP/1, with the port kept. `$host` SNI and the
    /// transparent path both use it; the SNI resolver strips the port with
    /// [`split_host_port`].
    fn request_host(session: &Session) -> Option<&str> {
        let req_header = session.req_header();
        req_header
            .uri
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| {
                req_header
                    .headers
                    .get(http::header::HOST)
                    .and_then(|value| value.to_str().ok())
            })
            .filter(|host| !host.is_empty())
    }

    /// SNI for a peer from a static pool. `$host` follows the request's
    /// Host; every other configured value is static. One helper keeps the
    /// four selection strategies identical.
    ///
    /// SNI now varies per request, which makes origin certificate
    /// verification the only backstop: a client that picks the name must
    /// still be rejected by `verify_cert` when the origin's certificate
    /// does not cover it. An unusable Host yields an empty SNI (fail
    /// closed) instead of a client-controlled string. Plaintext pools have
    /// no SNI semantics; the control plane rejects a non-empty SNI at save
    /// time.
    ///
    /// `site_hosts` is the matched `Location`'s domain set, passed in by
    /// the caller: this crate cannot look it up itself, only the data-plane
    /// layer owns the compiled site. An empty set disables the membership
    /// warning rather than guessing it.
    fn static_peer_sni(
        &self,
        session: &Session,
        site_hosts: &[String],
    ) -> String {
        let host = Self::request_host(session);
        let (sni, warning) = resolve_sni(&self.sni, host, site_hosts);
        self.warn_sni(host, &sni, warning);
        sni
    }

    /// Logs why a `$host` SNI was refused or is suspicious. Neither case
    /// blocks the request: an unusable Host already resolved to an empty
    /// SNI, and an outside-site name is still gated by `verify_cert`.
    fn warn_sni(
        &self,
        host: Option<&str>,
        sni: &str,
        warning: Option<SniWarning>,
    ) {
        match warning {
            Some(SniWarning::InvalidHost) => warn!(
                target: LOG_TARGET,
                name = self.name.as_ref(),
                host = host.unwrap_or_default(),
                "`$host` SNI is not a usable DNS name; connecting without SNI"
            ),
            Some(SniWarning::OutsideSite) => warn!(
                target: LOG_TARGET,
                name = self.name.as_ref(),
                host = sni,
                "`$host` SNI is outside the site's domain set"
            ),
            None => {},
        }
    }

    /// Creates and configures a new HTTP peer for handling requests
    ///
    /// # Arguments
    /// * `session` - Current HTTP session containing request details
    /// * `client_ip` - The request's client ip, resolved and written back
    ///   when the hash strategy needs it
    /// * `count_processing` - When `true`, bump the in-flight processing
    ///   counter. Callers that retry via pingora's `upstream_peer` loop must
    ///   pass `true` only on the first attempt: each retry re-enters this
    ///   method, and counting every attempt would permanently inflate the
    ///   gauge (only one matching `completed()` runs at request end).
    ///
    /// # Returns
    /// * `Option<HttpPeer>` - Configured HTTP peer if a healthy backend is
    ///   available (for a transparent upstream: if the request's host
    ///   resolves), None otherwise
    ///
    /// This method:
    /// 1. Selects an appropriate backend using the configured load balancing strategy
    /// 2. Optionally increments the processing counter (once per request — see
    ///    `count_processing`)
    /// 3. Creates and configures an HttpPeer with the connection settings
    #[inline]
    pub async fn new_http_peer(
        &self,
        session: &Session,
        client_ip: &mut Option<String>,
        count_processing: bool,
        site_hosts: &[String],
    ) -> Option<HttpPeer> {
        let mut p = match &self.lb {
            // For round-robin, use empty key since selection is sequential
            SelectionLb::RoundRobin(lb) => {
                let backend = self.select_backend(lb, b"")?;
                HttpPeer::new(
                    backend,
                    self.tls,
                    self.static_peer_sni(session, site_hosts),
                )
            },
            // Least connections: the selector orders backends by in-flight
            // requests; the chosen one is counted only on the request's first
            // attempt (retries re-enter this method and would otherwise leak
            // counts, while `release` below runs exactly once).
            SelectionLb::LeastConnections { lb, inflight } => {
                let backend = self.select_backend(lb, b"")?;
                if count_processing {
                    inflight.acquire(&backend.addr.to_string());
                }
                HttpPeer::new(
                    backend,
                    self.tls,
                    self.static_peer_sni(session, site_hosts),
                )
            },
            // For random, use empty key since selection ignores it
            SelectionLb::Random(lb) => {
                let backend = self.select_backend(lb, b"")?;
                HttpPeer::new(
                    backend,
                    self.tls,
                    self.static_peer_sni(session, site_hosts),
                )
            },
            // For consistent hashing, generate hash value from request details
            SelectionLb::Consistent { lb, hash } => {
                let value = hash.get_value(session, client_ip);
                let backend = self.select_backend(lb, value.as_bytes())?;
                HttpPeer::new(
                    backend,
                    self.tls,
                    self.static_peer_sni(session, site_hosts),
                )
            },
            // In transparent mode, use the request's host header
            SelectionLb::Transparent => {
                self.new_transparent_peer(session, site_hosts).await?
            },
        };

        // Count only after a peer was actually produced, and only when the
        // caller says this is the request's first attempt.
        if count_processing {
            self.processing.fetch_add(1, Ordering::Relaxed);
        }
        // Set various timeout values
        p.options.connection_timeout = self.connection_timeout;
        p.options.total_connection_timeout = self.total_connection_timeout;
        p.options.read_timeout = self.read_timeout;
        p.options.idle_timeout = self.idle_timeout;
        p.options.write_timeout = self.write_timeout;
        // Configure TLS certificate verification if specified
        if let Some(verify_cert) = self.verify_cert {
            p.options.verify_cert = verify_cert;
        }
        // TLS 1.3 group order (post-quantum preference) for this origin.
        p.options.curves.clone_from(&self.curves);
        // Set protocol negotiation settings
        p.options.alpn = self.alpn.clone();
        // Hop-by-hop / Connection / Upgrade handling for this upstream
        p.options.http_upstream_request_policy = self.request_policy;
        // Private CA bundle for verifying this upstream's certificate
        p.options.ca = self.ca.clone();
        p.group_key = self.ca_key;
        // HTTP/2 flow-control windows advertised to this upstream
        p.options.h2_stream_window_size = self.h2_stream_window_size;
        p.options.h2_connection_window_size = self.h2_connection_window_size;
        // Override the default number of concurrent h2 streams per
        // connection to enable practical HTTP/2 multiplexing to the backend
        if let Some(max_h2_streams) = self.max_h2_streams {
            p.options.max_h2_streams = max_h2_streams;
        }
        // Configure TCP-specific options
        p.options.tcp_keepalive.clone_from(&self.tcp_keepalive);
        p.options.tcp_recv_buf = self.tcp_recv_buf;
        if let Some(tcp_fast_open) = self.tcp_fast_open {
            p.options.tcp_fast_open = tcp_fast_open;
        }
        // Set connection tracing if enabled
        p.options.tracer.clone_from(&self.tracer);
        Some(p)
    }

    /// The peer of a transparent upstream: the request's `Host`, resolved
    /// here. pingora's `HttpPeer::new` would resolve a name itself, with a
    /// blocking lookup on the worker thread and a panic when it fails -
    /// on a header any client can send. An IP literal needs no lookup; a
    /// name goes through tokio's resolver, and one that does not resolve
    /// is `None`, a 503 for this request.
    async fn new_transparent_peer(
        &self,
        session: &Session,
        site_hosts: &[String],
    ) -> Option<HttpPeer> {
        // The authority as the client sent it, port included: `:authority`
        // for HTTP/2, the `Host` header for HTTP/1. `get_host` strips the
        // port, which is right for routing but sent `Host: backend:8080`
        // to port 80 here.
        let host = Self::request_host(session)?;
        // use default port for transparent http/https
        let port = if self.tls { 443 } else { 80 };
        let addr = resolve_host(host, port, self.address_family).await?;
        // The same resolution a static pool uses: `$host` follows the
        // request (lowercased, port stripped), anything else is static. A
        // name outside the site only warns; an unusable Host connects
        // without SNI, exactly like the static path.
        let (sni, warning) = resolve_sni(&self.sni, Some(host), site_hosts);
        self.warn_sni(Some(host), &sni, warning);
        Some(HttpPeer::new(addr, self.tls, sni))
    }

    /// Returns the backends of the upstream
    ///
    /// # Returns
    /// * `Option<&Backends>` - The backends of the upstream if available, None otherwise
    #[inline]
    pub fn get_backends(&self) -> Option<&Backends> {
        match &self.lb {
            SelectionLb::RoundRobin(lb) => Some(lb.backends()),
            SelectionLb::LeastConnections { lb, .. } => Some(lb.backends()),
            SelectionLb::Random(lb) => Some(lb.backends()),
            SelectionLb::Consistent { lb, .. } => Some(lb.backends()),
            SelectionLb::Transparent => None,
        }
    }

    pub async fn run_health_check(&self) -> Result<()> {
        self.lb.update().await.map_err(|e| Error::Common {
            category: "run_health_check".to_string(),
            message: e.to_string(),
        })?;
        self.lb.run_health_check().await;

        Ok(())
    }
    pub fn is_transparent(&self) -> bool {
        matches!(self.lb, SelectionLb::Transparent)
    }
    pub fn connected(&self) -> Option<i32> {
        self.peer_tracer.as_ref().map(|tracer| tracer.connected())
    }

    pub fn stats(&self) -> UpstreamStats {
        let Some(backends) = self.get_backends() else {
            return UpstreamStats::default();
        };
        let backend_stats = self
            .backend_stats
            .as_ref()
            .map(|backend_stats| backend_stats.get_all_stats(backends))
            .unwrap_or_default();
        // Prefer states for backends that are currently in the pool; fall
        // back to the full circuit map so open breakers still show up after
        // a backend is temporarily removed by health checks.
        let mut circuit_states = self
            .circuit_breaker_states
            .as_ref()
            .map(|states| states.get_all_state_codes())
            .unwrap_or_default();
        if let Some(states) = &self.circuit_breaker_states {
            for backend in backends.get_backend().iter() {
                let addr = backend.addr.to_string();
                circuit_states
                    .entry(addr.clone())
                    .or_insert_with(|| states.get_state_code(&addr));
            }
        }
        let update_timing = self.lb.last_update_timing();
        UpstreamStats {
            processing: self.processing.load(Ordering::Relaxed),
            connected: self
                .peer_tracer
                .as_ref()
                .map(|tracer| tracer.connected()),
            backend_stats,
            circuit_states,
            discovery_duration: update_timing.map(|t| t.discovery_duration),
            selector_build_duration: update_timing.map(|t| t.build_duration),
        }
    }
}

impl UpstreamInstance for Upstream {
    /// Decrements the in-flight processing counter and returns the remaining
    /// count *after* this request has been released.
    ///
    /// # Returns
    /// * `i32` - Concurrent requests still processing on this upstream
    fn completed(&self) -> i32 {
        // `fetch_sub` returns the previous value; subtract 1 for the new one.
        self.processing.fetch_sub(1, Ordering::Relaxed) - 1
    }
    /// Decrements the least-connections counter of the backend the request
    /// ran on; nothing to release for the other balancing strategies.
    fn release(&self, address: &str) {
        if address.is_empty() {
            return;
        }
        if let SelectionLb::LeastConnections { inflight, .. } = &self.lb {
            inflight.release(address);
        }
    }
    fn on_transport_failure(&self, address: &str) {
        let Some(backend_stats) = &self.backend_stats else {
            return;
        };
        debug!(target: LOG_TARGET, address, "on_transport_failure");
        backend_stats.on_transport_failure(address);
        if let Some(circuit_breaker_states) = &self.circuit_breaker_states {
            circuit_breaker_states.update_state_after_request(
                address,
                true,
                backend_stats,
            );
        }
    }
    fn on_response(&self, address: &str, status: StatusCode) {
        let Some(backend_stats) = &self.backend_stats else {
            return;
        };
        debug!(target: LOG_TARGET, address, status = status.to_string(), "on_response");
        let is_request_failure = backend_stats.on_response(address, status);
        if let Some(circuit_breaker_states) = &self.circuit_breaker_states {
            circuit_breaker_states.update_state_after_request(
                address,
                is_request_failure,
                backend_stats,
            );
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamHealthyStatus {
    pub healthy: u32,
    pub total: u32,
    pub unhealthy_backends: Vec<String>,
}

/// Build (or reuse) every configured upstream.
///
/// `default_verify_cert` is the deployment-wide origin certificate check
/// (`BasicConf::origin_verify_cert`); it is applied to the upstreams that do
/// not carry a `verify_cert` of their own, and `None` leaves such an upstream
/// exactly as pingora would treat it (verification on). A per-upstream value
/// always wins, so a single self-signed origin can opt out without weakening
/// the rest of the deployment.
///
/// The default is folded in *before* the change key is computed: `hash_key`
/// covers the whole `UpstreamConf`, so a change to the global switch would
/// otherwise leave every key untouched and the running upstream would be
/// reused with the previous setting.
pub fn new_ahash_upstreams(
    upstream_configs: &HashMap<String, UpstreamConf>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    sender: Option<Arc<NotificationSender>>,
    default_verify_cert: Option<bool>,
) -> Result<(Upstreams, Vec<String>)> {
    let mut upstreams = AHashMap::new();
    let mut updated_upstreams = vec![];

    // Sites often point at the same origin with the same TLS/health
    // configuration. Upstream names are per-site routing aliases, so the
    // config hash is the safe identity: reuse one Arc (and therefore one
    // health-check/LB state) for aliases with an identical configuration.
    //
    // Only reuse within this build, or from the same name's existing entry.
    // Reusing an old upstream under a new name would leave its stale name on
    // stats/health notifications; a renamed alias gets a fresh Arc.
    let mut shared_by_key: HashMap<String, Arc<Upstream>> = HashMap::new();

    // Seed only from names that still exist in this config. Seeding from an
    // old name that disappeared would reuse its stale identity after a
    // rename; this pre-pass is independent of HashMap iteration order.
    for (name, conf) in upstream_configs.iter() {
        let mut conf = conf.clone();
        if conf.verify_cert.is_none() {
            conf.verify_cert = default_verify_cert;
        }
        let key = conf.hash_key();
        if let Some(found) = upstream_provider.get(name)
            && found.key == key
        {
            shared_by_key.entry(key).or_insert(found);
        }
    }

    for (name, conf) in upstream_configs.iter() {
        let mut conf = conf.clone();
        if conf.verify_cert.is_none() {
            conf.verify_cert = default_verify_cert;
        }
        let key = conf.hash_key();
        if let Some(found) = upstream_provider.get(name) {
            // not modified
            if found.key == key {
                if let Some(shared) = shared_by_key.get(&key) {
                    // Two existing aliases may predate the sharing change;
                    // converge them on the first one so later reloads and
                    // health checks see a single instance.
                    if !Arc::ptr_eq(shared, &found) {
                        updated_upstreams.push(name.to_string());
                    }
                    upstreams.insert(name.to_string(), shared.clone());
                } else {
                    shared_by_key.insert(key, found.clone());
                    upstreams.insert(name.to_string(), found);
                }
                continue;
            }
        }
        if let Some(found) = shared_by_key.get(&key) {
            upstreams.insert(name.to_string(), found.clone());
            // Keep the config-update contract: a newly introduced alias is
            // reported so the caller stores the map and runs a health check.
            // The shared Arc itself is not rebuilt.
            updated_upstreams.push(name.to_string());
            continue;
        }
        let up = Arc::new(Upstream::new(name, &conf, sender.clone())?);
        shared_by_key.insert(key, up.clone());
        upstreams.insert(name.to_string(), up);
        updated_upstreams.push(name.to_string());
    }
    Ok((upstreams, updated_upstreams))
}

#[async_trait]
impl BackgroundTask for HealthCheckTask {
    async fn execute(&self, check_count: u32) -> Result<bool, ServiceError> {
        // get upstream names
        let mut upstreams = self.upstream_provider.list();
        upstreams.retain(|(_, up)| !up.is_transparent());
        // Upstream aliases with the same config share one Arc. Probe each
        // physical upstream once instead of once per site alias.
        let mut seen = std::collections::HashSet::new();
        upstreams.retain(|(_, up)| seen.insert(Arc::as_ptr(up) as usize));
        let interval = frequency_millis(self.interval);
        // run health check for each upstream
        let jobs: Vec<_> = upstreams
            .into_iter()
            .map(|(name, up)| {
                let label = name.clone();
                let runtime = pingora_runtime::current_handle();
                let handle = runtime.spawn(async move {
                // Frequencies are milliseconds so a sub-second
                // `check_frequency` survives; `Duration::as_secs` rounded
                // `500ms` down to `0`, which made `count` zero and
                // `is_multiple_of(0)` panic. The panic happened inside this
                // spawned task, whose `JoinError` the `join_all` below
                // discards, so the symptom was not a crash but an upstream
                // whose active health checking never ran again: a backend
                // that went down kept receiving traffic.
                //
                // `0` is "the upstream asked for no such periodic job", not a
                // divisor — the same reading the update branch applies by
                // requiring `update_frequency > 0`.
                let check_frequency_matched = |frequency: u64| -> bool {
                    if interval == 0 || frequency == 0 {
                        return false;
                    }
                    let count = frequency.div_ceil(interval);
                    u64::from(check_count).is_multiple_of(count)
                };

                // get update frequency(update service)
                // and health check frequency
                let (update_frequency, health_check_frequency) =
                    up.lb.get_health_frequency();

                // the first time should match
                // update check
                if check_count == 0
                    || (update_frequency > 0
                        && check_frequency_matched(update_frequency))
                {
                    let update_backend_start_time = Instant::now();
                    let result = up.lb.update().await;
                    if let Err(e) = result {
                        error!(
                            target: LOG_TARGET,
                            error = %e,
                            name,
                            "update backends fail"
                        )
                    } else {
                        debug!(
                            target: LOG_TARGET,
                            name,
                            elapsed = format!(
                                "{}ms",
                                update_backend_start_time.elapsed().as_millis()
                            ),
                            "update backend success"
                        );
                    }
                }

                // health check
                if !check_frequency_matched(health_check_frequency) {
                    return;
                }
                let health_check_start_time = Instant::now();
                up.lb.run_health_check().await;
                debug!(
                    target: LOG_TARGET,
                    name,
                    elapsed = format!(
                        "{}ms",
                        health_check_start_time.elapsed().as_millis()
                    ),
                    "health check is done"
                );
            });
                (label, handle)
            })
            .collect();
        // A panicking task silently disabled this upstream's update/health
        // checks forever (join_all drops JoinError) — a backend that went
        // down kept receiving traffic with no log. Surface it instead.
        for (name, handle) in jobs {
            if let Err(err) = handle.await {
                error!(
                    target: LOG_TARGET,
                    name,
                    error = %err,
                    "health-check task panicked; this upstream's update/health                      checks stop until the next reload"
                );
            }
        }

        // each 10 times, check unhealthy upstreams
        if check_count % 10 == 1 {
            let current_unhealthy_upstreams =
                self.unhealthy_upstreams.load().clone();
            let mut notify_healthy_upstreams = vec![];
            let mut unhealthy_upstreams = vec![];
            for (name, status) in self.upstream_provider.healthy_status().iter()
            {
                if status.healthy == 0 {
                    unhealthy_upstreams.push(name.to_string());
                } else if current_unhealthy_upstreams.contains(name) {
                    notify_healthy_upstreams.push(name.to_string());
                }
            }
            let mut notify_unhealthy_upstreams = vec![];
            for name in unhealthy_upstreams.iter() {
                if !current_unhealthy_upstreams.contains(name) {
                    notify_unhealthy_upstreams.push(name.to_string());
                }
            }
            self.unhealthy_upstreams
                .store(Arc::new(unhealthy_upstreams));
            if let Some(sender) = &self.sender {
                if !notify_unhealthy_upstreams.is_empty() {
                    let data = NotificationData {
                        category: "upstream_status".to_string(),
                        title: "Upstream unhealthy".to_string(),
                        message: notify_unhealthy_upstreams.join(", "),
                        level: NotificationLevel::Error,
                    };
                    sender.notify(data).await;
                }
                if !notify_healthy_upstreams.is_empty() {
                    let data = NotificationData {
                        category: "upstream_status".to_string(),
                        title: "Upstream healthy".to_string(),
                        message: notify_healthy_upstreams.join(", "),
                        ..Default::default()
                    };
                    sender.notify(data).await;
                }
            }
        }
        Ok(true)
    }
}

struct HealthCheckTask {
    interval: Duration,
    sender: Option<Arc<NotificationSender>>,
    unhealthy_upstreams: ArcSwap<Vec<String>>,
    upstream_provider: Arc<dyn UpstreamProvider>,
}

pub fn new_upstream_health_check_task(
    upstream_provider: Arc<dyn UpstreamProvider>,
    interval: Duration,
    sender: Option<Arc<NotificationSender>>,
) -> BackgroundTaskService {
    let task = Box::new(HealthCheckTask {
        interval,
        sender,
        unhealthy_upstreams: ArcSwap::new(Arc::new(vec![])),
        upstream_provider,
    });
    let name = "upstream_health_check";
    let mut service =
        BackgroundTaskService::new_single(name, interval, name, task);
    service.set_immediately(true);
    service
}

#[cfg(test)]
mod tests {
    use super::{
        AddressFamily, DEFAULT_LB_MAX_ITERATIONS, SelectionLb, SniWarning,
        Upstream, UpstreamConf, UpstreamProvider, effective_family, host_name,
        new_backends, new_load_balancer, resolve_host, resolve_sni,
        split_host_port,
    };
    use crate::new_ahash_upstreams;
    use crate::upstream::{frequency_millis, milli_frequencies};
    use bytesize::ByteSize;
    use http::StatusCode;
    use pingap_core::UpstreamInstance;
    use pingap_discovery::Discovery;
    use pingora::protocols::ALPN;
    use pingora::proxy::Session;
    use pingora::upstreams::peer::{
        H1UpgradePolicy, HttpUpstreamRequestPolicy, Peer,
    };
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::Duration;
    use tokio_test::io::Builder;

    struct TmpProvider {
        upstream: Arc<Upstream>,
    }

    impl UpstreamProvider for TmpProvider {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            if name == self.upstream.name.as_ref() {
                return Some(self.upstream.clone());
            }
            None
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            vec![(
                self.upstream.name.as_ref().to_string(),
                self.upstream.clone(),
            )]
        }
    }

    #[test]
    fn test_new_backends() {
        let _ = new_backends(
            "",
            &Discovery::new(vec![
                "192.168.1.1:8001 10".to_string(),
                "192.168.1.2:8001".to_string(),
            ]),
        )
        .unwrap();

        let _ = new_backends(
            "",
            &Discovery::new(vec![
                "192.168.1.1".to_string(),
                "192.168.1.2:8001".to_string(),
            ]),
        )
        .unwrap();

        let _ = new_backends(
            "dns",
            &Discovery::new(vec!["github.com".to_string()]),
        )
        .unwrap();
    }
    #[test]
    fn test_new_upstream() {
        let result = Upstream::new(
            "charts",
            &UpstreamConf {
                ..Default::default()
            },
            None,
        );
        assert_eq!(
            "Common error, category: new_upstream, upstream addrs is empty",
            result.err().unwrap().to_string()
        );

        let up = Upstream::new(
            "charts",
            &UpstreamConf {
                addrs: vec!["192.168.1.1".to_string()],
                algo: Some("hash:cookie:user-id".to_string()),
                alpn: Some("h2".to_string()),
                max_h2_streams: Some(100),
                connection_timeout: Some(Duration::from_secs(5)),
                total_connection_timeout: Some(Duration::from_secs(10)),
                read_timeout: Some(Duration::from_secs(3)),
                idle_timeout: Some(Duration::from_secs(30)),
                write_timeout: Some(Duration::from_secs(5)),
                tcp_idle: Some(Duration::from_secs(60)),
                tcp_probe_count: Some(100),
                tcp_interval: Some(Duration::from_secs(60)),
                tcp_recv_buf: Some(bytesize::ByteSize(1024)),
                ..Default::default()
            },
            None,
        )
        .unwrap();

        assert_eq!(ALPN::H2.to_string(), up.alpn.to_string());
        assert_eq!(Some(100), up.max_h2_streams);
        assert_eq!("Some(5s)", format!("{:?}", up.connection_timeout));
        assert_eq!("Some(10s)", format!("{:?}", up.total_connection_timeout));
        assert_eq!("Some(3s)", format!("{:?}", up.read_timeout));
        assert_eq!("Some(30s)", format!("{:?}", up.idle_timeout));
        assert_eq!("Some(5s)", format!("{:?}", up.write_timeout));
        #[cfg(target_os = "linux")]
        assert_eq!(
            "Some(TcpKeepalive { idle: 60s, interval: 60s, count: 100, user_timeout: 0ns })",
            format!("{:?}", up.tcp_keepalive)
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            "Some(TcpKeepalive { idle: 60s, interval: 60s, count: 100 })",
            format!("{:?}", up.tcp_keepalive)
        );
        assert_eq!("Some(1024)", format!("{:?}", up.tcp_recv_buf));
    }

    #[test]
    fn test_backend_stats_implicit_enable_with_breaker() {
        // Breaker thresholds configured while `enable_backend_stats` is left
        // unset: stats must be created implicitly, otherwise the breaker's
        // update_state_after_request early-returns and it silently stays
        // Closed forever.
        let up = Upstream::new(
            "breaker",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                circuit_break_max_consecutive_failures: Some(5),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(up.backend_stats.is_some());
        assert!(up.circuit_breaker_states.is_some());

        // Explicit stats without a breaker: stats on, breaker off.
        let up = Upstream::new(
            "stats",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                enable_backend_stats: Some(true),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(up.backend_stats.is_some());
        assert!(up.circuit_breaker_states.is_none());

        // Neither configured: both stay off.
        let up = Upstream::new(
            "plain",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(up.backend_stats.is_none());
        assert!(up.circuit_breaker_states.is_none());
    }

    #[test]
    fn test_lb_max_iterations_and_unhealthy_fallback() {
        // Default iteration bound and explicit override.
        let up = Upstream::new(
            "iters",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(up.lb_max_iterations, DEFAULT_LB_MAX_ITERATIONS);

        let up = Upstream::new(
            "iters",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                lb_max_iterations: Some(3),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(up.lb_max_iterations, 3);

        // A breaker that opens on the very first 502: the rejected backend
        // yields nothing while the strict filter applies, but still serves
        // once `enable_unhealthy_fallback` is on.
        let breaker_conf = |fallback: bool| UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            enable_backend_stats: Some(true),
            circuit_break_max_consecutive_failures: Some(1),
            enable_unhealthy_fallback: Some(fallback),
            ..Default::default()
        };

        let up = Upstream::new("break", &breaker_conf(false), None).unwrap();
        up.on_response("192.168.1.1:8001", StatusCode::BAD_GATEWAY);
        let SelectionLb::RoundRobin(lb) = &up.lb else {
            panic!("expected the default round robin selector");
        };
        assert!(up.select_backend(lb, b"").is_none());

        let up = Upstream::new("fallback", &breaker_conf(true), None).unwrap();
        up.on_response("192.168.1.1:8001", StatusCode::BAD_GATEWAY);
        let SelectionLb::RoundRobin(lb) = &up.lb else {
            panic!("expected the default round robin selector");
        };
        let backend = up
            .select_backend(lb, b"")
            .expect("the rejected backend must still serve as a fallback");
        assert_eq!(backend.addr.to_string(), "192.168.1.1:8001");
    }

    #[tokio::test]
    async fn test_upstream() {
        let headers = [
            "Host: github.com",
            "Referer: https://github.com/",
            "User-Agent: pingap/0.1.1",
            "Cookie: deviceId=abc",
            "Accept: application/json",
        ]
        .join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();

        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let up = Upstream::new(
            "upstreamname",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.processing.fetch_add(10, Ordering::Relaxed);
        let value = up.processing.load(Ordering::Relaxed);
        // completed() returns the remaining count after releasing one slot
        assert_eq!(value - 1, up.completed());
        assert_eq!(value - 1, up.processing.load(Ordering::Relaxed));
        let mut client_ip = None;
        assert_eq!(
            true,
            up.new_http_peer(&session, &mut client_ip, true, &[])
                .await
                .is_some()
        );
        assert_eq!(value, up.processing.load(Ordering::Relaxed));
        // A retry must not bump processing again
        assert_eq!(
            true,
            up.new_http_peer(&session, &mut client_ip, false, &[])
                .await
                .is_some()
        );
        assert_eq!(value, up.processing.load(Ordering::Relaxed));
    }

    /// A static pool configured with `$host` builds its peer from the
    /// request's Host: lowercased, port stripped, and empty (no SNI) when
    /// the Host is an IP literal or otherwise unusable.
    #[tokio::test]
    async fn test_static_pool_host_sni() {
        let peer_for = async |host: &str| {
            let input_header =
                format!("GET /vicanso/pingap HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let up = Upstream::new(
                "static-host",
                &UpstreamConf {
                    addrs: vec!["192.168.1.1:8001".to_string()],
                    sni: Some("$host".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            let mut client_ip = None;
            up.new_http_peer(&session, &mut client_ip, true, &[])
                .await
                .unwrap()
        };
        assert_eq!(
            "origin.example.com",
            peer_for("Origin.Example.COM:8443").await.sni
        );
        assert_eq!("", peer_for("127.0.0.1:8443").await.sni);
    }

    #[tokio::test]
    async fn test_upstream_peer_max_h2_streams() {
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // Configured value reaches the generated peer.
        let up = Upstream::new(
            "h2upstream",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                alpn: Some("H2".to_string()),
                max_h2_streams: Some(100),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut client_ip = None;
        let peer = up
            .new_http_peer(&session, &mut client_ip, true, &[])
            .await
            .unwrap();
        assert_eq!(100, peer.options.max_h2_streams);

        // Unset falls back to Pingora's default of 1.
        let up = Upstream::new(
            "h2default",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                alpn: Some("H2".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut client_ip = None;
        let peer = up
            .new_http_peer(&session, &mut client_ip, true, &[])
            .await
            .unwrap();
        assert_eq!(1, peer.options.max_h2_streams);
    }

    #[tokio::test]
    async fn test_upstream_peer_request_header_policy() {
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let new_peer = async |conf: UpstreamConf| {
            let up = Upstream::new("policy", &conf, None).unwrap();
            let mut client_ip = None;
            up.new_http_peer(&session, &mut client_ip, true, &[])
                .await
                .unwrap()
        };

        // Nothing set: pingora's standards-oriented default, untouched.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            ..Default::default()
        })
        .await;
        assert_eq!(
            HttpUpstreamRequestPolicy::default(),
            peer.options.http_upstream_request_policy
        );

        // The full legacy recipe is pingora's `preserve()` preset.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            strip_hop_by_hop: Some(false),
            strip_connection_nominated: Some(false),
            reject_malformed_connection_nominations: Some(false),
            h1_upgrade: Some("preserve".to_string()),
            ..Default::default()
        })
        .await;
        assert_eq!(
            HttpUpstreamRequestPolicy::preserve(),
            peer.options.http_upstream_request_policy
        );

        // One field at a time: only the named field moves, case ignored.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            h1_upgrade: Some("Deny".to_string()),
            ..Default::default()
        })
        .await;
        assert_eq!(
            HttpUpstreamRequestPolicy::deny_upgrades(),
            peer.options.http_upstream_request_policy
        );
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            strip_connection_nominated: Some(false),
            ..Default::default()
        })
        .await;
        let policy = peer.options.http_upstream_request_policy;
        assert_eq!(false, policy.strip_connection_nominated);
        assert_eq!(true, policy.strip_hop_by_hop);
        assert_eq!(H1UpgradePolicy::WebSocketOnly, policy.h1_upgrade);
    }

    #[tokio::test]
    async fn test_upstream_peer_ca_and_h2_window() {
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let new_peer = async |conf: UpstreamConf| {
            let up = Upstream::new("ca", &conf, None).unwrap();
            let mut client_ip = None;
            up.new_http_peer(&session, &mut client_ip, true, &[])
                .await
                .unwrap()
        };

        // Nothing set: system trust store and pingora's window defaults.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            ..Default::default()
        })
        .await;
        assert_eq!(true, peer.options.ca.is_none());
        assert_eq!(0, peer.group_key);
        assert_eq!(None, peer.options.h2_stream_window_size);
        assert_eq!(None, peer.options.h2_connection_window_size);

        // A self-signed bundle with two certificates and explicit windows.
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .unwrap();
        let pem = cert.cert.pem();
        let bundle = format!("{pem}{pem}");
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            sni: Some("localhost".to_string()),
            ca: Some(bundle),
            h2_stream_window_size: Some(ByteSize::mib(1)),
            h2_connection_window_size: Some(ByteSize::mib(16)),
            ..Default::default()
        })
        .await;
        assert_eq!(2, peer.options.ca.as_ref().unwrap().len());
        // Pooled connections are keyed by the CA bundle as well.
        assert_ne!(0, peer.group_key);
        assert_eq!(Some(1024 * 1024), peer.options.h2_stream_window_size);
        assert_eq!(
            Some(16 * 1024 * 1024),
            peer.options.h2_connection_window_size
        );

        // Garbage is rejected when the upstream is built, not per request.
        let err = Upstream::new(
            "ca",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ca: Some(
                    "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"
                        .to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(true, err.contains("category: ca"), "{err}");
    }

    /// `algo`, `alpn` and the failure status codes are checked when the
    /// upstream is built.
    #[test]
    fn test_new_upstream_rejects_invalid_values() {
        let build = |conf: UpstreamConf| {
            Upstream::new("invalid", &conf, None)
                .expect_err("error")
                .to_string()
        };
        let addrs = vec!["192.168.1.1:8001".to_string()];
        assert_eq!(
            "Common error, category: new_upstream, algo \"least_conn\" is invalid, expected round_robin, random, least_connections or hash:<type>[:<key>]",
            build(UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("least_conn".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            "Common error, category: new_upstream, hash type \"ipv4\" of algo \"hash:ipv4\" is invalid, expected ip, url, path, header, cookie or query",
            build(UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("hash:ipv4".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            "Common error, category: new_upstream, alpn \"H3\" is invalid, expected h1, h2 or h2h1",
            build(UpstreamConf {
                addrs: addrs.clone(),
                alpn: Some("h3".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            "Common error, category: new_upstream, backend failure status code \"5xx\" is invalid",
            build(UpstreamConf {
                addrs: addrs.clone(),
                backend_failure_status_code: Some("500, 5xx".to_string()),
                ..Default::default()
            })
        );
        // `hash` alone hashes the path; `round_robin` and blank are round robin.
        for algo in ["hash", "hash:path", "round_robin", ""] {
            assert!(
                Upstream::new(
                    "ok",
                    &UpstreamConf {
                        addrs: addrs.clone(),
                        algo: Some(algo.to_string()),
                        ..Default::default()
                    },
                    None
                )
                .is_ok(),
                "{algo}"
            );
        }
    }

    #[test]
    fn test_split_host_port() {
        assert_eq!(("example.com", 80), split_host_port("example.com", 80));
        assert_eq!(
            ("example.com", 8080),
            split_host_port("example.com:8080", 80)
        );
        assert_eq!(("::1", 443), split_host_port("[::1]", 443));
        assert_eq!(("::1", 8443), split_host_port("[::1]:8443", 443));
        assert_eq!(("127.0.0.1", 80), split_host_port("127.0.0.1", 80));
        // a bare IPv6 literal is not a name:port
        assert_eq!(("::1", 80), split_host_port("::1", 80));
        assert_eq!("example.com", host_name("example.com:8080"));
    }

    /// A configured value is passed through untouched, including the empty
    /// string that means "plaintext origin".
    #[test]
    fn test_resolve_sni_static_value() {
        let no_sites: &[String] = &[];
        assert_eq!(
            ("cdn.example.com".to_string(), None),
            resolve_sni(
                "cdn.example.com",
                Some("client.example.com"),
                no_sites
            )
        );
        assert_eq!(
            (String::new(), None),
            resolve_sni("", Some("client.example.com"), no_sites)
        );
        // `$host` is the only special spelling; a value that merely
        // contains it stays static.
        assert_eq!(
            ("x$host".to_string(), None),
            resolve_sni("x$host", Some("client.example.com"), no_sites)
        );
    }

    /// `$host` follows the request: port stripped, whitespace trimmed and
    /// the name lowercased before it reaches the TLS stack.
    #[test]
    fn test_resolve_sni_host_header_forms() {
        let no_sites: &[String] = &[];
        for (input, expected) in [
            ("example.com", "example.com"),
            ("Example.COM:8443", "example.com"),
            ("  API.Example.COM  ", "api.example.com"),
            ("[2001:db8::1]:443", ""),
        ] {
            let (sni, warning) = resolve_sni("$host", Some(input), no_sites);
            assert_eq!(expected, sni, "{input:?}");
            if expected.is_empty() {
                assert_eq!(Some(SniWarning::InvalidHost), warning, "{input:?}");
            } else {
                assert_eq!(None, warning, "{input:?}");
            }
        }
    }

    /// Missing, malformed and IP-literal hosts fall back to no SNI, so
    /// origin certificate verification is what decides the handshake.
    #[test]
    fn test_resolve_sni_rejects_unusable_host() {
        let no_sites: &[String] = &[];
        for host in [
            None,
            Some(""),
            Some("   "),
            Some("127.0.0.1"),
            Some("127.0.0.1:8080"),
            Some("[::1]:443"),
            Some("::1"),
            Some("bad host.example.com"),
            Some("example.com/path"),
            Some("user@example.com"),
            Some("example..com"),
            Some(".example.com"),
        ] {
            assert_eq!(
                (String::new(), Some(SniWarning::InvalidHost)),
                resolve_sni("$host", host, no_sites),
                "{host:?}"
            );
        }
    }

    /// A host outside the site's domain set only warns: the SNI is kept and
    /// certificate verification still gates the connection.
    #[test]
    fn test_resolve_sni_site_hosts_membership() {
        let site_hosts = [
            "example.com".to_string(),
            "*.internal.example.com".to_string(),
        ];
        assert_eq!(
            ("example.com".to_string(), None),
            resolve_sni("$host", Some("EXAMPLE.COM"), &site_hosts)
        );
        assert_eq!(
            ("api.internal.example.com".to_string(), None),
            resolve_sni("$host", Some("api.internal.example.com"), &site_hosts)
        );
        // A wildcard covers subdomains only, not the bare suffix.
        assert_eq!(
            (
                "internal.example.com".to_string(),
                Some(SniWarning::OutsideSite)
            ),
            resolve_sni("$host", Some("internal.example.com"), &site_hosts)
        );
        assert_eq!(
            (
                "other.example.net".to_string(),
                Some(SniWarning::OutsideSite)
            ),
            resolve_sni("$host", Some("other.example.net"), &site_hosts)
        );
        // The static spelling is not checked against the site.
        assert_eq!(
            ("cdn.example.net".to_string(), None),
            resolve_sni(
                "cdn.example.net",
                Some("other.example.net"),
                &site_hosts
            )
        );
    }

    /// A Host that is one of the site's names is the normal case: the SNI
    /// follows the request and no warning is produced.
    #[test]
    fn test_resolve_sni_hit_in_site_hosts_has_no_warning() {
        let site_hosts = ["example.com".to_string()];
        assert_eq!(
            ("example.com".to_string(), None),
            resolve_sni("$host", Some("example.com:8443"), &site_hosts)
        );
    }

    /// A well-formed Host outside the site keeps its SNI (certificate
    /// verification still decides) but is reported.
    #[test]
    fn test_resolve_sni_miss_in_site_hosts_warns() {
        let site_hosts = ["example.com".to_string()];
        assert_eq!(
            (
                "attacker.example.net".to_string(),
                Some(SniWarning::OutsideSite)
            ),
            resolve_sni("$host", Some("attacker.example.net"), &site_hosts)
        );
    }

    /// No set (the historic behaviour, and every caller that has no site
    /// context) means the membership check is skipped entirely.
    #[test]
    fn test_resolve_sni_empty_site_hosts_has_no_warning() {
        let no_sites: &[String] = &[];
        assert_eq!(
            ("example.com".to_string(), None),
            resolve_sni("$host", Some("example.com"), no_sites)
        );
    }

    /// An IP literal Host falls back to an empty SNI even when it is listed
    /// in the site set: RFC 6066 forbids an IP as SNI.
    #[test]
    fn test_resolve_sni_ip_host_is_invalid_even_in_site_hosts() {
        let site_hosts = ["127.0.0.1".to_string()];
        assert_eq!(
            (String::new(), Some(SniWarning::InvalidHost)),
            resolve_sni("$host", Some("127.0.0.1:8080"), &site_hosts)
        );
    }

    #[tokio::test]
    async fn test_resolve_host() {
        // An IP literal needs no lookup and keeps its own family even when
        // the other one is requested: it is the operator's explicit choice.
        assert_eq!(
            Some("127.0.0.1:8080".parse().unwrap()),
            resolve_host("127.0.0.1:8080", 80, AddressFamily::Auto).await
        );
        assert_eq!(
            Some("[::1]:443".parse().unwrap()),
            resolve_host("[::1]", 443, AddressFamily::Ipv4).await
        );
        // A name is looked up and narrowed: `Ipv4` drops its IPv6 addresses,
        // `Auto` prefers IPv4 when the host has both.
        for family in [AddressFamily::Ipv4, AddressFamily::Auto] {
            let addr = resolve_host("localhost", 80, family).await.unwrap();
            assert!(addr.is_ipv4(), "expected IPv4 for {family:?}");
            assert_eq!(80, addr.port());
        }
        assert_eq!(
            None,
            // A label beyond the DNS limit cannot be wildcard-resolved.
            resolve_host(
                &format!("{}.invalid", "a".repeat(64)),
                80,
                AddressFamily::Auto
            )
            .await
        );
    }

    /// The three-value `address_family` spelling wins; the legacy
    /// `ipv4_only` switch is only the fallback for configs without one.
    #[test]
    fn test_effective_family() {
        let mut conf = UpstreamConf::default();
        assert_eq!(AddressFamily::Auto, effective_family(&conf));
        conf.ipv4_only = Some(true);
        assert_eq!(AddressFamily::Ipv4, effective_family(&conf));
        // An explicit spelling overrides the legacy switch - and never widens.
        conf.address_family = Some("ipv6".to_string());
        assert_eq!(AddressFamily::Ipv6, effective_family(&conf));
        conf.ipv4_only = Some(false);
        assert_eq!(AddressFamily::Ipv6, effective_family(&conf));
        // An unknown spelling keeps the legacy fallback.
        conf.address_family = Some("dual".to_string());
        conf.ipv4_only = Some(true);
        assert_eq!(AddressFamily::Ipv4, effective_family(&conf));
    }

    /// A transparent upstream resolves the request's host itself: an IP
    /// literal (with or without a port) directly, a name through the
    /// resolver, and a host that does not resolve is `None` rather than a
    /// panic inside pingora's peer constructor.
    #[tokio::test]
    async fn test_transparent_peer() {
        let peer_for = async |host: &str| {
            let input_header =
                format!("GET /vicanso/pingap HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let up = Upstream::new(
                "transparent",
                &UpstreamConf {
                    addrs: vec!["transparent".to_string()],
                    discovery: Some("transparent".to_string()),
                    sni: Some("$host".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            assert_eq!(true, up.is_transparent());
            let mut client_ip = None;
            up.new_http_peer(&session, &mut client_ip, true, &[]).await
        };
        let peer = peer_for("127.0.0.1:19999").await.unwrap();
        assert_eq!("127.0.0.1:19999", peer.address().to_string());
        // An IP literal is not a name a certificate can carry: the
        // transparent path resolves the SNI exactly like a static pool and
        // connects without one (fail closed).
        assert_eq!("", peer.sni);
        let peer = peer_for("[::1]:8443").await.unwrap();
        assert_eq!("[::1]:8443", peer.address().to_string());
        assert_eq!("", peer.sni);
        // tls on (sni set), so the default port is 443
        let peer = peer_for("127.0.0.1").await.unwrap();
        assert_eq!("127.0.0.1:443", peer.address().to_string());
        let peer = peer_for("localhost").await.unwrap();
        assert_eq!(443, peer.address().as_inet().unwrap().port());
        assert_eq!("localhost", peer.sni);
        let unresolvable = format!("{}.invalid", "a".repeat(64));
        assert_eq!(true, peer_for(&unresolvable).await.is_none());
        assert_eq!(true, peer_for("example.com:notaport:1").await.is_none());
    }

    #[test]
    fn test_upstream_stats_update_timing() {
        // Static discovery refreshes the backends while the upstream is
        // built, so pingora's timings are available right away.
        let up = Upstream::new(
            "timing",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let stats = up.stats();
        assert_eq!(true, stats.discovery_duration.is_some());
        assert_eq!(true, stats.selector_build_duration.is_some());
    }

    #[test]
    fn test_get_upstreams_processing_connected() {
        let mut tmp_upstream = Upstream::new(
            "test",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        tmp_upstream.processing = AtomicI32::new(10);
        let upstream = Arc::new(tmp_upstream);

        let upstream_provider = Arc::new(TmpProvider { upstream });

        let stat = upstream_provider.get_all_stats();

        assert_eq!(1, stat.len());
        assert_eq!(10, stat.get("test").unwrap().processing);
    }

    #[test]
    fn test_get_upstream_healthy_status() {
        let tmp_upstream = Upstream::new(
            "test",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let upstream_provider = Arc::new(TmpProvider {
            upstream: Arc::new(tmp_upstream),
        });
        let status = upstream_provider.healthy_status();
        assert_eq!(1, status.len());
        // no health check, so is healthy
        assert_eq!(1, status.get("test").unwrap().healthy);

        let tmp_upstream = Upstream::new(
            "ip",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                algo: Some("hash:ip".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let upstream_provider = Arc::new(TmpProvider {
            upstream: Arc::new(tmp_upstream),
        });
        let status = upstream_provider.healthy_status();
        assert_eq!(1, status.len());
        // no health check, so is healthy
        assert_eq!(1, status.get("ip").unwrap().healthy);
    }

    #[test]
    fn aliases_with_the_same_config_share_one_upstream() {
        let existing = Arc::new(
            Upstream::new(
                "site-a",
                &UpstreamConf {
                    addrs: vec!["127.0.0.1:5001".to_string()],
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let provider = Arc::new(TmpProvider {
            upstream: existing.clone(),
        });
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            ..Default::default()
        };
        let configs = HashMap::from([
            ("site-a".to_string(), conf.clone()),
            ("site-b".to_string(), conf),
        ]);

        let (upstreams, updated) =
            new_ahash_upstreams(&configs, provider, None, None).unwrap();
        assert_eq!(vec!["site-b".to_string()], updated);
        assert_eq!(2, upstreams.len());
        assert!(Arc::ptr_eq(
            upstreams.get("site-a").unwrap(),
            upstreams.get("site-b").unwrap()
        ));
        assert!(Arc::ptr_eq(upstreams.get("site-a").unwrap(), &existing));
    }

    #[test]
    fn test_new_ahash_upstreams() {
        let mut tmp_upstream = Upstream::new(
            "test",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        tmp_upstream.processing = AtomicI32::new(10);
        let upstream = Arc::new(tmp_upstream);
        let upstream_provider = Arc::new(TmpProvider { upstream });

        let mut upstream_configs = HashMap::new();
        upstream_configs.insert(
            "test".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
        );
        let (upstreams, updated_upstreams) = new_ahash_upstreams(
            &upstream_configs,
            upstream_provider.clone(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(0, updated_upstreams.len());
        assert_eq!(1, upstreams.len());
        assert_eq!(true, upstreams.contains_key("test"));

        // new upstream address
        let mut upstream_configs = HashMap::new();
        upstream_configs.insert(
            "test".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5002".to_string()],
                ..Default::default()
            },
        );
        let (upstreams, updated_upstreams) = new_ahash_upstreams(
            &upstream_configs,
            upstream_provider.clone(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(1, updated_upstreams.len());
        assert_eq!(1, upstreams.len());
        assert_eq!(true, upstreams.contains_key("test"));

        // new upstream, remove old upstream
        let mut upstream_configs = HashMap::new();
        upstream_configs.insert(
            "test1".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
        );
        let (upstreams, updated_upstreams) = new_ahash_upstreams(
            &upstream_configs,
            upstream_provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(1, updated_upstreams.len());
        assert_eq!(1, upstreams.len());
        assert_eq!(false, upstreams.contains_key("test"));
        assert_eq!(true, upstreams.contains_key("test1"));
    }

    /// The deployment-wide `origin_verify_cert` fills in the upstreams that
    /// carry no value of their own, never overrides one that does, and — the
    /// subtle part — reaches the change key, so flipping it rebuilds the
    /// running upstream instead of silently leaving the old setting in place.
    #[test]
    fn test_new_ahash_upstreams_applies_origin_verify_cert_default() {
        let provider = Arc::new(TmpProvider {
            upstream: Arc::new(
                Upstream::new(
                    "test",
                    &UpstreamConf {
                        addrs: vec!["127.0.0.1:5001".to_string()],
                        ..Default::default()
                    },
                    None,
                )
                .unwrap(),
            ),
        });

        let mut configs = HashMap::new();
        configs.insert(
            "test".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
        );

        // Same conf, new global default: the upstream must be rebuilt.
        let (upstreams, updated) =
            new_ahash_upstreams(&configs, provider, None, Some(true)).unwrap();
        assert_eq!(vec!["test".to_string()], updated);
        assert_eq!(Some(true), upstreams.get("test").unwrap().verify_cert);

        // An upstream that states its own value keeps it.
        let mut configs = HashMap::new();
        configs.insert(
            "test".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                verify_cert: Some(false),
                ..Default::default()
            },
        );
        let provider = Arc::new(TmpProvider {
            upstream: Arc::new(
                Upstream::new("test", configs.get("test").unwrap(), None)
                    .unwrap(),
            ),
        });
        let (upstreams, updated) =
            new_ahash_upstreams(&configs, provider, None, Some(true)).unwrap();
        assert!(updated.is_empty(), "unchanged conf must be reused");
        assert_eq!(Some(false), upstreams.get("test").unwrap().verify_cert);

        // No global default: an upstream without its own value stays
        // untouched, i.e. pingora decides (strict), which is what a plain
        // conf-file deployment has always had.
        let mut configs = HashMap::new();
        configs.insert(
            "test".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
        );
        let provider = Arc::new(TmpProvider {
            upstream: Arc::new(
                Upstream::new("test", configs.get("test").unwrap(), None)
                    .unwrap(),
            ),
        });
        let (upstreams, _) =
            new_ahash_upstreams(&configs, provider, None, None).unwrap();
        assert_eq!(None, upstreams.get("test").unwrap().verify_cert);
    }

    #[test]
    fn test_selection_load_balancer() {
        let round_robin = new_load_balancer(
            "test",
            &UpstreamConf {
                discovery: Some("dns".to_string()),
                addrs: vec!["127.0.0.1:3000".to_string()],
                update_frequency: Some(Duration::from_secs(5)),
                health_check: Some(
                    "http://127.0.0.1:3000/?check_frequency=3s".to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let (update_frequency, health_check_frequency) =
            round_robin.get_health_frequency();
        assert_eq!(5000, update_frequency);
        assert_eq!(3000, health_check_frequency);

        let consistent = new_load_balancer(
            "test",
            &UpstreamConf {
                discovery: Some("dns".to_string()),
                algo: Some("hash:ip".to_string()),
                addrs: vec!["127.0.0.1:3000".to_string()],
                update_frequency: Some(Duration::from_secs(10)),
                health_check: Some(
                    "http://127.0.0.1:3000/?check_frequency=2s".to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let (update_frequency, health_check_frequency) =
            consistent.get_health_frequency();
        assert_eq!(10000, update_frequency);
        assert_eq!(2000, health_check_frequency);
    }

    #[test]
    fn test_health_frequency_keeps_sub_second_precision() {
        // `Duration::as_secs()` reported `500ms` as `0`, which is what made
        // the scheduler divide by zero — and the panic, swallowed by
        // `join_all`, stopped the upstream's health checking for good.
        assert_eq!(0, frequency_millis(Duration::ZERO));
        assert_eq!(500, frequency_millis(Duration::from_millis(500)));
        assert_eq!(1500, frequency_millis(Duration::from_millis(1500)));
        assert_eq!(60_000, frequency_millis(Duration::from_secs(60)));

        let (update, health) = milli_frequencies(
            Some(Duration::from_millis(250)),
            Some(Duration::from_millis(500)),
        );
        assert_eq!(250, update);
        assert_eq!(500, health);

        // Unset is `0` — "no such periodic job", not a zero divisor.
        assert_eq!((0, 0), milli_frequencies(None, None));
    }
}
