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

#[cfg(feature = "tracing")]
use super::tracing::{
    initialize_telemetry, inject_telemetry_headers, set_otel_request_attrs,
    set_otel_upstream_attrs,
};
use super::{ErrorTemplate, LOG_TARGET, ServerConf, set_append_proxy_headers};
use crate::ServerLocationsProvider;
use ahash::AHashMap;
use async_trait::async_trait;
use bstr::ByteSlice;
use bytes::Bytes;
use bytes::BytesMut;
use flate2::read::GzDecoder;
use http::StatusCode;
use http::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, ETAG, TRANSFER_ENCODING,
    VARY,
};
use pingap_acme::handle_lets_encrypt;
use pingap_certificate::CertificateProvider;
use pingap_certificate::{GlobalCertificate, TlsSettingParams};
use pingap_config::ConfigManager;
use pingap_core::BackgroundTask;
#[cfg(feature = "tracing")]
use pingap_core::HttpResponse;
use pingap_core::LocationInstance;
use pingap_core::PluginProvider;
use pingap_core::new_internal_error;
use pingap_core::{
    CompressionStat, Ctx, HTTP_HEADER_TRANSFER_CHUNKED, ModifyResponseBody,
    PluginStep, RequestPluginResult, ResponseBodyPluginResult,
    ResponsePluginResult, ensure_client_ip, get_cache_key, get_host,
};
use pingap_core::{HTTP_HEADER_NAME_X_REQUEST_ID, get_digest_detail};
use pingap_location::LocationProvider;
use pingap_logger::{Parser, parse_access_log_directive};
#[cfg(feature = "tracing")]
use pingap_otel::{KeyValue, trace::Span};
#[cfg(feature = "tracing")]
use pingap_performance::{
    Prometheus, new_prometheus, new_prometheus_push_service,
};
use pingap_performance::{accept_request, end_request};
use pingap_upstream::{Upstream, UpstreamProvider};
use pingora::apps::HttpServerOptions;
use pingora::cache::cache_control::CacheControl;
use pingora::cache::cache_control::DirectiveKey;
use pingora::cache::filters::resp_cacheable;
use pingora::cache::key::{CacheHashKey, HashBinary};
use pingora::cache::{
    CacheKey, CacheMeta, CacheMetaDefaults, NoCacheReason, RespCacheable,
    VarianceBuilder,
};
#[cfg(feature = "tracing")]
use pingora::connectors::ConnectorOptions;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::listeners::TcpSocketOptions;
use pingora::modules::http::HttpModules;
use pingora::modules::http::compression::{
    ResponseCompression, ResponseCompressionBuilder,
};
use pingora::modules::http::grpc_web::{GrpcWeb, GrpcWebBridge};
use pingora::protocols::Digest;
use pingora::protocols::http::error_resp;
use pingora::protocols::http::v2::server::{H2Options, default_h2_options};
use pingora::proxy::{FailToProxy, HttpProxy, ProxyServiceBuilder};
use pingora::proxy::{ProxyHttp, Session};
use pingora::server::configuration;
use pingora::services::listening::Service;
use pingora::upstreams::peer::{HttpPeer, Peer};
use scopeguard::defer;
use snafu::Snafu;
use std::any::Any;
use std::io::{ErrorKind, Read};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;
use tracing::{debug, error, info, warn};

/// Access-log lines dropped because the async logger channel was full.
static ACCESS_LOG_DROPPED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Common error, category: {category}, {message}"))]
    Common { category: String, message: String },
}
type Result<T, E = Error> = std::result::Result<T, E>;

#[inline]
pub fn get_start_time(started_at: &Instant) -> i32 {
    // the offset of start time
    let value = started_at.elapsed().as_millis() as i32;
    if value == 0 {
        return -1;
    }
    -value
}

#[inline]
pub fn get_latency(started_at: &Instant, value: &Option<i32>) -> Option<i32> {
    let Some(value) = value else {
        return None;
    };
    if *value >= 0 {
        return None;
    }
    let latency = started_at.elapsed().as_millis() as i32 + *value;

    Some(latency)
}

/// Core HTTP proxy server implementation that handles request processing, caching, and monitoring.
/// Manages server configuration, connection lifecycle, and integration with various modules.
/// Carried from one HTTP/1 request to the next on the same downstream
/// connection; its presence is the whole message.
struct KeepaliveReuse;

pub struct Server {
    pub site_proxy_trust: Option<fn(&str) -> pingap_core::ProxyTrust>,
    /// Server name identifier used for logging and metrics
    name: String,

    /// Whether this instance serves admin endpoints and functionality
    admin: bool,

    /// Comma-separated list of listening addresses (e.g. "127.0.0.1:8080,127.0.0.1:8081")
    addr: String,

    /// None keeps the default; Some(None) suppresses the response header.
    server_header: Option<Option<String>>,

    /// Counter tracking total number of accepted connections since server start
    accepted: AtomicU64,

    /// Counter tracking number of currently active request processing operations
    processing: AtomicI32,

    /// Optional parser for customizing access log format and output
    log_parser: Option<Parser>,

    /// HTML/JSON template used for rendering error responses, parsed once
    error_template: ErrorTemplate,

    /// Number of worker threads for request processing. None uses default.
    threads: Option<usize>,

    /// OpenSSL cipher list string for TLS connections
    tls_cipher_list: Option<String>,

    /// TLS 1.3 cipher suites configuration
    tls_ciphersuites: Option<String>,

    /// Minimum TLS protocol version to accept (e.g. "TLSv1.2")
    tls_min_version: Option<String>,

    /// Maximum TLS protocol version to accept
    tls_max_version: Option<String>,

    /// Downstream post-quantum key-exchange policy (`prefer`/`require`/`off`).
    pq_mode: Option<String>,

    /// Whether HTTP/2 protocol is enabled
    enabled_h2: bool,
    /// Whether HTTP/1.1 stays advertised over TLS
    http1_enabled: bool,
    /// Downstream HTTP/2 SETTINGS overrides, None = pingora's bounded defaults
    h2_max_concurrent_streams: Option<u32>,
    h2_max_header_list_size: Option<u32>,
    h2_initial_window_size: Option<u32>,
    h2_initial_connection_window_size: Option<u32>,
    /// Idle timeout for downstream HTTP/2 connections
    h2_idle_timeout: Option<Duration>,
    /// Serve HTTP/1.1 pipelined requests sequentially on a keep-alive connection
    h1_pipelining: bool,

    /// Whether Let's Encrypt certificate automation is enabled
    lets_encrypt_enabled: bool,

    /// Whether to use global certificate store for TLS
    global_certificates: bool,

    /// PEM bundle of CAs trusted for downstream client certificates
    client_ca_pem: Option<String>,

    /// TCP socket configuration options (keepalive, TCP fastopen etc)
    tcp_socket_options: Option<TcpSocketOptions>,

    /// Prometheus metrics registry when metrics collection is enabled
    #[cfg(feature = "tracing")]
    prometheus: Option<Arc<Prometheus>>,

    /// Whether to push metrics to remote Prometheus pushgateway
    prometheus_push_mode: bool,

    /// Prometheus metrics endpoint path or push gateway URL
    #[cfg(feature = "tracing")]
    prometheus_metrics: String,

    /// Whether OpenTelemetry tracing is enabled
    #[cfg(feature = "tracing")]
    enabled_otel: bool,

    /// List of enabled modules (e.g. "grpc-web")
    modules: Option<Vec<String>>,

    /// Whether to enable server-timing header
    enable_server_timing: bool,

    /// `Accept-Encoding` value injected on the requests that carry none.
    /// `None` disables the injection (an empty
    /// `[basic] upstream_accept_encoding`).
    upstream_accept_encoding: Option<&'static str>,

    // downstream read timeout
    downstream_read_timeout: Option<Duration>,
    // downstream write timeout
    downstream_write_timeout: Option<Duration>,
    // requests per downstream keep-alive connection
    keepalive_request_limit: Option<u32>,

    // server locations
    server_locations_provider: Arc<dyn ServerLocationsProvider>,
    // plugin loader
    plugin_provider: Arc<dyn PluginProvider>,

    // locations
    location_provider: Arc<dyn LocationProvider>,

    // upstreams
    upstream_provider: Arc<dyn UpstreamProvider>,

    // certificates
    certificate_provider: Arc<dyn CertificateProvider>,

    // config manager
    config_manager: Arc<ConfigManager>,

    // logger
    access_logger: Option<Sender<BytesMut>>,
}

pub struct ServerServices {
    pub lb: Service<HttpProxy<Server>>,
}

const META_DEFAULTS: CacheMetaDefaults =
    CacheMetaDefaults::new(|_| Some(Duration::from_secs(1)), 1, 1);

/// Whether an origin response's `Vary` names `*`, checked without building
/// the lowercased name list.
fn has_vary_star(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim() == "*")
}

/// Whether the origin explicitly asked for a `Set-Cookie` response to be
/// shared with later visitors.
///
/// `public` and `s-maxage` are the two directives by which an origin can say
/// "this response is not per-user, and shared caches may store it". They are
/// also exactly the pair RFC 9111 §3.5 names as the way to opt a response to
/// an `Authorization`-bearing request into the shared cache, which is why
/// pingora applies the same test in `allow_caching_authorized_req`. An origin
/// that sets a cookie *and* marks the response `public` is stating the cookie
/// is not user-specific — a locale, a consent flag, an A/B bucket — so that
/// case is honoured, and the way to keep such a response out of the cache is
/// to leave `public` / `s-maxage` off, which is what an ordinary origin
/// already does.
///
/// `max-age` alone is deliberately not enough: `Cache-Control: max-age=600`
/// next to `Set-Cookie: session=…` is the exact shape of the page that leaked
/// one visitor's session to the next.
fn set_cookie_is_shareable(cc: Option<&CacheControl>) -> bool {
    cc.is_some_and(|cc| cc.public() || cc.has_directive(&DirectiveKey::SMaxAge))
}

/// Whether the origin itself opted a response into shared caching for a
/// request that carried `Authorization`.
///
/// Deliberately mirrors pingora's `allow_caching_authorized_req`. What matters
/// is *when* it is consulted: before any directive of ours is added to the
/// parsed `Cache-Control`, so the `s-maxage` that `max_ttl` floors a silent
/// origin with cannot be mistaken for the origin saying "go ahead". The
/// `max_ttl` ceiling belongs to the proxy, and a response to an authenticated
/// request must not become storable because of a setting the origin never saw.
fn origin_allows_authorized_caching(cc: Option<&CacheControl>) -> bool {
    cc.is_some_and(|cc| {
        cc.public()
            || cc.has_directive(&DirectiveKey::SMaxAge)
            || cc.must_revalidate()
    })
}

/// The header names an origin response lists in `Vary`, trimmed and
/// lowercased.
fn vary_header_names(
    headers: &http::HeaderMap,
) -> impl Iterator<Item = String> + '_ {
    headers
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
}

/// Builds pingora's variance key for `req` from the response's `Vary`
/// header: one entry per named request header (an absent header counts as
/// empty), restricted to `allowed` when the cache plugin configured a list.
/// `None` when nothing varies, which keeps the single-slot behaviour.
///
/// The allow list is enforced where it can be enforced safely — in
/// [`Server::response_cache_filter`], which refuses to store a response whose
/// `Vary` names anything outside it. The narrowing kept here is for the
/// lookup side: it runs against a stored meta, so a meta written before the
/// allow list was configured cannot widen this request's key.
fn cache_variance(
    headers: &http::HeaderMap,
    req: &RequestHeader,
    allowed: Option<&[String]>,
) -> Option<HashBinary> {
    let mut names: Vec<String> = vary_header_names(headers)
        .filter(|name| {
            allowed.is_none_or(|allowed| allowed.iter().any(|a| a == name))
        })
        .collect();
    names.sort();
    names.dedup();
    let mut builder = VarianceBuilder::new();
    for name in names.iter() {
        let value = req
            .headers
            .get(name.as_str())
            .map_or(&[][..], |value| value.as_bytes());
        builder.add_value(name, value);
    }
    builder.finalize()
}

/// Error response headers for the statuses pingap raises itself, built
/// once; any other status is generated on demand the way pingora does it.
static ERROR_RESPONSES: LazyLock<AHashMap<u16, ResponseHeader>> =
    LazyLock::new(|| {
        [400, 404, 408, 413, 429, 500, 502, 503]
            .into_iter()
            .map(|code| (code, error_resp::gen_error_response(code)))
            .collect()
    });

/// The bare response header (status, server, date placeholder, cache
/// control) for an error status, cloned from a prebuilt one when there is
/// one.
pub fn error_response_header(code: u16) -> ResponseHeader {
    ERROR_RESPONSES
        .get(&code)
        .cloned()
        .unwrap_or_else(|| error_resp::gen_error_response(code))
}

/// The client-safe value for the `X-Pingap-EType` header. Pingora's
/// `ErrorType::Custom(s)` / `CustomCode(s, _)` return an arbitrary static
/// string through `as_str()` — that can name internal plugins or
/// implementation details, so only the built-in enum vocabulary is echoed
/// verbatim and custom types collapse to `internal`.
fn public_etype(etype: &pingora::ErrorType) -> &'static str {
    use pingora::ErrorType;
    match etype {
        ErrorType::Custom(_) | ErrorType::CustomCode(..) => "internal",
        _ => etype.as_str(),
    }
}

/// A fixed, client-safe message for the error page, keyed by the pingora
/// `ErrorType` string. The internal error chain (`e.to_string()`) can carry
/// plugin names, upstream addresses and cause chains, so it is logged
/// server-side and never rendered to clients (R-05). Unknown types fall back
/// to a generic message.
fn public_error_message(error_type: &str) -> &'static str {
    let t = error_type.to_ascii_lowercase();
    match t.as_str() {
        // Upstream read/write/connect timeouts (checked before the generic
        // connect arm, since e.g. "ConnectTimedout" contains "connect").
        t if t.contains("timed") || t.contains("timeout") => "Upstream Timeout",
        // Upstream connection failures (includes refused / unreachable /
        // TLS handshake problems).
        t if t.contains("connect") => "Upstream Unavailable",
        "readerror" | "writeerror" => "Upstream Connection Error",
        "h2error" | "h2connectionerror" | "h2streamerror" => {
            "Upstream Protocol Error"
        },
        _ => "Internal Server Error",
    }
}

/// The status to answer a proxy failure with, and whether the client is
/// gone, so that nothing can be sent to it.
///
/// pingora's own default writes nothing for a downstream read error, write
/// error or closed connection; a write that timed out is treated the same
/// here, since another write would only wait it out again. The `499` is
/// nginx's code for a client that went away, kept for the access log and
/// the metrics. A downstream read timeout is the client failing to send
/// its request or body in time, which is `408` (it used to fall through to
/// `500`).
fn classify_proxy_error(e: &pingora::Error) -> (u16, bool) {
    use pingora::ErrorType::*;
    match e.etype() {
        HTTPStatus(code) => (*code, false),
        // spellchecker:off
        _ => {
            match e.esource() {
                pingora::ErrorSource::Upstream => (502, false),
                pingora::ErrorSource::Downstream => match e.etype() {
                    ConnectionClosed | ReadError | WriteError
                    | WriteTimedout => (499, true),
                    ReadTimedout | ConnectTimedout => (408, false),
                    // The request itself is malformed - e.g. `Connection`
                    // nominating Host, which the upstream request policy
                    // rejects. pingora's own default answers 400 here; 500
                    // would file a client mistake under server errors.
                    InvalidHTTPHeader => (400, false),
                    _ => (500, false),
                },
                pingora::ErrorSource::Internal
                | pingora::ErrorSource::Unset => (500, false),
            }
        },
        // spellchecker:on
    }
}

#[derive(Clone)]
pub struct AppContext {
    pub logger: Option<Sender<BytesMut>>,
    pub config_manager: Arc<ConfigManager>,
    pub server_locations_provider: Arc<dyn ServerLocationsProvider>,
    pub location_provider: Arc<dyn LocationProvider>,
    pub upstream_provider: Arc<dyn UpstreamProvider>,
    pub plugin_provider: Arc<dyn PluginProvider>,
    pub certificate_provider: Arc<dyn CertificateProvider>,
}

impl Server {
    /// Creates a new HTTP proxy server instance with the given configuration.
    /// Initializes all server components including:
    /// - TCP socket options
    /// - TLS settings
    /// - Prometheus metrics (if enabled)
    /// - Threading configuration
    pub fn new(conf: &ServerConf, ctx: AppContext) -> Result<Self> {
        debug!(target: LOG_TARGET, config = conf.to_string(), "new server");
        let mut p = None;
        let (access_log, _) =
            parse_access_log_directive(conf.access_log.as_ref());
        if let Some(access_log) = access_log {
            p = Some(Parser::from(access_log.as_str()));
        }
        let tcp_socket_options = if conf.tcp_fastopen.is_some()
            || conf.tcp_keepalive.is_some()
            || conf.reuse_port.is_some()
            || conf.ipv6_only.is_some()
        {
            let mut opts = TcpSocketOptions::default();
            opts.tcp_fastopen = conf.tcp_fastopen;
            opts.tcp_keepalive.clone_from(&conf.tcp_keepalive);
            opts.so_reuseport = conf.reuse_port;
            // Only meaningful for an AF_INET6 socket; `validate_with_locations`
            // rejects the combination with an IPv4 address before this runs.
            opts.ipv6_only = conf.ipv6_only;
            Some(opts)
        } else {
            None
        };
        let prometheus_metrics =
            conf.prometheus_metrics.clone().unwrap_or_default();
        #[cfg(feature = "tracing")]
        let prometheus = if prometheus_metrics.is_empty() {
            None
        } else {
            let p = new_prometheus(&conf.name).map_err(|e| Error::Common {
                category: "prometheus".to_string(),
                message: e.to_string(),
            })?;
            Some(Arc::new(p))
        };
        // Read once here rather than per request: `[basic]` is a process-wide
        // setting, and every other field of this struct is snapshotted the
        // same way (a config change rebuilds the server).
        let upstream_accept_encoding = parse_upstream_accept_encoding(
            ctx.config_manager
                .get_current_config()
                .basic
                .upstream_accept_encoding
                .as_deref(),
        );
        let s = Server {
            site_proxy_trust: None,
            name: conf.name.clone(),
            admin: conf.admin,
            accepted: AtomicU64::new(0),
            processing: AtomicI32::new(0),
            addr: conf.addr.clone(),
            server_header: conf.server_header.clone(),
            log_parser: p,
            error_template: ErrorTemplate::new(&conf.error_template),
            tls_cipher_list: conf.tls_cipher_list.clone(),
            tls_ciphersuites: conf.tls_ciphersuites.clone(),
            tls_min_version: conf.tls_min_version.clone(),
            tls_max_version: conf.tls_max_version.clone(),
            pq_mode: conf.pq_mode.clone(),
            threads: conf.threads,
            lets_encrypt_enabled: false,
            global_certificates: conf.global_certificates,
            client_ca_pem: conf.client_ca_pem.clone(),
            enabled_h2: conf.enabled_h2,
            http1_enabled: conf.http1_enabled,
            h2_max_concurrent_streams: conf.h2_max_concurrent_streams,
            h2_max_header_list_size: conf.h2_max_header_list_size,
            h2_initial_window_size: conf.h2_initial_window_size,
            h2_initial_connection_window_size: conf
                .h2_initial_connection_window_size,
            h2_idle_timeout: conf.h2_idle_timeout,
            h1_pipelining: conf.h1_pipelining,
            tcp_socket_options,
            prometheus_push_mode: prometheus_metrics.contains("://"),
            #[cfg(feature = "tracing")]
            enabled_otel: conf.otlp_exporter.is_some(),
            #[cfg(feature = "tracing")]
            prometheus_metrics,
            #[cfg(feature = "tracing")]
            prometheus,
            enable_server_timing: conf.enable_server_timing,
            upstream_accept_encoding,
            modules: conf.modules.clone(),
            downstream_read_timeout: conf.downstream_read_timeout,
            downstream_write_timeout: conf.downstream_write_timeout,
            keepalive_request_limit: conf.keepalive_request_limit,
            server_locations_provider: ctx.server_locations_provider,
            location_provider: ctx.location_provider,
            upstream_provider: ctx.upstream_provider,
            plugin_provider: ctx.plugin_provider,
            certificate_provider: ctx.certificate_provider,
            access_logger: ctx.logger,
            config_manager: ctx.config_manager,
        };
        Ok(s)
    }
    /// Downstream HTTP/2 SETTINGS for this listener. `None` when nothing is
    /// configured, so pingora's bounded defaults apply untouched. Otherwise
    /// start from those same defaults - `H2Options::default()` is the bare h2
    /// builder, with no stream cap and a 16 MiB header list, which would undo
    /// the memory-exhaustion mitigation - and override only what is set.
    fn new_h2_options(&self) -> Option<H2Options> {
        if self.h2_max_concurrent_streams.is_none()
            && self.h2_max_header_list_size.is_none()
            && self.h2_initial_window_size.is_none()
            && self.h2_initial_connection_window_size.is_none()
        {
            return None;
        }
        let mut options = default_h2_options();
        if let Some(value) = self.h2_max_concurrent_streams {
            options.max_concurrent_streams(value);
        }
        if let Some(value) = self.h2_max_header_list_size {
            options.max_header_list_size(value);
        }
        if let Some(value) = self.h2_initial_window_size {
            options.initial_window_size(value);
        }
        if let Some(value) = self.h2_initial_connection_window_size {
            options.initial_connection_window_size(value);
        }
        Some(options)
    }
    /// Enable lets encrypt proxy plugin for handling ACME challenges at
    /// `/.well-known/acme-challenge` path
    pub fn enable_lets_encrypt(&mut self) {
        self.lets_encrypt_enabled = true;
    }
    /// Get the prometheus push service configuration if enabled.
    /// Returns a tuple of (metrics endpoint, service future) if push mode is configured.
    pub fn get_prometheus_push_service(
        &self,
    ) -> Option<Box<dyn BackgroundTask>> {
        if !self.prometheus_push_mode {
            return None;
        }
        cfg_if::cfg_if! {
            if #[cfg(feature = "tracing")] {
                let Some(prometheus) = &self.prometheus else {
                    return None;
                };
                match new_prometheus_push_service(
                    &self.name,
                    &self.prometheus_metrics,
                    prometheus.clone(),
                ) {
                    Ok(service) => Some(service),
                    Err(e) => {
                        error!(
                            target: LOG_TARGET,
                            error = %e,
                            name = self.name,
                            "new prometheus push service fail"
                        );
                        None
                    },
                }
            } else {
               None
            }
        }
    }

    /// Starts the server and sets up TCP/TLS listening endpoints.
    /// - Configures listeners for each address
    /// - Sets up TLS if enabled
    /// - Initializes HTTP/2 support
    /// - Configures thread pool
    pub fn run(
        self,
        conf: Arc<configuration::ServerConf>,
    ) -> Result<ServerServices> {
        let addr = self.addr.clone();
        let tcp_socket_options = self.tcp_socket_options.clone();

        let name = self.name.clone();
        let mut dynamic_cert = None;
        // tls
        if self.global_certificates {
            dynamic_cert =
                Some(GlobalCertificate::new(self.certificate_provider.clone()));
        }

        let is_tls = dynamic_cert.is_some();

        let enabled_h2 = self.enabled_h2;
        let http1_enabled = self.http1_enabled;
        let threads = if let Some(threads) = self.threads {
            // use cpus when set threads:0
            let value = if threads == 0 {
                num_cpus::get()
            } else {
                threads
            };
            Some(value)
        } else {
            None
        };

        info!(
            target: LOG_TARGET,
            name,
            addr,
            threads,
            is_tls,
            h2 = enabled_h2,
            tcp_socket_options = format!("{:?}", tcp_socket_options),
            "server is listening"
        );
        let cipher_list = self.tls_cipher_list.clone();
        let cipher_suites = self.tls_ciphersuites.clone();
        let tls_min_version = self.tls_min_version.clone();
        let tls_max_version = self.tls_max_version.clone();
        let pq_mode = self.pq_mode.clone();
        let client_ca_pem = self.client_ca_pem.clone();
        let h2_options = self.new_h2_options();
        let h2_idle_timeout = self.h2_idle_timeout;
        let keepalive_request_limit = self.keepalive_request_limit;
        #[cfg(feature = "tracing")]
        let pool_observer = self.prometheus.clone();
        let builder = ProxyServiceBuilder::new(&conf, self)
            .name("Pingora HTTP Proxy Service");
        // With metrics enabled, pingora reports every keep-alive pool
        // eviction together with how long the evicted upstream connection
        // had been idle; feed that into this server's registry.
        #[cfg(feature = "tracing")]
        let builder = match pool_observer {
            Some(prometheus) => {
                let mut options = ConnectorOptions::from_server_conf(&conf);
                options.keepalive_pool_callback = Some(Arc::new(move |idle| {
                    prometheus.observe_upstream_pool_eviction(idle)
                }));
                builder.client_options(options)
            },
            None => builder,
        };
        let mut lb = builder.build();
        if let Some(http_logic) = lb.app_logic_mut() {
            let mut http_server_options = HttpServerOptions::default();
            // use h2c if not tls and enable http2
            http_server_options.h2c = !is_tls && enabled_h2;
            http_server_options.h2_idle_timeout = h2_idle_timeout;
            // Bounds HTTP/1.1 keep-alive connection age (pingora 0.9 has no
            // h1 idle timeout, so request count is the supported cap).
            http_server_options.keepalive_request_limit =
                keepalive_request_limit;
            http_logic.server_options = Some(http_server_options);
            // Applies to every h2 handshake this listener performs, TLS/ALPN
            // and h2c alike. None keeps pingora's bounded defaults.
            http_logic.h2_options = h2_options;
        }
        lb.threads = threads;
        // support listen multi address
        for addr in addr.split(',').map(str::trim).filter(|a| !a.is_empty()) {
            // tls
            if let Some(dynamic_cert) = &dynamic_cert {
                let mut tls_settings = dynamic_cert
                    .new_tls_settings(&TlsSettingParams {
                        server_name: name.clone(),
                        enabled_h2,
                        http1_enabled,
                        cipher_list: cipher_list.clone(),
                        cipher_suites: cipher_suites.clone(),
                        tls_min_version: tls_min_version.clone(),
                        tls_max_version: tls_max_version.clone(),
                        client_ca_pem: client_ca_pem.clone(),
                        pq_mode: pq_mode.clone(),
                    })
                    .map_err(|e| Error::Common {
                        category: "tls".to_string(),
                        message: e.to_string(),
                    })?;
                // Handshakes move to the dedicated pools when
                // `basic.downstream_tls_offload_*` asks for them. pingora
                // applies this per listener because every listener owns its
                // TlsSettings, and leaves it off while the pair is unset.
                tls_settings.set_offload_threadpool_from_server_conf(&conf);
                lb.add_tls_with_settings(
                    addr,
                    tcp_socket_options.clone(),
                    tls_settings,
                );
            } else if let Some(opt) = &tcp_socket_options {
                lb.add_tcp_with_settings(addr, opt.clone());
            } else {
                lb.add_tcp(addr);
            }
        }
        Ok(ServerServices { lb })
    }
    /// Handles requests to the admin interface.
    /// Processes admin-specific plugins and returns response if handled.
    async fn serve_admin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        if let Some(plugin) = self.plugin_provider.get("pingap:admin") {
            let result = plugin
                .handle_request(PluginStep::Request, session, ctx)
                .await?;
            if let RequestPluginResult::Respond(resp) = result {
                ctx.state.status = Some(resp.status);
                resp.send(session).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }
    #[inline]
    fn initialize_context(&self, session: &mut Session, ctx: &mut Ctx) {
        // Reset every request (not just every connection): a keep-alive
        // connection can switch virtual hosts, and the previous site's
        // timeout must not leak into the next request. Public listeners
        // already resolve to 60s in ServerConf; the fallback keeps generic
        // listeners consistent with Pingora's default.
        let default_timeout = Some(std::time::Duration::from_secs(60));
        session
            .set_read_timeout(self.downstream_read_timeout.or(default_timeout));
        session.set_write_timeout(
            self.downstream_write_timeout.or(default_timeout),
        );

        if let Some(stream) = session.stream() {
            ctx.conn.id = stream.id() as usize;
        }
        // get digest of timing and tls
        if let Some(digest) = session.digest() {
            let digest_detail = get_digest_detail(digest);
            ctx.timing.connection_duration = digest_detail.connection_time;
            // HTTP/1: pingora already told us about keepalive reuse through
            // on_connection_reuse(), which runs before this. HTTP/2 streams
            // share one connection with no such signal, so only there is the
            // "older than 100 ms" guess still applied.
            if session.is_http2() {
                ctx.conn.reused = digest_detail.connection_reused;
            }

            // The handshake only costs the first request on a connection.
            // Prefer the TLS layer's own measurement; the wall-clock gap
            // between the layers' timestamps is the fallback.
            if !ctx.conn.reused
                && let Some(handshake) =
                    digest_detail.tls_handshake.or_else(|| {
                        (digest_detail.tls_established
                            >= digest_detail.tcp_established
                            && digest_detail.tls_established > 0)
                            .then(|| {
                                digest_detail.tls_established
                                    - digest_detail.tcp_established
                            })
                    })
            {
                ctx.timing.tls_handshake = Some(handshake as i32);
            }
            ctx.conn.tls_cipher = digest_detail.tls_cipher;
            ctx.conn.tls_client_hello = digest_detail.tls_client_hello;
            ctx.conn.tls_version = digest_detail.tls_version;
            ctx.conn.tls_kx_group = digest_detail.tls_kx_group;
            ctx.conn.tls_pq = digest_detail.tls_pq;
            ctx.conn.tls_peer_organization =
                digest_detail.tls_peer_organization;
            ctx.conn.tls_peer_serial = digest_detail.tls_peer_serial;
            ctx.conn.tls_peer_cert_digest = digest_detail.tls_peer_cert_digest;
        };
        accept_request();

        ctx.state.processing_count =
            self.processing.fetch_add(1, Ordering::Relaxed) + 1;
        ctx.state.accepted_count =
            self.accepted.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some((remote_addr, remote_port)) =
            pingap_core::get_remote_addr(session)
        {
            ctx.conn.remote_addr = Some(remote_addr);
            ctx.conn.remote_port = Some(remote_port);
        }
        if let Some(addr) =
            session.server_addr().and_then(|addr| addr.as_inet())
        {
            ctx.conn.server_addr = Some(addr.ip().to_string());
            ctx.conn.server_port = Some(addr.port());
        }
    }

    #[inline]
    async fn find_and_apply_location(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        let header = session.req_header();
        // L3-009: an HTTP/1.1+ request without any Host must be refused per
        // RFC 9112 §3.2 instead of silently falling to a default location
        // with no site context. HTTP/1.0 and internal paths stay allowed.
        if pingap_core::get_host(header).is_none() && !host_is_optional(header)
        {
            return Err(new_internal_error(
                400,
                "missing required Host header",
            ));
        }
        let host = pingap_core::get_host(header).unwrap_or_default();
        // Matched in normalized form, so an encoded or roundabout spelling
        // of a path lands in the location of the path it stands for. The
        // request itself is not changed.
        let path = &pingap_core::normalize_path(header.uri.path());

        // L3-007/L3-008: refuse unknown methods and oversized single header
        // fields before any location matching or plugin work.
        if let Err((status, message)) = validate_request_head(header) {
            return Err(new_internal_error(status, message));
        }

        // locations not found
        let Some(route) = self.server_locations_provider.get(&self.name) else {
            return Ok(());
        };

        // Resolve the caller once: every candidate is gated on the same
        // address, and the parsed form is what `match_conditions` needs.
        //
        // It goes through `ensure_client_ip` rather than the socket peer so a
        // route's `ip_ranges` and the `ip_restriction` plugin mean the same
        // thing. Reading `session.client_addr()` here treated the direct TCP
        // peer as the client unconditionally, so behind a load balancer an
        // `ip_ranges = ["10.0.0.0/8"]` allow-list matched *every* request
        // (the peer was the balancer) and the access control was silently
        // bypassed. `ensure_client_ip` honours `X-Forwarded-For` /
        // `X-Real-IP` only when the peer is a configured trusted proxy, and
        // caches the answer on the context so plugins see the same value.
        let policy = self.site_proxy_trust.map(|lookup| lookup(&host));
        // The site's trust policy decides the WAF/rate-limit identity on its
        // own; the location's forwarding mode only decides what the origin
        // receives. They used to be coupled through one flag, which is why a
        // site could trust XFF for its WAF rules but never forward it.
        let trust_enabled = policy.as_ref().is_some_and(|p| p.enabled);
        // Resolve the legacy client IP first. The per-site forwarded identity
        // is only computed for a location that actually opts into the standard
        // reverse-proxy headers, so turning that feature on for one site no
        // longer changes the WAF/rate-limit identity of every other site.
        let mut forwarded = None;
        let client_ip = ensure_client_ip(session, ctx).parse::<IpAddr>().ok();

        // Host-bucket index shrinks candidates; weight order is preserved so
        // the first full match equals a linear scan of `route.ordered`.
        let matched_info = route
            .host_index
            .candidate_indices(&host)
            .into_iter()
            .find_map(|idx| {
                let name = route.ordered.get(idx)?;
                let location = self.location_provider.get(name)?;
                let (matched, captures) = location.match_host_path(&host, path);
                if !matched {
                    return None;
                }
                let needs_identity =
                    trust_enabled || location.needs_forwarded_identity();
                let candidate_ip = if needs_identity {
                    if forwarded.is_none() {
                        forwarded = pingap_core::forwarded_identity(
                            session,
                            ctx,
                            policy.as_ref(),
                        );
                    }
                    forwarded
                        .as_ref()
                        .and_then(|f| f.client.parse().ok())
                        .or(client_ip)
                } else {
                    client_ip
                };
                if location.match_conditions(header, candidate_ip) {
                    Some((location, captures))
                } else {
                    None
                }
            });

        let Some((location, captures)) = matched_info else {
            return Ok(());
        };

        // The name is all the access log and the per-location metrics
        // need; they pair their own counters by it.
        if trust_enabled {
            // The WAF, rate limiter and logs use the trusted client IP even
            // when the origin receives no forwarded headers (`off`).
            if let Some(identity) = forwarded.take() {
                ctx.conn.client_ip = Some(identity.client.clone());
                ctx.conn.forwarded = Some(identity);
            }
        } else if location.needs_forwarded_identity() {
            // No trust: the identity is the TCP peer, which is what the
            // standard headers must carry.
            if let Some(identity) = forwarded.take() {
                ctx.conn.forwarded = Some(identity);
            }
        }
        ctx.upstream.location = location.name.clone();
        if let Some(captures) = captures {
            ctx.extend_variables(captures);
        }

        debug!(
            target: LOG_TARGET,
            "variables: {:?}",
            ctx.features.as_ref().map(|item| &item.variables)
        );

        // set prometheus stats
        #[cfg(feature = "tracing")]
        if let Some(prom) = &self.prometheus {
            prom.on_location_matched(&ctx.upstream.location);
        }

        // Rejected before the location counts the request. `logging` calls
        // `on_response` for whatever `location_instance` holds, so the
        // instance is only recorded once `on_request` is about to run: a
        // 413 used to leave it in place without the matching increment,
        // and every such request pushed the location's processing count
        // one below the truth, loosening `max_processing` a little more.
        location
            .validate_content_length(header)
            .map_err(|e| new_internal_error(413, e))?;

        ctx.upstream.location_instance = Some(location.clone());
        ctx.upstream.max_retries = location.max_retries;
        ctx.upstream.max_retry_window = location.max_retry_window;

        // The site-level override applies to the body/response phase after
        // the location is known. Pingora 0.9's `set_read_timeout` is a no-op
        // for H2, while `set_write_timeout` lives on each H2 stream, so this
        // is safe for both protocols: H1 gets both values, H2 gets the
        // per-stream write budget and its read side keeps Pingora's behavior.
        if let Some(timeout) = location.downstream_timeout() {
            session.set_read_timeout(Some(timeout));
            session.set_write_timeout(Some(timeout));
        }

        // `on_request` counts the request before it can reject it with a
        // 429, and the instance is recorded already, so that rejection is
        // undone in `logging` like any completed request.
        let (accepted, processing) = location.on_request()?;
        ctx.state.location_accepted_count = accepted;
        ctx.state.location_processing_count = processing;

        // initialize gRPC Web
        if location.support_grpc_web() {
            let grpc_web = session
                .downstream_modules_ctx
                .get_mut::<GrpcWebBridge>()
                .ok_or_else(|| {
                    new_internal_error(
                        500,
                        "grpc web bridge module should be added",
                    )
                })?;
            grpc_web.init();
        }

        // initialize plugins and execute. A plugin answering here is
        // honoured by `request_filter`, which is where pingora first lets
        // the request stop; the flag is the response itself.
        ctx.plugins = location.plugins_for(self.plugin_provider.as_ref());
        let _ = self
            .handle_request_plugin(PluginStep::EarlyRequest, session, ctx)
            .await?;

        Ok(())
    }

    #[inline]
    async fn handle_admin_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        if self.admin {
            match self.serve_admin(session, ctx).await {
                Ok(true) => return Some(Ok(true)), // handled
                Ok(false) => {}, // not admin request, continue
                Err(e) => return Some(Err(e)), // error
            }
        }
        None // not admin service, continue
    }
    #[inline]
    async fn handle_acme_challenge(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        if self.lets_encrypt_enabled {
            return match handle_lets_encrypt(
                self.config_manager.clone(),
                session,
                ctx,
            )
            .await
            {
                Ok(true) => Some(Ok(true)), // handle ACME request
                Ok(false) => None,          // not ACME request, continue
                Err(e) => Some(Err(e)),
            };
        }
        None // not enable ACME, continue
    }
    #[inline]
    #[cfg(feature = "tracing")]
    async fn handle_metrics_request(
        &self,
        session: &mut Session,
        _ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        let header = session.req_header();
        let should_handle = !self.prometheus_push_mode
            && self.prometheus.is_some()
            && header.uri.path() == self.prometheus_metrics;

        if should_handle {
            let prom = self.prometheus.as_ref()?;
            let result = async {
                let body =
                    prom.metrics().map_err(|e| new_internal_error(500, e))?;
                HttpResponse::text(body).send(session).await?;
                Ok(true)
            }
            .await;
            return Some(result);
        }
        None
    }
    #[inline]
    async fn handle_standard_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        let Some(location) = &ctx.upstream.location_instance else {
            let header = session.req_header();
            let host = pingap_core::get_host(header).unwrap_or_default();
            let message = format!(
                "No matching location, host:{host} path:{}",
                header.uri.path()
            );
            // Nothing is configured for this host/path, which is the
            // client's problem (wrong Host, unknown route), not a server
            // fault: answer 404 rather than 500.
            return Err(pingap_core::new_internal_error(404, message));
        };

        debug!(
            target: LOG_TARGET,
            server = self.name,
            location = location.name(),
            "location is matched"
        );

        // Taken out so the rewrite can read and extend them without
        // borrowing `ctx`, then put back with any captures added.
        let mut variables = ctx
            .features
            .as_mut()
            .and_then(|features| features.variables.take());
        // The uri the client asked for, kept only when a rewrite is about to
        // change it: plugins that send the client somewhere relative to where
        // it is (the `oidc` callback path above all) must go by the browser's
        // address, not the upstream's.
        let original_uri = session.req_header().uri.clone();
        let rewritten =
            location.rewrite(session.req_header_mut(), &mut variables);
        if let Some(variables) = variables {
            ctx.extend_variables(variables);
        }
        if rewritten {
            ctx.features.get_or_insert_default().original_uri =
                Some(original_uri);
        }

        self.handle_request_plugin(PluginStep::Request, session, ctx)
            .await
    }
}

const MODULE_GRPC_WEB: &str = "grpc-web";

/// Largest single request-header field (name + value bytes) accepted from a
/// downstream client (L3-007). Mirrors nginx's default
/// `large_client_header_buffers` line size; an oversized field is answered
/// with `431 Request Header Fields Too Large` before any upstream work.
pub const MAX_SINGLE_REQUEST_HEADER_BYTES: usize = 8 * 1024;

/// Request methods forwarded to an upstream (L3-008). Anything else is
/// refused at the edge with `405 Method Not Allowed` instead of being
/// proxied verbatim. `PURGE` is a pingap cache-invalidation extension and
/// stays allowed; `CONNECT`/`TRACE` follow nginx's default of forwarding
/// the standard set.
const ALLOWED_REQUEST_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE",
    "CONNECT", "PURGE",
];

/// Paths served by the deployment itself (health checks, metrics) that stay
/// reachable without a `Host` header.
const HOST_OPTIONAL_PATH_PREFIXES: &[&str] =
    &["/healthz", "/ready", "/metrics"];

/// Validates the request head before routing (L3-007/L3-008/L3-009):
/// unknown methods → `405`, a single header field over
/// [`MAX_SINGLE_REQUEST_HEADER_BYTES`] → `431`. Returns the status and the
/// message for the caller to raise as a pingora error.
pub(crate) fn validate_request_head(
    header: &RequestHeader,
) -> Result<(), (u16, String)> {
    let method = header.method.as_str();
    if !ALLOWED_REQUEST_METHODS.contains(&method) {
        return Err((405, format!("method not allowed: {method}")));
    }
    for (name, value) in header.headers.iter() {
        // Byte length, not `to_str`: a non-UTF-8 header value used to skip
        // the check entirely and let an oversized field through.
        if name.as_str().len() + value.as_bytes().len()
            > MAX_SINGLE_REQUEST_HEADER_BYTES
        {
            return Err((
                431,
                format!("request header field too large: {}", name.as_str()),
            ));
        }
    }
    Ok(())
}

/// `true` when the request may proceed without a `Host` header: HTTP/1.0
/// (RFC 9112 §3.2 makes Host optional there) or an internal path the
/// deployment serves itself.
fn host_is_optional(header: &RequestHeader) -> bool {
    host_is_optional_parts(header.version, header.uri.path())
}

fn host_is_optional_parts(version: http::Version, path: &str) -> bool {
    if matches!(version, http::Version::HTTP_09 | http::Version::HTTP_10) {
        return true;
    }
    HOST_OPTIONAL_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

impl Server {
    /// Executes request plugins in the configured chain
    /// Returns true if a plugin handled the request completely
    #[inline]
    pub async fn handle_request_plugin(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(false), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(false);
        }

        let result = async {
            let mut request_done = false;
            for (name, plugin) in plugins.iter() {
                let now = Instant::now();
                let result = plugin.handle_request(step, session, ctx).await?;
                let elapsed = now.elapsed().as_millis() as u32;

                // extract repeated logging and timing logic
                let mut record_time = |msg: &str| {
                    debug!(
                        target: LOG_TARGET,
                        name = &**name,
                        elapsed,
                        step = step.to_string(),
                        "{msg}"
                    );
                    ctx.add_plugin_processing_time(name, elapsed);
                };

                match result {
                    RequestPluginResult::Skipped => {
                        continue;
                    },
                    RequestPluginResult::Respond(resp) => {
                        record_time("request plugin create new response");
                        // ignore status >= 900
                        if resp.status.as_u16() < 900 {
                            ctx.state.status = Some(resp.status);
                            resp.send(session).await?;
                        }
                        request_done = true;
                        break;
                    },
                    RequestPluginResult::Continue => {
                        record_time("request plugin run and continue request");
                    },
                }
            }
            Ok(request_done)
        }
        .await;
        ctx.plugins = Some(plugins);
        result
    }

    /// Run response plugins
    #[inline]
    pub async fn handle_response_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<()> {
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let result = async {
            for (name, plugin) in plugins.iter() {
                let now = Instant::now();
                if let ResponsePluginResult::Modified = plugin
                    .handle_response(session, ctx, upstream_response)
                    .await?
                {
                    let elapsed = now.elapsed().as_millis() as u32;
                    debug!(
                        target: LOG_TARGET,
                        name = &**name, elapsed, "response plugin modify headers"
                    );
                    ctx.add_plugin_processing_time(name, elapsed);
                };
            }
            Ok(())
        }
        .await;
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_upstream_response_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<()> {
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let result = {
            for (name, plugin) in plugins.iter() {
                let now = Instant::now();
                if let ResponsePluginResult::Modified = plugin
                    .handle_upstream_response(session, ctx, upstream_response)?
                {
                    let elapsed = now.elapsed().as_millis() as u32;
                    debug!(
                        target: LOG_TARGET,
                        name = &**name,
                        elapsed,
                        "upstream response plugin modify headers"
                    );
                    ctx.add_plugin_processing_time(name, elapsed);
                };
            }
            Ok(())
        };
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_upstream_response_body_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        // Same reasoning as handle_response_body_plugin: after the 101 these
        // bytes are the upgraded protocol, not a body to rewrite.
        if session.was_upgraded() {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let result = {
            for (name, plugin) in plugins.iter() {
                let now = Instant::now();
                match plugin.handle_upstream_response_body(
                    session,
                    ctx,
                    body,
                    end_of_stream,
                )? {
                    ResponseBodyPluginResult::PartialReplaced
                    | ResponseBodyPluginResult::FullyReplaced => {
                        let elapsed = now.elapsed().as_millis() as u32;
                        ctx.add_plugin_processing_time(name, elapsed);
                        debug!(
                            target: LOG_TARGET,
                            name = &**name, elapsed, "response body plugin modify body"
                        );
                    },
                    _ => {},
                }
            }
            Ok(())
        };
        ctx.plugins = Some(plugins);
        result
    }

    /// Runs the request-body plugins (downstream → upstream direction).
    ///
    /// A plugin returning `Some(response)` answers the request itself
    /// (e.g. a WAF block page decided once the staged body is complete):
    /// the client has not seen a single response byte yet, so the response
    /// is written here and the upstream exchange is aborted with an error
    /// — `fail_to_proxy` sees the response as already written and sends
    /// nothing more.
    #[inline]
    pub async fn handle_request_body_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            ctx.plugins = Some(plugins);
            return Ok(());
        }
        let mut result = Ok(());
        for (name, plugin) in plugins.iter() {
            let now = Instant::now();
            let Some(resp) = plugin.handle_request_body(
                session,
                ctx,
                body,
                end_of_stream,
            )?
            else {
                continue;
            };
            let elapsed = now.elapsed().as_millis() as u32;
            ctx.add_plugin_processing_time(name, elapsed);
            debug!(
                target: LOG_TARGET,
                name = &**name, elapsed,
                "request body plugin answered the request"
            );
            // ignore status >= 900, mirroring handle_request_plugin
            let status = resp.status.as_u16();
            if status < 900 {
                ctx.state.status = Some(resp.status);
                if let Err(e) = resp.send(session).await {
                    result = Err(e);
                    break;
                }
            }
            result = Err(new_internal_error(
                status,
                "request answered by a request-body plugin",
            ));
            break;
        }
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_response_body_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        // Once the upstream answered 101 the connection carries the upgraded
        // protocol, not an HTTP body, so a body-rewriting plugin would corrupt
        // it (#114, sub_filter breaking websockets).
        //
        // The test is `was_upgraded`, which is only true after the backend's
        // 101, never `is_upgrade_req`: pingora treats any HTTP/1.1 request
        // carrying an `Upgrade` header as an upgrade request without checking
        // its value, so keying off the request would let a client turn plugins
        // off with one header.
        if session.was_upgraded() {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }
        let result = {
            for (name, plugin) in plugins.iter() {
                let now = Instant::now();
                match plugin.handle_response_body(
                    session,
                    ctx,
                    body,
                    end_of_stream,
                )? {
                    ResponseBodyPluginResult::PartialReplaced
                    | ResponseBodyPluginResult::FullyReplaced => {
                        let elapsed = now.elapsed().as_millis() as u32;
                        ctx.add_plugin_processing_time(name, elapsed);
                        debug!(
                            target: LOG_TARGET,
                            name = &**name, elapsed, "response body plugin modify body"
                        );
                    },
                    _ => {},
                }
            }
            Ok(())
        };
        ctx.plugins = Some(plugins);
        result
    }

    /// Undoes the origin's gzip encoding for a response the proxy asked to be
    /// compressed on behalf of a client that cannot decode it.
    ///
    /// Runs before the `UpstreamResponse` plugins and long before every body
    /// hook, so a `sub_filter` in the chain classifies this response as
    /// plaintext: `Content-Encoding` is already gone when it looks.
    fn apply_upstream_gzip_fallback(
        &self,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) {
        if should_decode_gzip(ctx, upstream_response) {
            decode_headers(upstream_response);
            ctx.upstream_gzip_decoded = true;
            ctx.add_modify_body_handler(
                GZIP_DECODE_HANDLER,
                Box::new(GzipBodyDecoder::new()),
            );
            debug!(
                target: LOG_TARGET,
                "decoding the origin gzip body for a client without accept-encoding"
            );
            return;
        }
        // Worth a line only when the proxy asked for the encoding itself: from
        // then on the client has no way to read what the origin sent, and the
        // reason is in the encoding it chose.
        if ctx.upstream_accept_encoding_injected
            && !ctx.client_accepts_gzip
            && let Some(encoding) = upstream_response
                .headers
                .get(CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok())
        {
            debug!(
                target: LOG_TARGET,
                encoding, "origin encoding is left untouched"
            );
        }
    }

    /// Drives the gzip fallback body handler.
    ///
    /// Deliberately called before the body plugins: the plaintext a
    /// `sub_filter` is going to rewrite has to exist first, whichever step
    /// that plugin was configured for.
    fn handle_upstream_gzip_decode(
        &self,
        session: &Session,
        ctx: &mut Ctx,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        // After a 101 the connection carries the upgraded protocol, not an HTTP
        // body - the same guard `handle_response_body_plugin` applies.
        if !ctx.upstream_gzip_decoded || session.was_upgraded() {
            return Ok(());
        }
        if let Some(decoder) = ctx.get_modify_body_handler(GZIP_DECODE_HANDLER)
        {
            decoder.handle(session, body, end_of_stream)?;
        }
        Ok(())
    }
}

#[inline]
fn get_upstream_with_variables(
    upstream: &str,
    ctx: &Ctx,
    upstreams: &dyn UpstreamProvider,
) -> Option<Arc<Upstream>> {
    let key = upstream
        .strip_prefix('$')
        .and_then(|var_name| ctx.get_variable(var_name))
        .unwrap_or(upstream);
    upstreams.get(key)
}

/// Ctx key of the body handler that undoes the origin's gzip encoding.
const GZIP_DECODE_HANDLER: &str = "_upstream_gzip_decode_";

/// Largest plaintext a single response may be decoded into. A body that would
/// expand past it terminates the response instead of being decoded: a few
/// kilobytes of gzip can describe gigabytes, and the response is not worth a
/// memory lever (the same bound, and for the same reason, as the sub-filter's
/// buffer).
const MAX_GZIP_DECODE_BYTES: usize = 8 * 1024 * 1024;

/// Step the decompressor reads in, so a large plaintext is assembled from
/// bounded pieces instead of one oversized allocation.
const GZIP_DECODE_CHUNK: usize = 64 * 1024;

/// The identity stamp every response carries unless a policy says otherwise.
pub const DEFAULT_SERVER_HEADER: &str = "pingwaf";

/// Runtime source of the deployment-wide Server header policy.
///
/// The value is a listener-level setting, but the WAF control plane can change
/// it at any time. A provider registered here is consulted per response, so a
/// change applies on the next request instead of waiting for a data-plane
/// restart; a static per-listener value stays as the fallback for the plain
/// pingap mode, where the setting comes from the configuration file.
type ServerHeaderProvider =
    Arc<dyn Fn() -> Option<Option<String>> + Send + Sync>;

static SERVER_HEADER_PROVIDER: OnceLock<ServerHeaderProvider> = OnceLock::new();

/// Installs the runtime policy source. Idempotent: the first registration
/// wins, which keeps a reload from swapping the source under a request.
pub fn set_server_header_provider(provider: ServerHeaderProvider) {
    let _ = SERVER_HEADER_PROVIDER.set(provider);
}

/// Applies the effective Server response header policy.
///
/// `static_value` is the listener's configured value (the plain pingap path);
/// a registered provider takes precedence and is evaluated per response.
fn apply_server_header(
    headers: &mut ResponseHeader,
    static_value: &Option<Option<String>>,
) {
    // A provider that answers is authoritative (the WAF data plane); without
    // one the listener's configured value applies (plain pingap mode). The
    // clone only happens when the provider has no opinion.
    let policy = SERVER_HEADER_PROVIDER
        .get()
        .and_then(|provider| provider())
        .or_else(|| static_value.clone());
    apply_server_header_policy(headers, &policy);
}

/// The policy itself, split out so it can be tested without the process-wide
/// provider.
fn apply_server_header_policy(
    headers: &mut ResponseHeader,
    policy: &Option<Option<String>>,
) {
    match policy {
        None => {
            if headers
                .insert_header("server", DEFAULT_SERVER_HEADER)
                .is_err()
            {
                headers.remove_header("server");
            }
        },
        Some(Some(value)) => {
            if headers.insert_header("server", value.as_str()).is_err() {
                headers.remove_header("server");
            }
        },
        Some(None) => {
            headers.remove_header("server");
        },
    }
}
/// Parses `[basic] upstream_accept_encoding` into the value to inject.
///
/// Unset and `gzip` both mean "inject `Accept-Encoding: gzip`" - the default -
/// and the empty string switches the injection off. Validation rejects every
/// other value; a config that never went through it still must not inject an
/// encoding the proxy cannot undo, so an unknown value disables the feature
/// rather than reaching an origin.
fn parse_upstream_accept_encoding(value: Option<&str>) -> Option<&'static str> {
    match value {
        None => Some("gzip"),
        Some("") => None,
        Some(value) if value.eq_ignore_ascii_case("gzip") => Some("gzip"),
        Some(value) => {
            warn!(
                target: LOG_TARGET,
                value,
                "unsupported upstream accept encoding, no encoding is injected"
            );
            None
        },
    }
}

/// Whether the client's `Accept-Encoding` (when it sent one) allows gzip.
///
/// `q=0` excludes the token and every other weight accepts it. `*` is not read
/// as gzip: it would allow it, but a client that took `*` also accepts the
/// plaintext, so the conservative reading never costs anything but a decode.
fn accepts_gzip(value: Option<&http::HeaderValue>) -> bool {
    let Some(raw) = value.and_then(|value| value.to_str().ok()) else {
        return false;
    };
    raw.split(',').any(|part| {
        let mut segments = part.split(';');
        let name = segments.next().unwrap_or_default().trim();
        if !(name.eq_ignore_ascii_case("gzip")
            || name.eq_ignore_ascii_case("x-gzip"))
        {
            return false;
        }
        !segments.any(|segment| {
            let segment = segment.trim();
            segment
                .get(..2)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("q="))
                && segment[2..].trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
        })
    })
}

/// Whether the proxy should add `Accept-Encoding: gzip` to the request it
/// sends upstream: the client named no encoding at all (missing header or an
/// empty one) and the message is one that can carry an encoded body.
///
/// A client that named any encoding, `identity` included, is taken at its
/// word. `HEAD` has no body to encode, a `Range` request asks for a slice of
/// the origin's bytes (a byte range of a gzip stream is useless to a client
/// that cannot decode it), and `Upgrade` / `CONNECT` turn the exchange into
/// another protocol or a tunnel, where a body encoding has no meaning - the
/// WebSocket key covers the HTTP/2 handshake, which carries no `Upgrade`.
fn should_inject_accept_encoding(
    method: &http::Method,
    headers: &http::HeaderMap,
) -> bool {
    if method == http::Method::HEAD || method == http::Method::CONNECT {
        return false;
    }
    if headers.contains_key(http::header::RANGE)
        || headers.contains_key(http::header::UPGRADE)
        || headers.contains_key(http::header::SEC_WEBSOCKET_KEY)
    {
        return false;
    }
    match headers
        .get(ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
    {
        // Absent, or present but empty: the client said nothing.
        None => true,
        Some(value) => value.trim().is_empty(),
    }
}

/// Whether `headers` claim a body encoding of plain gzip (or its historical
/// `x-gzip` alias).
fn is_gzip(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .is_some_and(|value| {
            value.eq_ignore_ascii_case("gzip")
                || value.eq_ignore_ascii_case("x-gzip")
        })
}

/// Whether a declared length already rules the body out for decoding.
fn exceeds_decode_cap(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|size| size > MAX_GZIP_DECODE_BYTES)
}

/// Whether this response is one the proxy owes the client in plaintext: the
/// origin compressed it because the proxy asked, the client cannot decode it,
/// and the encoding is one the proxy can undo.
fn should_decode_gzip(ctx: &Ctx, header: &ResponseHeader) -> bool {
    if !ctx.upstream_accept_encoding_injected || ctx.client_accepts_gzip {
        return false;
    }
    // 1xx and 204/304 carry no body, and a 206 is a slice of the origin's
    // representation whose framing the proxy must not touch.
    let status = header.status;
    if status.is_informational() || matches!(status.as_u16(), 204 | 304 | 206) {
        return false;
    }
    is_gzip(&header.headers) && !exceeds_decode_cap(&header.headers)
}

/// Rewrites the response headers so they describe the plaintext the proxy is
/// about to emit instead of the gzip body the origin sent.
fn decode_headers(header: &mut ResponseHeader) {
    // The body is plaintext from here on, and its length is only known once
    // the decode finishes.
    header.remove_header(&CONTENT_ENCODING);
    header.remove_header(&CONTENT_LENGTH);
    // Digests of the compressed body can no longer be correct, and an entity
    // tag describing it is not a strong validator for the plaintext: weaken it
    // (`W/`) instead of dropping it so conditional requests keep working.
    header.remove_header("Content-MD5");
    header.remove_header("Digest");
    if let Some(etag) = header
        .headers
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        && !etag.starts_with("W/")
        && let Ok(value) = http::HeaderValue::from_str(&format!("W/{etag}"))
    {
        let _ = header.insert_header(ETAG, value);
    }
    // Which body a cache may reuse now depends on what the client can decode.
    match header
        .headers
        .get(VARY)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
    {
        None => {
            let _ = header.insert_header(
                VARY,
                http::HeaderValue::from_static("Accept-Encoding"),
            );
        },
        Some(vary) => {
            let has = vary.split(',').any(|part| {
                part.trim().eq_ignore_ascii_case("accept-encoding")
            });
            if !has
                && let Ok(value) = http::HeaderValue::from_str(&format!(
                    "{vary}, Accept-Encoding"
                ))
            {
                let _ = header.insert_header(VARY, value);
            }
        },
    }
    // Length unknown: chunk the body rather than fall back to closing the
    // connection to mark its end.
    let _ = header.insert_header(
        TRANSFER_ENCODING,
        HTTP_HEADER_TRANSFER_CHUNKED.1.clone(),
    );
}

/// Body handler that turns an origin's gzip response back into the plaintext
/// the client can read, for a request the proxy itself asked to be compressed.
///
/// The whole compressed body is buffered in memory (bounded by
/// [`MAX_GZIP_DECODE_BYTES`]) until the stream ends, so a response on this
/// path reaches the client no sooner than the upstream finishes sending it —
/// this is the price of a diagnosable failure mode, since flate2's default
/// feature set offers no streaming decoder.
///
/// A decode failure or a body crossing the cap terminates the response with
/// an error: the compressed bytes are never pushed onto the wire as a body
/// whose headers no longer say `Content-Encoding: gzip` — a client would
/// render the gzip framing as garbage plaintext.
struct GzipBodyDecoder {
    /// Compressed bytes received so far.
    buffer: BytesMut,
}

impl GzipBodyDecoder {
    fn new() -> Self {
        Self {
            buffer: BytesMut::new(),
        }
    }

    /// Decodes `raw` into plaintext, or `None` when the stream cannot be
    /// decoded or would expand past [`MAX_GZIP_DECODE_BYTES`].
    fn decode(raw: &[u8]) -> Option<Bytes> {
        let mut decoder = GzDecoder::new(raw);
        let mut plaintext = Vec::new();
        let mut chunk = [0u8; GZIP_DECODE_CHUNK];
        loop {
            match decoder.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => {
                    if plaintext.len() + size > MAX_GZIP_DECODE_BYTES {
                        return None;
                    }
                    plaintext.extend_from_slice(&chunk[..size]);
                },
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        Some(Bytes::from(plaintext))
    }
}

impl ModifyResponseBody for GzipBodyDecoder {
    fn handle(
        &mut self,
        _session: &Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if let Some(data) = body.take() {
            self.buffer.extend_from_slice(&data);
        }
        if !end_of_stream {
            // A chunked response declares no length, so the cap is enforced as
            // the chunks arrive: rather than forwarding half a compressed
            // stream to a client expecting plaintext, the response is
            // terminated here.
            if self.buffer.len() > MAX_GZIP_DECODE_BYTES {
                let size = self.buffer.len();
                warn!(
                    target: LOG_TARGET,
                    size,
                    "origin gzip body exceeded the decode cap; terminating the response"
                );
                return Err(pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    "upstream gzip body exceeded the decode cap",
                ));
            }
            return Ok(());
        }
        let raw = self.buffer.split().freeze();
        match Self::decode(&raw) {
            Some(plaintext) => {
                *body = Some(plaintext);
                Ok(())
            },
            None => {
                warn!(
                    target: LOG_TARGET,
                    size = raw.len(),
                    "failed to decode the origin gzip body; terminating the response"
                );
                Err(pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    "upstream gzip decode failed",
                ))
            },
        }
    }

    fn name(&self) -> &str {
        GZIP_DECODE_HANDLER
    }
}

#[async_trait]
impl ProxyHttp for Server {
    type CTX = Ctx;
    fn new_ctx(&self) -> Self::CTX {
        debug!(target: LOG_TARGET, "new ctx");
        Ctx::new()
    }
    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        debug!(target: LOG_TARGET, "--> init downstream modules");
        defer!(debug!(target: LOG_TARGET, "<-- init downstream modules"););
        // Add disabled downstream compression module by default
        modules.add_module(ResponseCompressionBuilder::enable(0));

        self.modules.iter().flatten().for_each(|item| {
            if item == MODULE_GRPC_WEB {
                modules.add_module(Box::new(GrpcWeb));
            }
        });
    }
    /// Handles early request processing before main request handling.
    /// Key responsibilities:
    /// - Sets up connection tracking and metrics
    /// - Records timing information
    /// - Initializes OpenTelemetry tracing
    /// - Matches request to location configuration
    /// - Validates request parameters
    /// - Initializes compression and gRPC modules if needed
    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> early request filter");
        defer!(debug!(target: LOG_TARGET, "<-- early request filter"););

        self.initialize_context(session, ctx);
        // HTTP/2 clients may split one cookie jar across several `Cookie`
        // fields (RFC 9113 §8.2.3). Normalize it once at ingress so WAF
        // rules, cache keys, logs and the upstream request all see the same
        // complete jar instead of only the first or last field.
        pingap_core::merge_cookie_headers(session.req_header_mut());
        // Counted before any routing, so the totals cover requests that
        // match no location, the admin endpoints, ACME challenges and the
        // metrics endpoint itself.
        #[cfg(feature = "tracing")]
        if let Some(prom) = &self.prometheus {
            prom.on_request_start();
        }
        if self.h1_pipelining {
            // Opt this HTTP/1.1 connection into sequential pipelining
            // (RFC 9112 §9.3.2). pingora keeps the flag across keep-alive
            // reuses and ignores it on HTTP/2.
            session.as_downstream_mut().set_pipelining_enabled(true);
        }
        #[cfg(feature = "tracing")]
        if self.enabled_otel {
            initialize_telemetry(&self.name, session, ctx);
        }
        // ACME http-01 challenges are answered before the location lookup,
        // so the plugin chain (EarlyRequest plugins such as WAF / IP
        // blacklist / CC) never sees a CA validation request: a 403 or a
        // challenge page here would make the certificate unissuable. The
        // response goes out inside `handle_acme_challenge`; the
        // `response_written` guard at the top of `request_filter` then
        // short-circuits the rest of the pipeline.
        if self.lets_encrypt_enabled
            && let Some(result) = self.handle_acme_challenge(session, ctx).await
        {
            result?;
            return Ok(());
        }
        self.find_and_apply_location(session, ctx).await?;

        Ok(())
    }
    /// Main request processing filter.
    /// Handles:
    /// - Admin interface requests
    /// - Let's Encrypt certificate challenges
    /// - Location-specific processing
    /// - URL rewriting
    /// - Plugin execution
    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> request filter");
        defer!(debug!(target: LOG_TARGET, "<-- request filter"););
        // Method attribution (see pingwaf-profiler): four relaxed adds on
        // drop, no hash, no lock. The module row (`proxy`) is booked by the
        // same timer, so one instrumentation point covers both tables.
        let _profile = pingwaf_profiler::timed_method(
            pingwaf_profiler::Method::ProxyRequestFilter,
        );
        // pingora cannot stop after early_request_filter, so a plugin that
        // answered at the EarlyRequest step arrives here with its response
        // already on the wire. Nothing else writes one before this point,
        // and proxying on top of it would have pingora drop the second
        // header with a warning and append the upstream body to the
        // plugin's page.
        if session.response_written().is_some() {
            return Ok(true);
        }
        // try to handle special requests in order
        // admin route
        if let Some(result) = self.handle_admin_request(session, ctx).await {
            return result;
        }
        // acme http challengt
        if let Some(result) = self.handle_acme_challenge(session, ctx).await {
            return result;
        }
        // prometheus metrics pull request
        #[cfg(feature = "tracing")]
        if let Some(result) = self.handle_metrics_request(session, ctx).await {
            return result;
        }

        self.handle_standard_request(session, ctx).await
    }

    /// Filters requests before sending to upstream.
    /// Allows modifying request before proxying.
    async fn proxy_upstream_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> proxy upstream filter");
        defer!(debug!(target: LOG_TARGET, "<-- proxy upstream filter"););
        let done = self
            .handle_request_plugin(PluginStep::ProxyUpstream, session, ctx)
            .await?;

        Ok(!done)
    }

    /// Selects and configures the upstream peer to proxy to.
    /// Handles upstream connection pooling and health checking.
    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<Box<HttpPeer>> {
        debug!(target: LOG_TARGET, "--> upstream peer");
        defer!(debug!(target: LOG_TARGET, "<-- upstream peer"););

        let no_available_upstream = |ctx: &Ctx| {
            new_internal_error(
                503,
                format!("No available upstream for {}", ctx.upstream.location),
            )
        };
        let location = ctx.upstream.location_instance.clone();
        let upstream = location.as_ref().and_then(|location| {
            let name = if ctx.upstream.name.is_empty() {
                location.upstream()
            } else {
                // override upstream by other plugin
                &ctx.upstream.name
            };
            get_upstream_with_variables(
                name,
                ctx,
                self.upstream_provider.as_ref(),
            )
        });
        let Some(upstream) = upstream else {
            return Err(no_available_upstream(ctx));
        };
        ctx.upstream.upstream_instance = Some(upstream.clone());
        ctx.upstream.connected_count = upstream.connected();
        ctx.upstream.name = upstream.name.clone();
        #[cfg(feature = "tracing")]
        if let Some(features) = &ctx.features
            && let Some(tracer) = &features.otel_tracer
        {
            let name = format!("upstream.{}", upstream.name);
            let mut span = tracer.new_upstream_span(&name);
            span.set_attribute(KeyValue::new(
                "upstream.connected",
                ctx.upstream.connected_count.unwrap_or_default() as i64,
            ));
            let features = ctx.features.get_or_insert_default();
            features.upstream_span = Some(span);
        }
        // Count processing only on the first attempt: pingora re-calls
        // `upstream_peer` on every retry, and `logging` runs once.
        //
        // The guard is the counter itself rather than `retries`, because
        // `retries` only counts the connection-stage retries this file
        // initiates in `fail_to_connect`. pingora's `error_while_proxy`
        // retries a reused connection on its own and re-enters here without
        // ever passing through that callback, so `retries` stayed `0` and the
        // second attempt counted as a first one — `processing` crept up by
        // one per such retry, and the least-connections inflight counter was
        // held twice while being released once, tilting the balance further
        // with every occurrence.
        let first_attempt = !ctx.upstream.processing_counted;
        // The matched location's domain set, for the `$host` SNI membership
        // warning: only this layer holds the compiled site. A request that
        // matched no location keeps the historic no-warning behaviour.
        let site_hosts = location
            .as_ref()
            .map(|location| location.site_hosts())
            .unwrap_or_default();
        // Async: a transparent upstream resolves the request's host here.
        let Some(peer) = upstream
            .new_http_peer(
                session,
                &mut ctx.conn.client_ip,
                first_attempt,
                site_hosts,
            )
            .await
        else {
            return Err(no_available_upstream(ctx));
        };
        ctx.upstream.address = peer.address().to_string();
        if first_attempt {
            // Pairing markers for logging(): the processing increment and
            // the least-connections inflight acquire both happen inside
            // new_http_peer exactly on the first successful attempt.
            ctx.upstream.processing_counted = true;
            ctx.upstream.inflight_address = Some(ctx.upstream.address.clone());
        }
        // start connect to upstream
        ctx.timing.upstream_connect =
            Some(get_start_time(&ctx.timing.created_at));

        Ok(Box::new(peer))
    }
    /// Runs after `logging` when the downstream HTTP/1 connection stays open
    /// for another request. Whatever this returns reaches that request's
    /// `on_connection_reuse`, and returning `None` skips the hook entirely,
    /// so a marker goes back even though nothing needs carrying over: the
    /// next request has to learn that its connection is a reused one.
    fn persist_connection_context(
        &self,
        _session: &Session,
        _ctx: &Self::CTX,
    ) -> Option<Box<dyn Any + Send + Sync>> {
        Some(Box::new(KeepaliveReuse))
    }

    /// The exact HTTP/1 keepalive signal. It replaces the "connection older
    /// than 100 ms" guess for this protocol, which flagged the first request
    /// on a fresh connection whenever the handshake or the client took longer
    /// than that; `initialize_context` leaves the flag alone for HTTP/1.
    fn on_connection_reuse(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
        _prev_ctx: Box<dyn Any + Send + Sync>,
    ) {
        ctx.conn.reused = true;
    }

    /// Called when connection is established to upstream.
    /// Records timing metrics and TLS details.
    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> connected to upstream");
        defer!(debug!(target: LOG_TARGET, "<-- connected to upstream"););
        ctx.timing.upstream_connect =
            get_latency(&ctx.timing.created_at, &ctx.timing.upstream_connect);
        if let Some(digest) = digest {
            ctx.update_upstream_timing_from_digest(digest, reused);
        }
        ctx.upstream.reused = reused;

        // upstream start processing
        ctx.timing.upstream_processing =
            Some(get_start_time(&ctx.timing.created_at));

        Ok(())
    }
    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
        // Connection attempts can be retried safely, but do not multiply
        // non-idempotent methods across the default retry budget.
        let method = session.req_header().method.as_str();
        if !matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE") {
            return e;
        }
        // The peer is the one `upstream_peer` just returned, whose address
        // it recorded on the context; no need to format it again.
        if let Some(upstream_instance) = &ctx.upstream.upstream_instance {
            upstream_instance.on_transport_failure(&ctx.upstream.address);
        }
        let max_retries = ctx.upstream.max_retries.unwrap_or(3);
        if ctx.upstream.retries >= max_retries {
            return e;
        }
        if let Some(max_retry_window) = ctx.upstream.max_retry_window
            && ctx.timing.created_at.elapsed() > max_retry_window
        {
            return e;
        }
        ctx.upstream.retries += 1;
        e.set_retry(true);
        e
    }
    /// Filters upstream request before sending.
    /// Adds proxy headers and performs any request modifications.
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> upstream request filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream request filter"););
        set_append_proxy_headers(session, ctx, upstream_response);
        // Defensive repeat: custom proxy headers or a plugin may have added
        // another `Cookie` field after ingress normalization.
        pingap_core::merge_cookie_headers(upstream_response);
        // Record what the client asked for *before* touching the header: the
        // response path needs both facts (was the encoding the proxy's own
        // request, and can the client decode it) to know whether it owes the
        // client a plaintext body.
        let client = session.req_header();
        ctx.client_accepts_gzip =
            accepts_gzip(client.headers.get(ACCEPT_ENCODING));
        if let Some(encoding) = self.upstream_accept_encoding
            && should_inject_accept_encoding(&client.method, &client.headers)
        {
            // Injected on the copy of the request that goes upstream, never on
            // the session's own header: the access log, the cache key and the
            // plugins keep seeing the client's request.
            let _ = upstream_response.insert_header(ACCEPT_ENCODING, encoding);
            ctx.upstream_accept_encoding_injected = true;
            debug!(
                target: LOG_TARGET,
                encoding, "inject accept-encoding for upstream"
            );
        }
        // Route-level path rewriting (`strip_prefix` / `rewrite_path`). This
        // runs on the copy of the request header pingora sends upstream —
        // `proxy_1to1` / `proxy_to_h2_upstream` re-clone it for every attempt —
        // and not on the session's, which is what makes it safe to apply here:
        // the WAF plugin, the access log and the cache key keep the path the
        // client asked for, and a retry rewrites a fresh copy instead of
        // stripping an already stripped path. Doing it in `upstream_peer`
        // would strip twice on the retries that re-enter it.
        if let Some(location) = &ctx.upstream.location_instance {
            location.rewrite_upstream_path(upstream_response);
        }
        Ok(())
    }
    /// Filters request body chunks before sending upstream.
    /// Tracks payload size and enforces size limits.
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> request body filter");
        defer!(debug!(target: LOG_TARGET, "<-- request body filter"););
        if let Some(buf) = body {
            ctx.state.payload_size += buf.len();
            if let Some(location) = &ctx.upstream.location_instance {
                let size = location.client_body_size_limit();
                if size > 0 && ctx.state.payload_size > size {
                    return Err(new_internal_error(
                        413,
                        format!("Request Entity Too Large, max:{size}"),
                    ));
                }
            }
        }
        // Plugins run after the size accounting above so the 413 limit
        // always sees the bytes the client actually sent, even when a
        // plugin withholds the chunk from the upstream (WAF body staging).
        self.handle_request_body_plugin(session, ctx, body, end_of_stream)
            .await?;
        Ok(())
    }
    /// Generates cache keys for request caching.
    /// Combines:
    /// - Cache namespace
    /// - Request method
    /// - URL path and query
    /// - Optional custom prefix
    fn cache_key_callback(
        &self,
        session: &Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<CacheKey> {
        debug!(target: LOG_TARGET, "--> cache key callback");
        defer!(debug!(target: LOG_TARGET, "<-- cache key callback"););
        let host = get_host(session.req_header()).unwrap_or_default();
        let key = get_cache_key(
            ctx,
            session.req_header().method.as_ref(),
            &session.req_header().uri,
            &host,
        );
        debug!(
            target: LOG_TARGET,
            primary = key.primary_key_str(),
            // The namespace: it rides in user_tag now that CacheKey has no
            // namespace field of its own.
            user_tag = key.user_tag(),
            "cache key callback"
        );
        Ok(key)
    }

    /// Determines if and how responses should be cached.
    /// Checks:
    /// - Cache-Control headers
    /// - TTL settings
    /// - Cache privacy settings
    /// - Custom cache control directives
    fn response_cache_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<RespCacheable> {
        debug!(target: LOG_TARGET, "--> response cache filter");
        defer!(debug!(target: LOG_TARGET, "<-- response cache filter"););

        // RFC 9111 §4.1: `Vary: *` never matches a later request, so the
        // response cannot be reused; pingora does not check this itself.
        if has_vary_star(&resp.headers) {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "vary *",
            )));
        }

        // `vary_headers` is an allow list — the request headers this cache is
        // willing to build variants for, a way to stop `Vary: User-Agent`
        // from shattering the cache. When the origin varies on something
        // outside it, the dimension cannot simply be dropped: the surviving
        // key would be shared by requests that differ in exactly the way the
        // origin said they might, which is how a `Vary: Cookie` page for one
        // visitor reaches the next. No key can be built for such a response,
        // so it is not cached.
        if let Some(allowed) =
            ctx.cache.as_ref().and_then(|c| c.vary_headers.as_deref())
            && vary_header_names(&resp.headers)
                .any(|name| !allowed.iter().any(|a| a == &name))
        {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "vary not allowed",
            )));
        }

        let (check_cache_control, max_ttl) = ctx.cache.as_ref().map_or(
            (false, None), // ctx.cache is None
            |c| (c.check_cache_control, c.max_ttl),
        );

        let mut cc = CacheControl::from_resp_headers(resp);
        let has_expires = crate::cache::has_expires_header(resp);

        // A cached `Set-Cookie` is one visitor's session handed to every
        // visitor who hits the entry afterwards: session fixation first,
        // then authenticated-content disclosure. pingora never strips it —
        // `strip_private_headers` removes only the field names a `private="…"`
        // / `no-cache="…"` directive lists explicitly, and `Set-Cookie` is in
        // no such list — so the decision has to be made here, before
        // `resp_cacheable` stores the response.
        //
        // This runs ahead of the `Cache-Control` branches below on purpose:
        // the `max_ttl` fallback floor would otherwise cache a
        // cookie-bearing response that carried no `Cache-Control` at all,
        // which is the same leak with one less header.
        if resp.headers.contains_key(http::header::SET_COOKIE)
            && !set_cookie_is_shareable(cc.as_ref())
        {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "set-cookie",
            )));
        }

        // Whether the *request* carried `Authorization`. pingora's
        // `resp_cacheable` refuses to store such a response unless the origin
        // opted in, but the flag has to come from the real request header —
        // this call site used to pass a hard-coded `false`, which let a
        // personalised response to an authenticated request be stored under
        // the anonymous key and served to everyone else.
        let authorization_present = session
            .req_header()
            .headers
            .contains_key(http::header::AUTHORIZATION);

        // RFC 9111 §3.5, decided here rather than left to pingora alone: the
        // `Cache-Control` branches below may *add* an `s-maxage`, and an
        // added `s-maxage` reads exactly like the origin opting in. The test
        // is therefore run against the origin's directives as parsed, before
        // any floor is applied.
        if authorization_present
            && !origin_allows_authorized_caching(cc.as_ref())
        {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "authorization",
            )));
        }

        if let Some(c) = &mut cc {
            // delegate all complex validation and modification logic to the helper function
            if let Err(reason) =
                crate::cache::process_cache_control(c, max_ttl, has_expires)
            {
                return Ok(RespCacheable::Uncacheable(reason));
            }
        } else if check_cache_control {
            // if Cache-Control header is required but it doesn't exist or parsing fails
            return Ok(RespCacheable::Uncacheable(
                NoCacheReason::OriginNotCache,
            ));
        } else if !has_expires && let Some(d) = max_ttl {
            // A request carrying a cookie usually gets a personalised
            // response. With no origin freshness information there is no
            // basis for sharing it, and the `max_ttl` floor would otherwise
            // cache it for every later visitor of the same URL.
            if session
                .req_header()
                .headers
                .contains_key(http::header::COOKIE)
            {
                return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                    "cookie-without-freshness",
                )));
            }
            // No Cache-Control and no Expires: floor the freshness with the
            // configured ceiling rather than pingora's 1-second default.
            let cc = crate::cache::floor_cache_control(d);
            return Ok(resp_cacheable(
                Some(&cc),
                resp.clone(),
                authorization_present,
                &META_DEFAULTS,
            ));
        }

        Ok(resp_cacheable(
            cc.as_ref(),
            resp.clone(),
            authorization_present,
            &META_DEFAULTS,
        ))
    }

    /// Turns the origin's `Vary` header into pingora's variance key, so each
    /// combination of the named request headers gets its own cache slot.
    /// pingora calls this both when filling the cache and on every lookup.
    fn cache_vary_filter(
        &self,
        meta: &CacheMeta,
        ctx: &mut Self::CTX,
        req: &RequestHeader,
    ) -> Option<HashBinary> {
        let allowed = ctx
            .cache
            .as_ref()
            .and_then(|cache| cache.vary_headers.as_deref())
            .map(Vec::as_slice);
        cache_variance(meta.headers(), req, allowed)
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> response filter");
        defer!(debug!(target: LOG_TARGET, "<-- response filter"););
        if session.cache.enabled() {
            crate::cache::handle_cache_headers(session, upstream_response, ctx);
        }

        // call response plugin
        self.handle_response_plugin(session, ctx, upstream_response)
            .await?;

        // Apply after response plugins so neither the origin nor a plugin can
        // override the listener's configured identity policy.
        apply_server_header(upstream_response, &self.server_header);

        // add server-timing response header. Plugins (the WAF) may have
        // stamped their own timings already: append instead of replacing, so
        // enabling this switch cannot erase `waf;dur` / `cache;desc`.
        if self.enable_server_timing {
            let generated = ctx.generate_server_timing();
            let merged = match upstream_response
                .headers
                .get("server-timing")
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty())
            {
                Some(existing) => format!("{generated}, {existing}"),
                None => generated,
            };
            let _ = upstream_response.insert_header("server-timing", merged);
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        debug!(target: LOG_TARGET, "--> upstream response filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream response filter"););
        // Ahead of the plugins: whatever they do with the response, the gzip
        // fallback decides first whether this body reaches the client encoded.
        // The connection hook stores a negative start offset. Finish it
        // before plugins sample origin health. Interim 1xx responses must
        // not consume the timer intended for the final response.
        if !upstream_response.status.is_informational()
            || upstream_response.status == StatusCode::SWITCHING_PROTOCOLS
        {
            ctx.timing.upstream_processing = get_latency(
                &ctx.timing.created_at,
                &ctx.timing.upstream_processing,
            )
            .map(|elapsed| elapsed.max(0));
        }
        self.apply_upstream_gzip_fallback(ctx, upstream_response);
        self.handle_upstream_response_plugin(session, ctx, upstream_response)?;
        #[cfg(feature = "tracing")]
        inject_telemetry_headers(ctx, upstream_response);
        ctx.upstream.status = Some(upstream_response.status);

        if ctx.state.status.is_none() {
            ctx.state.status = Some(upstream_response.status);
            // start to get upstream response data
            ctx.timing.upstream_response =
                Some(get_start_time(&ctx.timing.created_at));
        }

        if let Some(id) = &ctx.state.request_id {
            let _ = upstream_response
                .insert_header(&HTTP_HEADER_NAME_X_REQUEST_ID, id);
        }

        if let Some(upstream_instance) = &ctx.upstream.upstream_instance {
            upstream_instance
                .on_response(&ctx.upstream.address, upstream_response.status);
        }

        Ok(())
    }

    /// Filters upstream response body chunks.
    /// Records timing metrics and finalizes spans.
    fn upstream_response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Option<std::time::Duration>> {
        debug!(target: LOG_TARGET, "--> upstream response body filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream response body filter"););

        // Ahead of the plugins: they have to see the plaintext this produces.
        self.handle_upstream_gzip_decode(session, ctx, body, end_of_stream)?;

        self.handle_upstream_response_body_plugin(
            session,
            ctx,
            body,
            end_of_stream,
        )?;

        if end_of_stream {
            ctx.timing.upstream_response = get_latency(
                &ctx.timing.created_at,
                &ctx.timing.upstream_response,
            );

            #[cfg(feature = "tracing")]
            set_otel_upstream_attrs(ctx);
            // self.finalize_upstream_session(ctx);
        }
        Ok(None)
    }

    /// Final filter for response body before sending to client.
    /// Handles response body modifications and compression.
    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Option<std::time::Duration>>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> response body filter");
        defer!(debug!(target: LOG_TARGET, "<-- response body filter"););
        self.handle_response_body_plugin(session, ctx, body, end_of_stream)?;
        Ok(None)
    }

    /// Handles proxy failures and generates appropriate error responses.
    /// Error handling for:
    /// - Upstream failures (502)
    /// - Downstream read timeouts (408)
    /// - Malformed request headers (400)
    /// - A client that went away (499, nothing is written)
    /// Generates error pages using configured template
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &pingora::Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> fail to proxy");
        defer!(debug!(target: LOG_TARGET, "<-- fail to proxy"););
        let server_session = session.as_mut();

        let (code, client_gone) = classify_proxy_error(e);
        let error_type = e.etype().as_str();
        // A final response header is already out (pingora counts a 101 as
        // final too): the status the client saw stays on record, and no
        // page goes after it, the rule of pingora's own
        // `write_error_response`. Writing anyway would have the header
        // dropped with a warning and the page appended to the body.
        let response_started =
            server_session.response_written().is_some_and(|resp| {
                !resp.status.is_informational() || resp.status == 101
            });
        if !response_started {
            ctx.state.status = Some(
                StatusCode::from_u16(code)
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            );
        }

        let req_header = server_session.req_header();
        let user_agent = req_header
            .headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        let method = req_header.method.as_str();
        let host = pingap_core::get_host(req_header).unwrap_or_default();
        let path = req_header.uri.path();
        // The one line per failure; pingora's own is suppressed, see
        // `suppress_error_log`.
        if client_gone {
            // Nothing to fix on this side, and nobody left to answer.
            info!(
                target: LOG_TARGET,
                error = %e,
                remote_addr = ctx.conn.remote_addr,
                client_ip = ctx.conn.client_ip,
                user_agent,
                error_type,
                method,
                host,
                path,
                status = code,
                "client gone, no response sent"
            );
        } else {
            // The one ERROR line per failure (R-05): the full error chain and
            // the request_id land together here, so the error-page render
            // below does not log a second duplicate.
            error!(
                target: LOG_TARGET,
                error = %e,
                request_id = ctx.state.request_id.as_deref().unwrap_or(""),
                remote_addr = ctx.conn.remote_addr,
                client_ip = ctx.conn.client_ip,
                user_agent,
                error_type,
                method,
                host,
                path,
                status = code,
                response_started,
                "fail to proxy"
            );
        }
        if client_gone || response_started {
            return FailToProxy {
                error_code: code,
                can_reuse_downstream: false,
            };
        }

        let mut resp = error_response_header(code);
        // The edge generated this error itself (upstream unreachable, …) —
        // stamp it like every other edge response.
        let _ = resp.insert_header("server", "pingwaf");
        // Never echo the internal error chain (`e.to_string()`) to clients:
        // it can leak plugin names, upstream addresses, and cause chains.
        // The full error (with request_id) is already logged once above in
        // the single "fail to proxy" line (R-05); only the fixed,
        // error-type-specific page renders here.
        // The shared error page is used for 4xx and 5xx alike (404, 408, 413,
        // 429, 5xx), so it renders the status code it is answering with.
        let status = code.to_string();
        let content = self.error_template.render(
            pingap_util::get_pkg_version(),
            public_error_message(error_type),
            error_type,
            ctx.state.request_id.as_deref().unwrap_or(""),
            &status,
        );
        let buf = Bytes::from(content);
        let content_type = if self.error_template.is_json() {
            "application/json; charset=utf-8"
        } else {
            "text/html; charset=utf-8"
        };
        let _ = resp.insert_header(http::header::CONTENT_TYPE, content_type);
        // Whitelisted type only: `ErrorType::Custom*` names are arbitrary
        // static strings and may name internal plugin/implementation
        // details, so they never reach the client header (R-07).
        let _ = resp.insert_header("X-Pingap-EType", public_etype(e.etype()));
        let _ = resp
            .insert_header(http::header::CONTENT_LENGTH, buf.len().to_string());

        // Closed on purpose. With internally generated errors (and some
        // upstream connect failures such as refused/timeout) the downstream
        // connection is not reusable today, and advertising keep-alive would
        // mislead the client into reusing it. Revisit only once the error
        // path starts reusing downstream connections; the extra connection
        // churn during an error storm is the honest trade (2026-10-18 audit
        // reviewed this and confirmed the behaviour).
        server_session.set_keepalive(None);

        server_session
            .write_response_header(Box::new(resp))
            .await
            .unwrap_or_else(|e| {
                error!(
                    target: LOG_TARGET,
                    error = %e,
                    "send error response to downstream fail"
                );
            });

        let _ = server_session.write_response_body(buf, true).await;
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }
    /// pingora logs every proxy failure itself through the `log` crate,
    /// which pingap bridges into its own output, so each one showed up
    /// twice: once from `fail_to_proxy` with the client, the request and
    /// the error type, and once more from pingora with only the request
    /// summary. The first line covers the second, so pingora's is dropped.
    fn suppress_error_log(
        &self,
        _session: &Session,
        _ctx: &Self::CTX,
        _error: &pingora::Error,
    ) -> bool {
        true
    }
    /// Performs request logging and cleanup after request completion.
    /// Handles:
    /// - Request counting cleanup
    /// - Compression statistics
    /// - Prometheus metrics
    /// - OpenTelemetry span completion
    /// - Access logging
    async fn logging(
        &self,
        session: &mut Session,
        _e: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> logging");
        defer!(debug!(target: LOG_TARGET, "<-- logging"););
        end_request();
        self.processing.fetch_sub(1, Ordering::Relaxed);
        // The next request on this HTTP/1.1 keep-alive connection reads its
        // headers before `early_request_filter` runs. Restore the listener
        // default here so a long timeout from the previous site cannot widen
        // that header window. On H2 the read setter is a no-op and the write
        // setter is per-stream, so applying the same reset is safe.
        let default_timeout = Some(std::time::Duration::from_secs(60));
        session
            .set_read_timeout(self.downstream_read_timeout.or(default_timeout));
        session.set_write_timeout(
            self.downstream_write_timeout.or(default_timeout),
        );
        if let Some(location) = &ctx.upstream.location_instance {
            location.on_response();
        }
        // get from cache does not connect to upstream
        if let Some(upstream_instance) = &ctx.upstream.upstream_instance {
            // Only decrement when this request actually incremented the
            // counter: a peer-selection failure (upstream_peer returned an
            // error before any peer was produced) never incremented, and
            // an unconditional completed() would drive the counter
            // permanently negative.
            if ctx.upstream.processing_counted {
                ctx.upstream.processing_count =
                    Some(upstream_instance.completed());
            }
            // Release the address whose inflight counter was acquired —
            // the first attempt's choice, not the final peer after retries.
            let inflight_addr = ctx
                .upstream
                .inflight_address
                .as_deref()
                .unwrap_or(&ctx.upstream.address);
            upstream_instance.release(inflight_addr);
        }
        if ctx.state.status.is_none()
            && let Some(header) = session.response_written()
        {
            ctx.state.status = Some(header.status);
        }
        #[cfg(feature = "tracing")]
        // enable open telemetry and proxy upstream fail
        if let Some(features) = ctx.features.as_mut()
            && let Some(ref mut span) = features.upstream_span.as_mut()
        {
            span.end();
        }

        if let Some(c) =
            session.downstream_modules_ctx.get::<ResponseCompression>()
            && c.is_enabled()
            && let Some((algorithm, in_bytes, out_bytes, took)) = c.get_info()
        {
            let features = ctx.features.get_or_insert_default();
            features.compression_stat = Some(CompressionStat {
                algorithm: algorithm.to_string(),
                in_bytes,
                out_bytes,
                duration: took,
            });
        }
        // Every request, matched or not: `on_request_start` ran for all of
        // them in `early_request_filter`, and this is what pairs with it.
        #[cfg(feature = "tracing")]
        if let Some(prom) = &self.prometheus {
            prom.after(session, ctx);
        }

        #[cfg(feature = "tracing")]
        set_otel_request_attrs(session, ctx);

        if let Some(p) = &self.log_parser {
            let buf = p.format(session, ctx);
            if let Some(logger) = &self.access_logger {
                if logger.try_send(buf).is_err() {
                    // Channel full: drop the line rather than block the request
                    // path, but surface the loss so operators can size the buffer.
                    let dropped =
                        ACCESS_LOG_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
                    // Rate-limit the warning: log every power-of-two drop so a
                    // saturated channel does not flood the error log.
                    if dropped.is_power_of_two() {
                        error!(
                            target: LOG_TARGET,
                            dropped,
                            "access log channel full, dropping lines"
                        );
                    }
                }
            } else {
                let msg = buf.as_bstr();
                info!(target: LOG_TARGET, "{msg}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// The three Server header policies, independent of the process-wide
    /// provider (which the data plane registers once).
    #[test]
    fn server_header_policy_applies_each_mode() {
        use super::{DEFAULT_SERVER_HEADER, apply_server_header_policy};
        use pingora::http::ResponseHeader;

        let build = || {
            let mut header = ResponseHeader::build(200, None).unwrap();
            header.insert_header("server", "origin-value").unwrap();
            header
        };

        let mut header = build();
        apply_server_header_policy(&mut header, &None);
        assert_eq!(
            DEFAULT_SERVER_HEADER,
            header.headers.get("server").unwrap()
        );

        let mut header = build();
        apply_server_header_policy(
            &mut header,
            &Some(Some("edge-1".to_string())),
        );
        assert_eq!("edge-1", header.headers.get("server").unwrap());

        let mut header = build();
        apply_server_header_policy(&mut header, &Some(None));
        assert!(header.headers.get("server").is_none());

        // An invalid value never reaches the wire: the header is removed
        // rather than shipped malformed.
        let mut header = build();
        apply_server_header_policy(
            &mut header,
            &Some(Some("bad\r\nvalue".to_string())),
        );
        assert!(header.headers.get("server").is_none());
    }

    use super::*;
    use crate::server_conf::parse_from_conf;
    use ahash::AHashMap;
    use pingap_certificate::{DynamicCertificates, TlsCertificate};
    use pingap_config::{PingapConfig, new_file_config_manager};
    use pingap_core::{CacheInfo, Ctx, Plugin, UpstreamInfo};
    use pingap_location::Location;
    use pingap_location::LocationStats;
    use pingora::http::ResponseHeader;
    use pingora::protocols::tls::SslDigest;
    use pingora::protocols::tls::SslDigestExtension;
    use pingora::protocols::{Digest, TimingDigest};
    use pingora::proxy::{ProxyHttp, Session};
    use pingora::server::configuration;
    use pingora::services::Service;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_test::io::Builder;

    fn req_header_for(method: &str, path: &str) -> RequestHeader {
        RequestHeader::build(method.as_bytes(), path.as_bytes(), None).unwrap()
    }

    /// L3-007/L3-008: unknown methods are refused with 405 and a single
    /// header field over 8 KiB with 431; the standard set (including
    /// OPTIONS/HEAD/PURGE) passes untouched.
    #[test]
    fn test_validate_request_head_method_and_header_size() {
        for method in ["GET", "HEAD", "POST", "OPTIONS", "PURGE", "PATCH"] {
            assert!(
                validate_request_head(&req_header_for(method, "/")).is_ok(),
                "{method} must stay allowed"
            );
        }
        assert_eq!(
            validate_request_head(&req_header_for("FOO", "/"))
                .unwrap_err()
                .0,
            405
        );

        let mut big = req_header_for("GET", "/");
        big.insert_header("X-Big", "x".repeat(8192).as_str())
            .unwrap();
        assert_eq!(validate_request_head(&big).unwrap_err().0, 431);

        let mut ok = req_header_for("GET", "/");
        ok.insert_header("X-Ok", "x".repeat(8000).as_str()).unwrap();
        assert!(validate_request_head(&ok).is_ok());
    }

    /// L3-009: Host is mandatory on HTTP/1.1+ outside the internal paths,
    /// and optional on HTTP/1.0/0.9 and those paths.
    #[test]
    fn test_host_is_optional_boundaries() {
        assert!(host_is_optional(&req_header_for("GET", "/healthz")));
        assert!(host_is_optional(&req_header_for("GET", "/ready/x")));
        assert!(host_is_optional(&req_header_for("GET", "/metrics")));
        assert!(!host_is_optional(&req_header_for("GET", "/")));

        assert!(host_is_optional_parts(http::Version::HTTP_10, "/"));
        assert!(host_is_optional_parts(http::Version::HTTP_09, "/"));
        assert!(!host_is_optional_parts(http::Version::HTTP_11, "/"));
        assert!(!host_is_optional_parts(http::Version::HTTP_2, "/"));
    }

    #[test]
    fn test_get_digest_detail() {
        let digest = Digest {
            timing_digest: vec![Some(TimingDigest {
                established_ts: SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_secs(10))
                    .unwrap(),
                ..Default::default()
            })],
            ssl_digest: Some(Arc::new(SslDigest {
                cipher: "123".into(),
                version: "1.3".into(),
                organization: None,
                serial_number: None,
                cert_digest: vec![],
                extension: SslDigestExtension::default(),
            })),
            ..Default::default()
        };
        let result = get_digest_detail(&digest);
        assert_eq!(10000, result.tcp_established);
        assert_eq!("1.3", result.tls_version.unwrap_or_default());
    }

    /// A route-level path rewrite the data plane cannot apply is a
    /// configuration error, not a silently ignored field: `/v2?x=1` would
    /// smuggle a query into the path the client's own query is appended to, a
    /// relative value would make the rebuilt target relative, and
    /// `strip_prefix` needs a prefix path that only a prefix location has.
    #[test]
    fn test_location_path_rewrite_validation() {
        let load = |path: Option<&str>, extra: &str| {
            let path = path
                .map(|p| format!("path = \"{p}\"\n"))
                .unwrap_or_default();
            let toml = format!(
                r#"
[upstreams.api]
addrs = ["127.0.0.1:8080"]

[locations.lo]
upstream = "api"
{path}{extra}
"#
            );
            PingapConfig::new(toml.as_bytes(), false)
                .and_then(|conf| conf.validate().map(|()| conf))
        };

        // Accepted shapes: an absolute replacement (the root included), and an
        // empty one, which the data plane treats as "no replacement".
        for rewrite in ["/v2", "/", "/api/v1/users"] {
            let conf =
                load(Some("/api"), &format!("rewrite_path = \"{rewrite}\""))
                    .expect("a valid rewrite_path should load");
            assert_eq!(
                conf.locations
                    .get("lo")
                    .and_then(|l| l.rewrite_path.clone()),
                Some(rewrite.to_string())
            );
        }
        assert!(load(Some("/api"), "rewrite_path = \"\"").is_ok());

        // Rejected shapes.
        for bad in ["/v2?x=1", "/v2#frag", "v2", "/v 2", "/v2/ x"] {
            assert!(
                load(Some("/api"), &format!("rewrite_path = \"{bad}\""))
                    .is_err(),
                "{bad} must be rejected"
            );
        }

        // Control characters are checked too; a TOML document cannot carry
        // them, so the field is exercised directly.
        let conf = pingap_config::LocationConf {
            path: Some("/api".to_string()),
            rewrite_path: Some("/v\u{7}2".to_string()),
            ..Default::default()
        };
        assert!(pingap_config::Validate::validate(&conf).is_err());

        // `strip_prefix` only makes sense for a prefix location.
        assert!(load(Some("/api"), "strip_prefix = true").is_ok());
        assert!(load(Some("=/api"), "strip_prefix = true").is_err());
        assert!(load(Some("~/api.*"), "strip_prefix = true").is_err());
        assert!(load(None, "strip_prefix = true").is_err());
        // ... and false is always fine, including on the fallback `/`.
        assert!(load(None, "strip_prefix = false").is_ok());
        assert!(load(Some("/"), "strip_prefix = false").is_ok());
    }

    const TEST_TOML: &str = r###"
[upstreams.charts]
# upstream address list
addrs = ["127.0.0.1:5000"]


[upstreams.diving]
addrs = ["127.0.0.1:5001"]


[locations.lo]
# upstream of location (default none)
upstream = "charts"

# location match path (default none)
path = "/"

# location match host, multiple domain names are separated by commas (default none)
host = ""

# set headers to request (default none)
includes = ["proxySetHeader"]

# add headers to request (default none)
proxy_add_headers = ["name:value"]


# the weigh of location (default none)
weight = 1024


# plugin list for location
plugins = ["pingap:requestId", "stats"]

[servers.test]
# server linsten address, multiple addresses are separated by commas (default none)
addr = "0.0.0.0:6188"

# access log format (default none)
access_log = "tiny"

# the locations for server
locations = ["lo"]

# the threads count for server (default 1)
threads = 1

[plugins.stats]
value = "/stats"
category = "stats"

[storages.authToken]
category = "secret"
secret = "123123"
value = "PLpKJqvfkjTcYTDpauJf+2JnEayP+bm+0Oe60Jk="

[storages.proxySetHeader]
category = "config"
value = 'proxy_set_headers = ["name:value"]'
        "###;

    /// Creates a test server from `toml_data` (normally `TEST_TOML`).
    /// Pass a plugin provider to exercise the plugin chain; the default one
    /// resolves nothing, which is enough for tests that ignore plugins.
    fn new_server_from(
        toml_data: &str,
        plugin_provider: Option<Arc<dyn PluginProvider>>,
    ) -> Server {
        let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();

        let location = Arc::new(
            Location::new("lo", pingap_conf.locations.get("lo").unwrap())
                .unwrap(),
        );
        let upstream = Arc::new(
            Upstream::new(
                "charts",
                pingap_conf.upstreams.get("charts").unwrap(),
                None,
            )
            .unwrap(),
        );

        struct TmpPluginLoader {}
        impl PluginProvider for TmpPluginLoader {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                None
            }
        }
        let plugin_provider =
            plugin_provider.unwrap_or_else(|| Arc::new(TmpPluginLoader {}));
        struct TmpLocationLoader {
            location: Arc<Location>,
        }
        impl LocationProvider for TmpLocationLoader {
            fn get(&self, _name: &str) -> Option<Arc<Location>> {
                Some(self.location.clone())
            }
            fn stats(&self) -> HashMap<String, LocationStats> {
                HashMap::new()
            }
        }
        struct TmpUpstreamLoader {
            upstream: Arc<Upstream>,
        }
        impl UpstreamProvider for TmpUpstreamLoader {
            fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
                Some(self.upstream.clone())
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                vec![("charts".to_string(), self.upstream.clone())]
            }
        }
        struct TmpServerLocationsLoader {
            route: Arc<crate::ServerLocationRoute>,
        }
        impl ServerLocationsProvider for TmpServerLocationsLoader {
            fn get(
                &self,
                _name: &str,
            ) -> Option<Arc<crate::ServerLocationRoute>> {
                Some(self.route.clone())
            }
        }

        struct TmpCertificateLoader {}
        impl CertificateProvider for TmpCertificateLoader {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let confs = parse_from_conf(pingap_conf);
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();

        Server::new(
            &confs[0],
            AppContext {
                logger: None,
                config_manager: Arc::new(
                    new_file_config_manager(&file.path().to_string_lossy())
                        .unwrap(),
                ),
                server_locations_provider: Arc::new({
                    let location_for_index = location.clone();
                    let route = crate::ServerLocationRoute::build(
                        vec!["lo".to_string()],
                        move |_| Some(location_for_index.clone()),
                    );
                    TmpServerLocationsLoader {
                        route: Arc::new(route),
                    }
                }),
                location_provider: Arc::new(TmpLocationLoader { location }),
                upstream_provider: Arc::new(TmpUpstreamLoader { upstream }),
                plugin_provider,
                certificate_provider: Arc::new(TmpCertificateLoader {}),
            },
        )
        .unwrap()
    }

    fn new_server_with(
        plugin_provider: Option<Arc<dyn PluginProvider>>,
    ) -> Server {
        new_server_from(TEST_TOML, plugin_provider)
    }

    fn new_server() -> Server {
        new_server_with(None)
    }

    /// The two halves of an in-memory connection carrying `request`, for
    /// the paths that write a response. The `tokio_test` mock used
    /// elsewhere panics on any write it was not told to expect, which is
    /// what the "nothing is written" tests rely on.
    async fn new_duplex_session(
        request: &str,
    ) -> (Session, tokio::io::DuplexStream) {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(request.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        (session, client)
    }

    /// Everything the server wrote; `session` has to be dropped first so
    /// the client sees the end of the stream.
    async fn read_response(mut client: tokio::io::DuplexStream) -> String {
        let mut buf = vec![];
        client.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn initialize_context_resets_a_previous_site_timeout() {
        let server = new_server();
        let (mut session, _client) =
            new_duplex_session("GET / HTTP/1.1\r\nHost: github.com\r\n\r\n")
                .await;
        let mut ctx = Ctx::new();

        session.set_read_timeout(Some(Duration::from_secs(300)));
        session.set_write_timeout(Some(Duration::from_secs(300)));
        server.initialize_context(&mut session, &mut ctx);

        assert_eq!(
            session.get_read_timeout(),
            Some(Duration::from_secs(60)),
            "a new request must not inherit the previous site's timeout"
        );
        assert_eq!(session.get_write_timeout(), Some(Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn test_keepalive_reuse_signal() {
        let server = new_server();
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::new();

        // A fresh request knows nothing about reuse until pingora says so.
        assert_eq!(false, ctx.conn.reused);
        // Always hand a marker back, or the next request's hook never runs.
        let carried = server
            .persist_connection_context(&session, &ctx)
            .expect("a marker must be carried to the next request");
        server.on_connection_reuse(&mut session, &mut ctx, carried);
        assert_eq!(true, ctx.conn.reused);
    }

    #[test]
    fn test_new_h2_options() {
        // Nothing configured: hand pingora `None` so its bounded defaults
        // apply exactly as shipped, rather than a copy we might drift from.
        let mut server = new_server();
        assert_eq!(true, server.new_h2_options().is_none());

        // Any single knob is enough to build an explicit options set.
        server.h2_max_concurrent_streams = Some(256);
        assert_eq!(true, server.new_h2_options().is_some());
        server.h2_max_concurrent_streams = None;
        server.h2_initial_connection_window_size = Some(4 * 1024 * 1024);
        assert_eq!(true, server.new_h2_options().is_some());

        // The idle timeout lives on HttpServerOptions, not on H2Options.
        server.h2_initial_connection_window_size = None;
        server.h2_idle_timeout = Some(Duration::from_secs(120));
        assert_eq!(true, server.new_h2_options().is_none());
    }

    #[test]
    fn test_new_server() {
        let server = new_server();
        let services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();

        assert_eq!("Pingora HTTP Proxy Service", services.lb.name());
    }

    #[tokio::test]
    async fn test_upstream_peer_counts_only_the_first_attempt() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();

        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert!(ctx.upstream.processing_counted);
        let first_address = ctx.upstream.inflight_address.clone();
        assert!(first_address.is_some());
        let upstream = server.upstream_provider.get("charts").unwrap();
        assert_eq!(1, upstream.stats().processing);

        // A retry that did not come through `fail_to_connect` — pingora's
        // `error_while_proxy` retries a reused connection and re-enters
        // `upstream_peer` directly — leaves `retries` at 0. Guarding on that
        // counter made the retry look like a first attempt, so `processing`
        // and the least-connections inflight count were both taken twice
        // while `logging` released them once.
        assert_eq!(0, ctx.upstream.retries);
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(
            1,
            upstream.stats().processing,
            "a retry must not count processing again"
        );
        // The release target stays the address that was actually acquired.
        assert_eq!(first_address, ctx.upstream.inflight_address);
    }

    #[tokio::test]
    async fn test_early_request_filter() {
        let server = new_server();

        let headers = ["Host: github.com"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!("lo", ctx.upstream.location.as_ref());
    }

    /// Stands in for a plugin that gates a request, e.g. `basic_auth`. It only
    /// counts, so a test can tell "the chain ran" from "the chain was skipped"
    /// without the session having to write a response.
    #[derive(Default)]
    struct CountingPlugin {
        request_calls: Arc<AtomicUsize>,
        body_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Plugin for CountingPlugin {
        async fn handle_request(
            &self,
            _step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            self.request_calls.fetch_add(1, Ordering::SeqCst);
            Ok(RequestPluginResult::Continue)
        }

        fn handle_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<bytes::Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<ResponseBodyPluginResult> {
            self.body_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ResponseBodyPluginResult::Unchanged)
        }
    }

    struct CountingPluginProvider {
        plugin: Arc<dyn Plugin>,
    }
    impl PluginProvider for CountingPluginProvider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(self.plugin.clone())
        }
    }

    #[tokio::test]
    async fn origin_latency_is_final_before_response_plugins_run() {
        struct LatencyProbe(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl Plugin for LatencyProbe {
            fn handle_upstream_response(
                &self,
                _session: &mut Session,
                ctx: &mut Ctx,
                header: &mut ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                if header.status.is_success() {
                    self.0.store(
                        ctx.timing
                            .upstream_processing
                            .unwrap_or_default()
                            .max(0) as usize,
                        Ordering::SeqCst,
                    );
                }
                Ok(ResponsePluginResult::Unchanged)
            }
        }
        let seen = Arc::new(AtomicUsize::default());
        let server = new_server_with(Some(Arc::new(CountingPluginProvider {
            plugin: Arc::new(LatencyProbe(seen.clone())),
        })));
        let mock_io = Builder::new()
            .read(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let location = server.location_provider.get("lo").unwrap();
        let mut ctx = Ctx {
            plugins: location.plugins_for(server.plugin_provider.as_ref()),
            ..Default::default()
        };
        ctx.timing.created_at = Instant::now() - Duration::from_millis(650);
        ctx.timing.upstream_processing = Some(-100);
        let mut early = ResponseHeader::build(103, None).unwrap();
        server
            .upstream_response_filter(&mut session, &mut early, &mut ctx)
            .await
            .unwrap();
        assert_eq!(ctx.timing.upstream_processing, Some(-100));
        let mut final_response = ResponseHeader::build(200, None).unwrap();
        server
            .upstream_response_filter(
                &mut session,
                &mut final_response,
                &mut ctx,
            )
            .await
            .unwrap();
        assert!(seen.load(Ordering::SeqCst) >= 550);
        assert_eq!(
            Some(seen.load(Ordering::SeqCst) as i32),
            ctx.timing.upstream_processing
        );
    }

    /// Server plus the counters of the single plugin every location resolves to.
    fn new_server_counting() -> (Server, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let plugin = CountingPlugin::default();
        let request_calls = plugin.request_calls.clone();
        let body_calls = plugin.body_calls.clone();
        let server = new_server_with(Some(Arc::new(CountingPluginProvider {
            plugin: Arc::new(plugin),
        })));
        (server, request_calls, body_calls)
    }

    /// Regression for the pre-auth bypass reported in #215.
    ///
    /// `get_context_plugins` used to return `None` when `session.is_upgrade_req()`,
    /// leaving `ctx.plugins` empty for the whole request and turning every plugin
    /// step into a no-op — authentication included. pingora treats any HTTP/1.1
    /// request carrying an `Upgrade` header as an upgrade request without looking
    /// at the value, so `Upgrade: x` on any path was enough to walk past
    /// `basic_auth`, `key_auth`, `jwt`, `ip_restriction` and the rest and still be
    /// proxied upstream.
    #[tokio::test]
    async fn test_upgrade_request_cannot_skip_plugins() {
        for headers in [
            // No upgrade at all, as the control.
            "",
            // What pingora accepts as an upgrade: an `Upgrade` header whose
            // value it never inspects.
            "Upgrade: x\r\n",
            // A well-formed websocket handshake.
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
        ] {
            let (server, request_calls, _) = new_server_counting();

            let input_header = format!(
                "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n{headers}\r\n"
            );
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();

            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();

            assert!(
                ctx.plugins.is_some(),
                "plugin chain was dropped for headers {headers:?}"
            );
            assert!(
                request_calls.load(Ordering::SeqCst) > 0,
                "request plugins never ran for headers {headers:?}"
            );

            // And they keep running at the Request step, not just EarlyRequest.
            let before = request_calls.load(Ordering::SeqCst);
            server
                .handle_request_plugin(
                    PluginStep::Request,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();
            assert!(
                request_calls.load(Ordering::SeqCst) > before,
                "Request step was skipped for headers {headers:?}"
            );
        }
    }

    /// The websocket breakage that motivated the original skip (#114) is a
    /// response-body concern, so the guard belongs on the body hooks — and it
    /// has to key off the completed handshake, not the request header, or a
    /// client could switch the hooks off on demand.
    #[tokio::test]
    async fn test_response_body_plugins_wait_for_the_handshake() {
        let (server, _, body_calls) = new_server_counting();

        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // The client asked to upgrade, but no 101 came back, so this is still a
        // plain HTTP response and the body hooks must stay live. Only pingora
        // flips `was_upgraded`, and only on the 101, which is exactly why the
        // guard reads it instead of the request header.
        assert!(session.is_upgrade_req());
        assert!(!session.was_upgraded());

        let location = server.location_provider.get("lo").unwrap();
        let mut ctx = Ctx {
            plugins: location.plugins_for(server.plugin_provider.as_ref()),
            ..Default::default()
        };
        let mut body = Some(bytes::Bytes::from_static(b"hello"));
        server
            .handle_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        server
            .handle_upstream_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        assert_eq!(
            2,
            body_calls.load(Ordering::SeqCst),
            "body hooks must not bail out before the handshake completes"
        );
    }

    /// Regression: the location was picked by the path as sent, so an
    /// encoded or roundabout spelling of `/admin` missed the location for
    /// `/admin` - and its plugins - on its way to an upstream that reads it
    /// as `/admin`.
    #[tokio::test]
    async fn test_location_is_matched_by_the_normalized_path() {
        let toml = TEST_TOML.replace("path = \"/\"", "path = \"/admin\"");
        let server = new_server_from(&toml, None);
        let matched = async |path: &str| {
            let mock_io = Builder::new()
                .read(
                    format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n")
                        .as_bytes(),
                )
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            // The request is forwarded as it came.
            assert_eq!(path, session.req_header().uri.path());
            ctx.upstream.location.as_ref() == "lo"
        };
        for path in [
            "/admin",
            "/admin/users",
            "/%61dmin/users",
            "/%61%64%6d%69%6e",
            "//admin/users",
            "/./admin",
            "/public/../admin/users",
            "/public/%2e%2e/admin",
            "/public/..%2fadmin",
        ] {
            assert_eq!(true, matched(path).await, "{path}");
        }
        for path in [
            "/",
            "/public",
            "/public/admin",
            "/admin/../public",
            "/%2561dmin",
        ] {
            assert_eq!(false, matched(path).await, "{path}");
        }
    }

    #[tokio::test]
    async fn test_no_matching_location_is_404() {
        let server = new_server();
        let input_header =
            "GET /nowhere HTTP/1.1\r\nHost: nomatch.example\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // No location matched during the early filter: the request must
        // fail as a routing miss, not as a server error.
        let mut ctx = Ctx::default();
        let err = server
            .request_filter(&mut session, &mut ctx)
            .await
            .expect_err("a request without a location cannot be served");
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(404)),
            "{err}"
        );
        assert_eq!(
            true,
            err.to_string()
                .contains("No matching location, host:nomatch.example"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_request_filter() {
        let server = new_server();

        let headers = [""].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let location = server.location_provider.get("lo").unwrap();
        let mut ctx = Ctx {
            upstream: UpstreamInfo {
                location: "lo".to_string().into(),
                location_instance: Some(location.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let done = server.request_filter(&mut session, &mut ctx).await.unwrap();
        assert_eq!(false, done);
    }

    #[tokio::test]
    async fn test_cache_key_callback() {
        let server = new_server();

        let headers = [""].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let key = server
            .cache_key_callback(
                &session,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        namespace: Some("pingap".to_string()),
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        // The namespace is folded into the primary (unframed, exactly as
        // pingora 0.8.1 hashed it) and repeated in user_tag for the storage
        // layer. The hex is what 0.8.1 produced for namespace "pingap" and
        // primary "ss:GET:/vicanso/pingap?size=1"; an on-disk cache written
        // by an older pingap must still be found under it.
        assert_eq!(
            key.primary_key_str(),
            Some("pingapss:GET:/vicanso/pingap?size=1")
        );
        assert_eq!(key.user_tag(), "pingap");
        assert_eq!(key.primary(), "3f80aa94eab3b7e5b9a75482867f48cf");
        assert_eq!(key.variance(), None);
    }

    #[tokio::test]
    async fn test_response_cache_filter() {
        let server = new_server();

        let headers = [""].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Content-Type", "application/json")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(true, result.is_cacheable());

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "no-cache")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "no-store")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "private, max-age=100")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());
    }

    #[tokio::test]
    async fn test_response_cache_filter_vary_star() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "max-age=60")
            .unwrap();
        upstream_response.append_header("Vary", "*").unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::default()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());
    }

    /// Runs `response_cache_filter` for a request carrying `request_headers`
    /// against a 200 response with `response_headers`, and reports whether
    /// the response came back cacheable.
    async fn cacheable(
        request_headers: &[(&'static str, &'static str)],
        response_headers: &[(&'static str, &'static str)],
        cache: CacheInfo,
    ) -> bool {
        let server = new_server();
        let mut raw = String::from("GET /vicanso/pingap HTTP/1.1\r\n");
        for (name, value) in request_headers {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("\r\n");
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        for (name, value) in response_headers {
            upstream_response.append_header(*name, *value).unwrap();
        }
        server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(cache)),
                    ..Default::default()
                },
            )
            .unwrap()
            .is_cacheable()
    }

    #[tokio::test]
    async fn test_response_cache_filter_rejects_set_cookie() {
        // The response had no Cache-Control at all, so the 1-second
        // freshness in META_DEFAULTS used to make it cacheable — the whole
        // `Set-Cookie` included. Every later visitor then received the
        // session the first one was issued.
        assert!(
            !cacheable(
                &[],
                &[("Set-Cookie", "session=abc")],
                CacheInfo::default()
            )
            .await
        );
        assert!(
            !cacheable(
                &[],
                &[
                    ("Set-Cookie", "session=abc"),
                    ("Cache-Control", "max-age=600"),
                ],
                CacheInfo::default()
            )
            .await
        );
        // The `max_ttl` floor is a second entry point into the cache: a
        // cookie-bearing response with no Cache-Control at all used to be
        // cached for the whole configured ceiling rather than a second.
        assert!(
            !cacheable(
                &[],
                &[("Set-Cookie", "session=abc")],
                CacheInfo {
                    max_ttl: Some(Duration::from_secs(600)),
                    ..Default::default()
                }
            )
            .await
        );

        // An origin that marks a cookie-bearing response `public` is
        // stating the cookie is not per-user; the opt-in is honoured, and
        // it is the same pair RFC 9111 names for `Authorization`.
        assert!(
            cacheable(
                &[],
                &[
                    ("Set-Cookie", "locale=en"),
                    ("Cache-Control", "public, max-age=600"),
                ],
                CacheInfo::default()
            )
            .await
        );
        assert!(
            cacheable(
                &[],
                &[
                    ("Set-Cookie", "locale=en"),
                    ("Cache-Control", "s-maxage=600"),
                ],
                CacheInfo::default()
            )
            .await
        );

        // A cookie-free response is unaffected.
        assert!(
            cacheable(
                &[],
                &[("Cache-Control", "public, max-age=600")],
                CacheInfo::default()
            )
            .await
        );
    }

    #[tokio::test]
    async fn test_response_cache_filter_honours_request_authorization() {
        // RFC 9111 §3.5: a response to a request with `Authorization` is not
        // storable unless the origin says `public` / `s-maxage` /
        // `must-revalidate`. The flag used to be hard-coded `false` at the
        // call site, so an authenticated response was stored under the
        // anonymous key and served to everyone.
        assert!(
            !cacheable(
                &[("Authorization", "Bearer token")],
                &[("Cache-Control", "max-age=600")],
                CacheInfo::default()
            )
            .await
        );
        // The `max_ttl` floor is a second entry point into the cache, and it
        // needs the same guard for a stronger reason: it synthesises an
        // `s-maxage`, which is itself one of the opt-in directives. An origin
        // that sent no `Cache-Control` at all must not become "opted in" just
        // because the operator configured a ceiling.
        assert!(
            !cacheable(
                &[("Authorization", "Bearer token")],
                &[],
                CacheInfo {
                    max_ttl: Some(Duration::from_secs(600)),
                    ..Default::default()
                }
            )
            .await
        );

        // Explicit opt-in from the origin: stored. `public` here is the
        // origin's, not ours, so the floored freshness is allowed to ride
        // on it.
        assert!(
            cacheable(
                &[("Authorization", "Bearer token")],
                &[("Cache-Control", "public")],
                CacheInfo {
                    max_ttl: Some(Duration::from_secs(600)),
                    ..Default::default()
                }
            )
            .await
        );
        for value in [
            "public, max-age=600",
            "s-maxage=600",
            "must-revalidate, max-age=600",
        ] {
            assert!(
                cacheable(
                    &[("Authorization", "Bearer token")],
                    &[("Cache-Control", value)],
                    CacheInfo::default()
                )
                .await,
                "{value} should opt the response in"
            );
        }

        // The same response without Authorization is still cacheable.
        assert!(
            cacheable(
                &[],
                &[("Cache-Control", "max-age=600")],
                CacheInfo::default()
            )
            .await
        );
    }

    #[tokio::test]
    async fn test_response_cache_filter_rejects_disallowed_vary() {
        // `CacheInfo` is not `Clone`, so build a fresh one per call.
        fn allowing_accept_encoding() -> CacheInfo {
            CacheInfo {
                vary_headers: Some(Arc::new(vec![
                    "accept-encoding".to_string(),
                ])),
                ..Default::default()
            }
        }

        // Allowed name: cached.
        assert!(
            cacheable(
                &[],
                &[
                    ("Cache-Control", "max-age=600"),
                    ("Vary", "Accept-Encoding"),
                ],
                allowing_accept_encoding()
            )
            .await
        );
        // A name outside the allow list used to be dropped from the variance
        // key, so a `Vary: Cookie` page was stored once and served to every
        // visitor. It is now refused: no key can represent it.
        assert!(
            !cacheable(
                &[],
                &[("Cache-Control", "max-age=600"), ("Vary", "Cookie"),],
                allowing_accept_encoding()
            )
            .await
        );
        // One allowed and one not is enough to refuse.
        assert!(
            !cacheable(
                &[],
                &[
                    ("Cache-Control", "max-age=600"),
                    ("Vary", "Accept-Encoding, Cookie"),
                ],
                allowing_accept_encoding()
            )
            .await
        );
        // No allow list configured: every name the origin lists is honoured.
        assert!(
            cacheable(
                &[],
                &[("Cache-Control", "max-age=600"), ("Vary", "Cookie"),],
                CacheInfo::default()
            )
            .await
        );
    }

    #[test]
    fn test_cache_variance() {
        let request = |accept_encoding: Option<&str>, accept: Option<&str>| {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            if let Some(value) = accept_encoding {
                req.append_header("Accept-Encoding", value).unwrap();
            }
            if let Some(value) = accept {
                req.append_header("Accept", value).unwrap();
            }
            req
        };
        let response = |vary: &[&str]| {
            let mut resp = ResponseHeader::build(200, None).unwrap();
            for value in vary {
                resp.append_header("Vary", *value).unwrap();
            }
            resp
        };

        // No Vary: nothing varies, the single-slot behaviour stays.
        assert_eq!(
            None,
            cache_variance(
                &response(&[]).headers,
                &request(Some("gzip"), None),
                None
            )
        );

        // The same headers give the same variance, different values differ,
        // and a missing header is a value of its own.
        let vary_resp = response(&["Accept-Encoding, Accept"]);
        let resp = &vary_resp.headers;
        let gzip = cache_variance(resp, &request(Some("gzip"), None), None);
        assert_eq!(true, gzip.is_some());
        assert_eq!(
            gzip,
            cache_variance(resp, &request(Some("gzip"), None), None)
        );
        assert_ne!(
            gzip,
            cache_variance(resp, &request(Some("br"), None), None)
        );
        assert_ne!(gzip, cache_variance(resp, &request(None, None), None));
        assert_ne!(
            gzip,
            cache_variance(
                resp,
                &request(Some("gzip"), Some("text/html")),
                None
            )
        );

        // Header names are case-insensitive and may be split over several
        // Vary headers.
        assert_eq!(
            gzip,
            cache_variance(
                &response(&["accept-encoding", "ACCEPT"]).headers,
                &request(Some("gzip"), None),
                None
            )
        );

        // An allow list drops the headers it does not name: Accept no longer
        // splits the cache, an unlisted-only Vary varies nothing.
        let allowed = vec!["accept-encoding".to_string()];
        assert_eq!(
            cache_variance(resp, &request(Some("gzip"), None), Some(&allowed)),
            cache_variance(
                resp,
                &request(Some("gzip"), Some("text/html")),
                Some(&allowed)
            )
        );
        assert_eq!(
            None,
            cache_variance(
                &response(&["Cookie"]).headers,
                &request(Some("gzip"), None),
                Some(&allowed)
            )
        );
    }

    fn create_session(path: &str) -> Session {
        let headers = ["Host: example.com"].join("\r\n");
        let input_header =
            format!("GET {} HTTP/1.1\r\n{headers}\r\n\r\n", path);
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        Session::new_h1(Box::new(mock_io))
    }

    #[tokio::test]
    async fn test_handle_acme_challenge_not_enabled() {
        let server = new_server();

        let mut session = create_session("/");
        session.read_request().await.unwrap();

        let result = server
            .handle_acme_challenge(&mut session, &mut Ctx::default())
            .await;
        assert!(
            result.is_none(),
            "When ACME not enabled, should return None"
        );
    }

    #[tokio::test]
    async fn test_handle_acme_challenge_non_challenge_returns_none() {
        let mut server = new_server();
        server.enable_lets_encrypt();

        let test_paths = ["/", "/api", "/test.html", "/normal/path"];

        for path in test_paths {
            let mut session = create_session(path);
            session.read_request().await.unwrap();

            let result = server
                .handle_acme_challenge(&mut session, &mut Ctx::default())
                .await;
            assert!(
                result.is_none(),
                "Path '{}' should return None to continue processing (bug returns Some(Ok(false)))",
                path
            );
        }
    }

    /// A location's processing count is decremented in `logging` for every
    /// request that recorded the instance, so the instance must only be
    /// recorded once the request has been counted: a 413 used to leave the
    /// count one too low each time, and a 429 has to be undone the same
    /// way as any completed request.
    #[tokio::test]
    async fn test_rejected_requests_keep_location_counters_straight() {
        let toml = TEST_TOML.replace(
            "weight = 1024",
            "weight = 1024\nclient_max_body_size = \"1kb\"\nmax_processing = 1",
        );
        let server = new_server_from(&toml, None);
        let location = server.location_provider.get("lo").unwrap();
        async fn run(
            server: &Server,
            request: &str,
        ) -> (Session, Ctx, pingora::Result<()>) {
            let mock_io = Builder::new().read(request.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result =
                server.early_request_filter(&mut session, &mut ctx).await;
            (session, ctx, result)
        }

        // Too large a body: rejected before the location counts it, so
        // there is nothing for `logging` to undo.
        let (mut session, mut ctx, result) = run(
            &server,
            "POST /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\nContent-Length: 2048\r\n\r\n",
        )
        .await;
        let err = result.unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
            "{err}"
        );
        assert_eq!("lo", ctx.upstream.location.as_ref());
        assert_eq!(true, ctx.upstream.location_instance.is_none());
        assert_eq!(0, location.stats().processing);
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(0, location.stats().processing);

        // Over `max_processing`: counted, rejected, undone once logged.
        let (mut first_session, mut first_ctx, result) = run(
            &server,
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
        )
        .await;
        result.unwrap();
        assert_eq!(1, location.stats().processing);
        let (mut session, mut ctx, result) = run(
            &server,
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
        )
        .await;
        let err = result.unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(429)),
            "{err}"
        );
        assert_eq!(true, ctx.upstream.location_instance.is_some());
        assert_eq!(2, location.stats().processing);
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(1, location.stats().processing);
        server
            .logging(&mut first_session, None, &mut first_ctx)
            .await;
        assert_eq!(0, location.stats().processing);
    }

    /// Answers at the EarlyRequest step and counts every call at any step.
    struct EarlyResponder {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Plugin for EarlyResponder {
        async fn handle_request(
            &self,
            step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(if step == PluginStep::EarlyRequest {
                RequestPluginResult::Respond(pingap_core::HttpResponse::text(
                    "early",
                ))
            } else {
                RequestPluginResult::Continue
            })
        }
    }

    /// pingora only lets a request stop at `request_filter`, so a response
    /// sent by an EarlyRequest plugin has to be recognised there: the
    /// request is reported as handled, and no later step runs on top of
    /// the answer.
    #[tokio::test]
    async fn test_early_plugin_response_is_final() {
        let calls = Arc::new(AtomicUsize::new(0));
        let server = new_server_with(Some(Arc::new(CountingPluginProvider {
            plugin: Arc::new(EarlyResponder {
                calls: calls.clone(),
            }),
        })));
        let (mut session, client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(true, session.response_written().is_some());
        assert_eq!(
            true,
            server.request_filter(&mut session, &mut ctx).await.unwrap()
        );
        assert_eq!(1, calls.load(Ordering::SeqCst));
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        drop(session);
        let response = read_response(client).await;
        assert_eq!(
            true,
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "{response}"
        );
        assert_eq!(true, response.ends_with("early"), "{response}");
    }

    #[test]
    fn test_classify_proxy_error() {
        use pingora::ErrorType::*;
        let down = pingora::Error::new_down;
        let up = pingora::Error::new_up;
        assert_eq!(
            (404, false),
            classify_proxy_error(&new_internal_error(404, "no route"))
        );
        assert_eq!((502, false), classify_proxy_error(&up(ConnectRefused)));
        // An upstream that went away mid-transfer is still ours to report.
        assert_eq!((502, false), classify_proxy_error(&up(ReadError)));
        assert_eq!((499, true), classify_proxy_error(&down(ConnectionClosed)));
        assert_eq!((499, true), classify_proxy_error(&down(ReadError)));
        assert_eq!((499, true), classify_proxy_error(&down(WriteError)));
        assert_eq!((499, true), classify_proxy_error(&down(WriteTimedout)));
        assert_eq!((408, false), classify_proxy_error(&down(ReadTimedout)));
        assert_eq!(
            (400, false),
            classify_proxy_error(&down(InvalidHTTPHeader))
        );
        assert_eq!((500, false), classify_proxy_error(&down(UnknownError)));
        assert_eq!(
            (500, false),
            classify_proxy_error(&pingora::Error::new_in(InternalError))
        );
    }

    #[test]
    fn test_error_response_header() {
        // Prebuilt or generated, the header is the same one.
        for code in [404, 418] {
            let prebuilt = error_response_header(code);
            let generated = error_resp::gen_error_response(code);
            assert_eq!(generated.status, prebuilt.status);
            assert_eq!(generated.headers, prebuilt.headers);
        }
    }

    /// An HTTP/2 client may split its cookie jar across several `Cookie`
    /// fields. By the time a request reaches an HTTP/1.1 origin it must be a
    /// single field, otherwise servers that read only one field (Apache/PHP)
    /// silently lose the rest of the jar (issue #163).
    #[tokio::test]
    async fn test_upstream_request_filter_merges_cookie_fields() {
        let server = new_server();
        let (mut session, _client) =
            new_duplex_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await;
        let mut upstream = RequestHeader::build("GET", b"/", None).unwrap();
        upstream
            .append_header(
                "Cookie",
                "wordpress_test_cookie=WP%20Cookie%20check",
            )
            .unwrap();
        upstream
            .append_header(
                "Cookie",
                "wordpress_logged_in_x=abc; wp-settings-1=1",
            )
            .unwrap();
        upstream
            .append_header("Cookie", "__pingwaf_clearance=signed-token")
            .unwrap();
        let mut ctx = Ctx::default();

        server
            .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
            .await
            .unwrap();

        let values: Vec<_> = upstream
            .headers
            .get_all("cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(
            vec![
                "wordpress_test_cookie=WP%20Cookie%20check; \
                 wordpress_logged_in_x=abc; wp-settings-1=1; \
                 __pingwaf_clearance=signed-token"
            ],
            values
        );
    }

    /// The ingress pass normalizes before WAF/cache/log consumers run; the
    /// upstream pass is a defensive repeat for headers added by plugins or
    /// `proxy_add_headers`.
    #[tokio::test]
    async fn test_early_request_filter_merges_cookie_fields_before_plugins() {
        let server = new_server();
        let (mut session, _client) = new_duplex_session(
            "GET / HTTP/1.1\r\nHost: example.com\r\n\
             Cookie: app_id=12345\r\n\
             Cookie: session_id=98765; __pingwaf_clearance=tok\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();

        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();

        let values: Vec<_> = session
            .req_header()
            .headers
            .get_all("cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(
            vec!["app_id=12345; session_id=98765; __pingwaf_clearance=tok"],
            values
        );
    }

    /// A custom `proxy_add_headers` rule that appends a Cookie field must
    /// still leave exactly one Cookie field on the upstream request.
    #[tokio::test]
    async fn test_upstream_request_filter_merges_added_cookie_header() {
        let toml = TEST_TOML.replace(
            "proxy_add_headers = [\"name:value\"]",
            "proxy_add_headers = [\"Cookie:extra=1\"]",
        );
        let server = new_server_from(&toml, None);
        let (mut session, _client) =
            new_duplex_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await;
        let mut upstream = RequestHeader::build("GET", b"/", None).unwrap();
        upstream.append_header("Cookie", "a=1").unwrap();
        upstream.append_header("Cookie", "b=2").unwrap();
        let mut ctx = Ctx::default();
        ctx.upstream.location_instance = server
            .location_provider
            .get("lo")
            .map(|location| location as Arc<dyn LocationInstance>);

        server
            .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
            .await
            .unwrap();

        let values: Vec<_> = upstream
            .headers
            .get_all("cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(vec!["a=1; b=2; extra=1"], values);
    }

    /// The connection is dead or stuck: nothing is written (the mock has no
    /// write expectation and panics on one), and the access log gets a 499.
    #[tokio::test]
    async fn test_dead_client_gets_no_error_page() {
        use pingora::ErrorType::*;
        let server = new_server();
        for error_type in
            [ConnectionClosed, ReadError, WriteError, WriteTimedout]
        {
            let mock_io = Builder::new()
                .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result = server
                .fail_to_proxy(
                    &mut session,
                    &pingora::Error::new_down(error_type),
                    &mut ctx,
                )
                .await;
            assert_eq!(499, result.error_code);
            assert_eq!(false, result.can_reuse_downstream);
            assert_eq!(
                Some(StatusCode::from_u16(499).unwrap()),
                ctx.state.status
            );
            assert_eq!(true, session.response_written().is_none());
        }
    }

    /// A downstream read timeout is the client's slowness: 408, with the
    /// page from the template.
    #[tokio::test]
    async fn test_read_timeout_gets_408_page() {
        let server = new_server();
        let (mut session, client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        let result = server
            .fail_to_proxy(
                &mut session,
                &pingora::Error::new_down(pingora::ErrorType::ReadTimedout),
                &mut ctx,
            )
            .await;
        assert_eq!(408, result.error_code);
        assert_eq!(Some(StatusCode::REQUEST_TIMEOUT), ctx.state.status);
        drop(session);
        let response = read_response(client).await;
        assert_eq!(
            true,
            response.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "{response}"
        );
        assert_eq!(
            true,
            response.contains("X-Pingap-EType: ReadTimedout\r\n"),
            "{response}"
        );
        assert_eq!(
            true,
            response.contains("Content-Type: text/html; charset=utf-8\r\n"),
            "{response}"
        );
    }

    /// Once a final header is out the rest of the response is not ours to
    /// replace: the status stays what the client saw, and no page is
    /// appended to the body.
    #[tokio::test]
    async fn test_no_error_page_after_response_started() {
        let server = new_server();
        let (mut session, client) =
            new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        let mut ctx = Ctx::default();
        let mut header = ResponseHeader::build(200, None).unwrap();
        header.insert_header("Content-Length", "100").unwrap();
        session
            .as_mut()
            .write_response_header(Box::new(header))
            .await
            .unwrap();
        ctx.state.status = Some(StatusCode::OK);
        let result = server
            .fail_to_proxy(
                &mut session,
                &pingora::Error::new_up(pingora::ErrorType::ReadError),
                &mut ctx,
            )
            .await;
        assert_eq!(502, result.error_code);
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        drop(session);
        let response = read_response(client).await;
        assert_eq!(
            true,
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "{response}"
        );
        assert_eq!(false, response.contains("ReadError"), "{response}");
    }

    #[test]
    fn public_etype_whitelists_builtin_and_collapses_custom() {
        use pingora::ErrorType;
        // Built-in types are echoed verbatim.
        assert_eq!(public_etype(&ErrorType::ConnectError), "ConnectError");
        assert_eq!(public_etype(&ErrorType::ReadTimedout), "ReadTimedout");
        assert_eq!(public_etype(&ErrorType::HTTPStatus(502)), "HTTPStatus");
        // Custom types return arbitrary strings through as_str() — they
        // must not leak into the client-facing header.
        assert_eq!(
            public_etype(&ErrorType::new("InternalPluginName")),
            "internal"
        );
        assert_eq!(
            public_etype(&ErrorType::new_code("SecretUpstream", 599)),
            "internal"
        );
    }

    #[test]
    fn public_error_message_never_echoes_internal_chain() {
        // The internal error chain can carry upstream addresses and cause
        // details; the public message must be a fixed, safe string.
        let sensitive = "upstream 10.0.0.7:8080 connect refused (cause: dns)";
        // Simulate what the render path sees: the mapping output derived
        // from the error type — never the error chain itself.
        let msg = public_error_message("ConnectError");
        assert!(!msg.contains("10.0.0.7"), "{msg}");
        assert!(!msg.contains(sensitive), "{msg}");
        assert_eq!(msg, "Upstream Unavailable");

        // Mapping coverage.
        assert_eq!(public_error_message("ConnectTimedout"), "Upstream Timeout");
        assert_eq!(
            public_error_message("ReadError"),
            "Upstream Connection Error"
        );
        assert_eq!(
            public_error_message("H2StreamError"),
            "Upstream Protocol Error"
        );
        // Unknown types fall back to the generic message.
        assert_eq!(
            public_error_message("SomethingNew"),
            "Internal Server Error"
        );
    }

    /// Builds a request header with `headers` installed.
    fn request_header_with(
        method: &str,
        headers: &[(&'static str, &'static str)],
    ) -> RequestHeader {
        let mut header = req_header_for(method, "/");
        for (name, value) in headers {
            header.insert_header(*name, *value).expect("valid header");
        }
        header
    }

    /// Injecting is the whole point of the feature, and every skipped case is
    /// one where a compressed body would be wrong or unusable.
    #[test]
    fn accept_encoding_is_injected_only_when_the_client_named_none() {
        let inject =
            |method: &str, headers: &[(&'static str, &'static str)]| {
                let header = request_header_with(method, headers);
                should_inject_accept_encoding(&header.method, &header.headers)
            };

        // No header at all, or an empty one: the client asked for nothing.
        assert!(inject("GET", &[]));
        assert!(inject("POST", &[("accept-encoding", "")]));
        assert!(inject("GET", &[("accept-encoding", "  ")]));
        // A client that named any encoding is taken at its word.
        assert!(!inject("GET", &[("accept-encoding", "gzip")]));
        assert!(!inject("GET", &[("accept-encoding", "identity")]));
        assert!(!inject("GET", &[("accept-encoding", "br, gzip")]));
        // No body to encode, no body to decode it for.
        assert!(!inject("HEAD", &[]));
        assert!(!inject("CONNECT", &[]));
        // A byte range of a gzip stream is useless to a client that cannot
        // decode it, and a tunnel has no body encoding.
        assert!(!inject("GET", &[("range", "bytes=0-99")]));
        assert!(!inject("GET", &[("upgrade", "websocket")]));
        assert!(!inject("GET", &[("sec-websocket-key", "dGhlIHNhbXBsZQ==")]));
    }

    /// `q=0` excludes the token, the rest of the weights accept it.
    #[test]
    fn gzip_is_read_out_of_the_client_accept_encoding() {
        let accepts = |raw: &str| {
            accepts_gzip(Some(
                &http::HeaderValue::from_str(raw).expect("valid header value"),
            ))
        };
        assert!(accepts("gzip"));
        assert!(accepts("GZIP"));
        assert!(accepts("x-gzip"));
        assert!(accepts("br, gzip"));
        assert!(accepts("gzip;q=0.5"));
        assert!(!accepts("gzip;q=0"));
        assert!(!accepts("gzip; q=0.0"));
        assert!(!accepts("br"));
        assert!(!accepts("*"));
        assert!(!accepts(""));
        assert!(!accepts_gzip(None));
    }

    /// The config value decides whether anything is injected at all.
    #[test]
    fn upstream_accept_encoding_config_is_parsed_conservatively() {
        // Unset is the documented default.
        assert_eq!(Some("gzip"), parse_upstream_accept_encoding(None));
        assert_eq!(Some("gzip"), parse_upstream_accept_encoding(Some("gzip")));
        assert_eq!(Some("gzip"), parse_upstream_accept_encoding(Some("GZIP")));
        // The empty string is the off switch.
        assert_eq!(None, parse_upstream_accept_encoding(Some("")));
        // A value that never went through the config validation still cannot
        // make the proxy inject an encoding it cannot undo.
        assert_eq!(None, parse_upstream_accept_encoding(Some("br")));
        assert_eq!(None, parse_upstream_accept_encoding(Some("gzip, br")));
    }

    /// Only a gzip body the proxy asked for reaches a client that cannot
    /// decode it.
    #[test]
    fn gzip_fallback_applies_only_to_an_injected_gzip_body() {
        let header = |status: u16, encoding: &str| {
            let mut header =
                ResponseHeader::build(status, None).expect("the header builds");
            header
                .insert_header("Content-Encoding", encoding)
                .expect("valid encoding");
            header
        };
        let injected = Ctx {
            upstream_accept_encoding_injected: true,
            ..Ctx::new()
        };
        assert!(should_decode_gzip(&injected, &header(200, "gzip")));
        assert!(should_decode_gzip(&injected, &header(200, "x-gzip")));

        // Nothing was injected: the origin's encoding is the client's own.
        assert!(!should_decode_gzip(&Ctx::new(), &header(200, "gzip")));
        // The client can decode it: pass it through untouched.
        let client_gzip = Ctx {
            upstream_accept_encoding_injected: true,
            client_accepts_gzip: true,
            ..Ctx::new()
        };
        assert!(!should_decode_gzip(&client_gzip, &header(200, "gzip")));
        // Encodings this proxy cannot undo.
        assert!(!should_decode_gzip(&injected, &header(200, "br")));
        assert!(!should_decode_gzip(&injected, &header(200, "gzip, br")));
        // Bodies that must keep the origin's framing.
        assert!(!should_decode_gzip(&injected, &header(206, "gzip")));
        assert!(!should_decode_gzip(&injected, &header(304, "gzip")));
        assert!(!should_decode_gzip(&injected, &header(204, "gzip")));
        // A declared length over the cap is refused before the headers go out.
        let mut big = header(200, "gzip");
        big.insert_header(
            "Content-Length",
            (MAX_GZIP_DECODE_BYTES + 1).to_string(),
        )
        .expect("valid length");
        assert!(!should_decode_gzip(&injected, &big));
    }

    /// After the rewrite the headers describe the plaintext: no encoding, no
    /// stale length or digest, a weak validator, `chunked` and a `Vary` that
    /// tells caches which body they stored.
    #[test]
    fn decode_headers_describe_the_plaintext() {
        let mut header = ResponseHeader::build(200, None).expect("builds");
        header.insert_header("Content-Encoding", "gzip").unwrap();
        header.insert_header("Content-Length", "123").unwrap();
        header.insert_header("ETag", "\"abc123\"").unwrap();
        header.insert_header("Content-MD5", "ZGVhZGJlZg==").unwrap();
        header.insert_header("Digest", "sha-256=x").unwrap();
        header.insert_header("Vary", "User-Agent").unwrap();
        decode_headers(&mut header);

        assert!(header.headers.get(CONTENT_ENCODING).is_none());
        assert!(header.headers.get(CONTENT_LENGTH).is_none());
        assert!(header.headers.get("Content-MD5").is_none());
        assert!(header.headers.get("Digest").is_none());
        assert_eq!(
            header
                .headers
                .get(ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("W/\"abc123\""),
            "the entity tag is weakened"
        );
        assert_eq!(
            header
                .headers
                .get(TRANSFER_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("chunked")
        );
        assert_eq!(
            header
                .headers
                .get(VARY)
                .and_then(|value| value.to_str().ok()),
            Some("User-Agent, Accept-Encoding"),
            "the origin's Vary is kept and extended"
        );

        // An already weak tag is left alone, and an existing
        // `Accept-Encoding` in `Vary` is not duplicated.
        let mut header = ResponseHeader::build(200, None).expect("builds");
        header.insert_header("ETag", "W/\"abc\"").unwrap();
        header.insert_header("Vary", "Accept-Encoding").unwrap();
        decode_headers(&mut header);
        assert_eq!(
            header
                .headers
                .get(ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("W/\"abc\"")
        );
        assert_eq!(
            header
                .headers
                .get(VARY)
                .and_then(|value| value.to_str().ok()),
            Some("Accept-Encoding")
        );

        // A response without `Vary` gains one.
        let mut header = ResponseHeader::build(200, None).expect("builds");
        decode_headers(&mut header);
        assert_eq!(
            header
                .headers
                .get(VARY)
                .and_then(|value| value.to_str().ok()),
            Some("Accept-Encoding")
        );
    }

    /// The header rewrite and the body handler are installed together, and
    /// only for the response that needs them.
    #[test]
    fn fallback_decoder_is_registered_for_a_client_that_cannot_decode() {
        let server = new_server();
        let mut header = ResponseHeader::build(200, None).expect("builds");
        header.insert_header("Content-Encoding", "gzip").unwrap();

        let mut ctx = Ctx {
            upstream_accept_encoding_injected: true,
            ..Ctx::new()
        };
        server.apply_upstream_gzip_fallback(&mut ctx, &mut header);
        assert!(ctx.upstream_gzip_decoded);
        assert!(
            ctx.get_modify_body_handler(GZIP_DECODE_HANDLER).is_some(),
            "the body handler has to be registered, the headers alone are not \
             enough"
        );
        assert!(header.headers.get(CONTENT_ENCODING).is_none());

        // A client that can decode gzip gets the origin bytes untouched and no
        // handler at all.
        let mut header = ResponseHeader::build(200, None).expect("builds");
        header.insert_header("Content-Encoding", "gzip").unwrap();
        header.insert_header("Content-Length", "42").unwrap();
        let mut ctx = Ctx {
            upstream_accept_encoding_injected: true,
            client_accepts_gzip: true,
            ..Ctx::new()
        };
        server.apply_upstream_gzip_fallback(&mut ctx, &mut header);
        assert!(!ctx.upstream_gzip_decoded);
        assert!(ctx.get_modify_body_handler(GZIP_DECODE_HANDLER).is_none());
        assert_eq!(
            header
                .headers
                .get(CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip"),
            "a decodable client keeps the zero-decompression path"
        );
    }

    /// Compresses `data` with gzip, what an origin would send.
    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        );
        encoder.write_all(data).expect("the fixture compresses");
        encoder.finish().expect("the fixture compresses")
    }

    /// A `Session` the body handler ignores; the trait only takes one for
    /// plugins that read the request.
    fn body_session() -> Session {
        Session::new_h1(Box::new(Builder::new().build()))
    }

    /// Runs the handler over `chunks`, the last one at end of stream, and
    /// returns what reached the client. A handler `Err` aborts the run, which
    /// is what pingora does to the live response.
    fn decode_body(
        decoder: &mut GzipBodyDecoder,
        chunks: &[(bytes::Bytes, bool)],
    ) -> Vec<bytes::Bytes> {
        let session = body_session();
        let mut emitted = Vec::new();
        for (chunk, end_of_stream) in chunks {
            let mut body = Some(chunk.clone());
            decoder
                .handle(&session, &mut body, *end_of_stream)
                .expect("the body is handled");
            if let Some(data) = body {
                emitted.push(data);
            }
        }
        emitted
    }

    /// The origin's gzip body reaches the client as the plaintext it wraps,
    /// whether it arrives in one piece or in several.
    #[test]
    fn gzip_body_is_decoded_into_plaintext() {
        let raw = gzip(b"pingwaf gzip fallback");
        let mut decoder = GzipBodyDecoder::new();
        let emitted = decode_body(
            &mut decoder,
            &[(bytes::Bytes::copy_from_slice(&raw), true)],
        );
        assert_eq!(
            vec![bytes::Bytes::from_static(b"pingwaf gzip fallback")],
            emitted
        );

        // Chunked: nothing is emitted before the stream ends, and the decoded
        // plaintext still arrives whole.
        let raw = gzip(&vec![b'a'; 300 * 1024]);
        let mut decoder = GzipBodyDecoder::new();
        let chunks: Vec<(bytes::Bytes, bool)> = raw
            .chunks(64 * 1024)
            .enumerate()
            .map(|(index, chunk)| {
                let end = index + 1 == raw.chunks(64 * 1024).count();
                (bytes::Bytes::copy_from_slice(chunk), end)
            })
            .collect();
        let emitted = decode_body(&mut decoder, &chunks);
        assert_eq!(1, emitted.len(), "one body goes out at the end");
        assert_eq!(300 * 1024, emitted[0].len());
        assert!(emitted[0].iter().all(|byte| *byte == b'a'));
    }

    /// A body that claims gzip but does not decode terminates the response:
    /// the compressed bytes never go out as a body the headers describe as
    /// plaintext.
    #[test]
    fn gzip_decode_failure_terminates_the_response() {
        let raw = vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0xff];
        let mut decoder = GzipBodyDecoder::new();
        let session = body_session();
        let mut body = Some(bytes::Bytes::copy_from_slice(&raw));
        let result = decoder.handle(&session, &mut body, true);
        assert!(result.is_err(), "the failure must abort, not emit");
        assert!(body.is_none(), "the corrupted bytes are dropped, not sent");
    }

    /// A gzip body that would expand past the cap terminates the response
    /// instead of forwarding the compressed bytes: the cap is what stops a
    /// few kilobytes of gzip from becoming a memory lever.
    #[test]
    fn gzip_body_over_the_decode_cap_terminates_the_response() {
        let raw = gzip(&vec![0u8; MAX_GZIP_DECODE_BYTES + 1024]);
        assert!(
            raw.len() < MAX_GZIP_DECODE_BYTES,
            "the fixture must fit the buffer cap to isolate the decoded one"
        );
        let mut decoder = GzipBodyDecoder::new();
        let session = body_session();
        let mut body = Some(bytes::Bytes::copy_from_slice(&raw));
        let result = decoder.handle(&session, &mut body, true);
        assert!(result.is_err(), "the cap must abort, not emit");
        assert!(body.is_none(), "the compressed bytes are dropped");
    }

    /// A chunked body with no `Content-Length` to check up front terminates
    /// the response the moment its buffered bytes cross the cap: half a
    /// compressed stream is never pushed onto the wire.
    #[test]
    fn chunked_gzip_body_terminates_at_the_cap() {
        let mut decoder = GzipBodyDecoder::new();
        let session = body_session();
        let chunk = bytes::Bytes::from(vec![b'z'; 5 * 1024 * 1024]);

        // First chunk fits, nothing is emitted while streaming.
        let mut body = Some(chunk.clone());
        assert!(decoder.handle(&session, &mut body, false).is_ok());
        assert!(body.is_none(), "buffered, not emitted");

        // The second chunk crosses the cap: the response aborts.
        let mut body = Some(chunk);
        let result = decoder.handle(&session, &mut body, false);
        assert!(result.is_err(), "the cap must abort, not emit");
        assert!(body.is_none(), "the buffered bytes are dropped");
    }
}
