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

//! Shared proxy state, public types and entry points.

use crate::ErrorTemplate;
use crate::ServerLocationsProvider;
use bytes::BytesMut;
use pingap_certificate::CertificateProvider;
use pingap_config::ConfigManager;
use pingap_core::PluginProvider;
use pingap_location::LocationProvider;
use pingap_logger::Parser;
#[cfg(feature = "tracing")]
use pingap_performance::Prometheus;
use pingap_upstream::UpstreamProvider;
use pingora::listeners::TcpSocketOptions;
use pingora::proxy::HttpProxy;
use pingora::services::listening::Service;
use snafu::Snafu;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU64};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;

mod cache_policy;
mod encoding;
mod failure;
mod gateway;
mod hooks;
mod listener;
mod logging;
mod plugins;
mod request;
mod response;
mod routing;
mod server_header;
mod upstream;

pub use failure::error_response_header;
pub use routing::MAX_SINGLE_REQUEST_HEADER_BYTES;
pub use server_header::{DEFAULT_SERVER_HEADER, set_server_header_provider};

#[cfg(test)]
mod tests;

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

/// Carried from one HTTP/1 request to the next on the same downstream
/// connection; its presence is the whole message.
struct KeepaliveReuse;

/// Core HTTP proxy server implementation that handles request processing, caching, and monitoring.
/// Manages server configuration, connection lifecycle, and integration with various modules.
pub struct Server {
    pub site_proxy_trust: Option<fn(&str) -> pingap_core::ProxyTrust>,
    /// Resolve API privacy and error handling before the early request plugins.
    pub site_api_route: Option<fn(&str, &str, &str) -> bool>,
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

const MODULE_GRPC_WEB: &str = "grpc-web";
