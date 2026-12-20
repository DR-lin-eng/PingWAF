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

//! Server construction, HTTP/2 settings, TLS and listener registration.

use super::{AppContext, Error, Result, Server, ServerServices};

use crate::{ErrorTemplate, LOG_TARGET, ServerConf};
use pingap_certificate::{GlobalCertificate, TlsSettingParams};
use pingap_core::BackgroundTask;
use pingap_logger::{Parser, parse_access_log_directive};
#[cfg(feature = "tracing")]
use pingap_performance::{new_prometheus, new_prometheus_push_service};
use pingora::apps::HttpServerOptions;
#[cfg(feature = "tracing")]
use pingora::connectors::ConnectorOptions;
use pingora::listeners::TcpSocketOptions;
use pingora::protocols::http::v2::server::{H2Options, default_h2_options};
use pingora::proxy::ProxyServiceBuilder;
use pingora::server::configuration;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU64};
#[cfg(feature = "tracing")]
use tracing::error;
use tracing::{debug, info};

use super::encoding::parse_upstream_accept_encoding;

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
            site_api_route: None,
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
    pub(super) fn new_h2_options(&self) -> Option<H2Options> {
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
}
