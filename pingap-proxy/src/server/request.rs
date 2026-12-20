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

//! Request lifecycle, built-in endpoints, rewrites and wire size limits.

use super::Server;

use crate::LOG_TARGET;
#[cfg(feature = "tracing")]
use crate::tracing::initialize_telemetry;
use bytes::Bytes;
use pingap_acme::handle_lets_encrypt;
#[cfg(feature = "tracing")]
use pingap_core::HttpResponse;
use pingap_core::get_digest_detail;
use pingap_core::new_internal_error;
use pingap_core::{Ctx, PluginStep, RequestPluginResult};
use pingap_performance::accept_request;
use pingora::proxy::Session;
use scopeguard::defer;
use std::sync::atomic::Ordering;
use tracing::debug;

impl Server {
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
    pub(super) fn initialize_context(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) {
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
    pub(super) async fn handle_acme_challenge(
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

    /// Handles early request processing before main request handling.
    /// Key responsibilities:
    /// - Sets up connection tracking and metrics
    /// - Records timing information
    /// - Initializes OpenTelemetry tracing
    /// - Matches request to location configuration
    /// - Validates request parameters
    /// - Initializes compression and gRPC modules if needed
    pub(super) async fn begin_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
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
            initialize_telemetry(&self.name, session, ctx, self.site_api_route);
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
    pub(super) async fn dispatch_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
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
        // ACME HTTP challenge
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

    /// Filters request body chunks before sending upstream.
    /// Tracks payload size and enforces size limits.
    pub(super) async fn forward_request_chunk(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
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
}
