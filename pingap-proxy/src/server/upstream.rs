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

//! Origin selection, connection retries and outgoing request headers.

use super::{Server, get_start_time};

use crate::{LOG_TARGET, set_append_proxy_headers};
use http::header::ACCEPT_ENCODING;
use pingap_core::Ctx;
use pingap_core::new_internal_error;
#[cfg(feature = "tracing")]
use pingap_otel::{KeyValue, trace::Span};
use pingap_upstream::{Upstream, UpstreamProvider};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use pingora::upstreams::peer::{HttpPeer, Peer};
use scopeguard::defer;
use std::sync::Arc;
use tracing::debug;

use super::encoding::{accepts_gzip, should_inject_accept_encoding};
use super::gateway;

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
impl Server {
    /// Selects and configures the upstream peer to proxy to.
    /// Handles upstream connection pooling and health checking.
    pub(super) async fn select_peer(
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

    pub(super) fn retry_connection(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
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
    pub(super) fn prepare_upstream_request(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        debug!(target: LOG_TARGET, "--> upstream request filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream request filter"););
        set_append_proxy_headers(session, ctx, upstream_request);
        // Defensive repeat: custom proxy headers or a plugin may have added
        // another `Cookie` field after ingress normalization.
        pingap_core::merge_cookie_headers(upstream_request);
        // Record what the client asked for *before* touching the header: the
        // response path needs both facts (was the encoding the proxy's own
        // request, and can the client decode it) to know whether it owes the
        // client a plaintext body.
        let client = session.req_header();
        ctx.client_accepts_gzip = client
            .headers
            .get_all(ACCEPT_ENCODING)
            .iter()
            .any(|v| accepts_gzip(Some(v)));
        ctx.client_accepts_zstd =
            pingap_core::encoding::Preferences::from_headers(&client.headers)
                .explicitly_accepts(pingap_core::encoding::Coding::Zstd);
        ctx.upstream_accept_encoding_injected = false;
        if ctx.state.llm_gateway {
            gateway::prepare_request(upstream_request)?;
        } else if let Some(encoding) = self.upstream_accept_encoding
            && should_inject_accept_encoding(&client.method, &client.headers)
        {
            // Injected on the copy of the request that goes upstream, never on
            // the session's own header: the access log, the cache key and the
            // plugins keep seeing the client's request.
            upstream_request.insert_header(ACCEPT_ENCODING, encoding)?;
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
            location.rewrite_upstream_path(upstream_request);
        }
        Ok(())
    }
}
