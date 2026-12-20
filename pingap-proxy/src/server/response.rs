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

//! Origin header accounting, response plugins and client-facing headers.

use super::{Server, get_latency, get_start_time};

use crate::LOG_TARGET;
#[cfg(feature = "tracing")]
use crate::tracing::{inject_telemetry_headers, set_otel_upstream_attrs};
use http::StatusCode;
use pingap_core::Ctx;
use pingap_core::HTTP_HEADER_NAME_X_REQUEST_ID;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use scopeguard::defer;
use tracing::debug;

use super::gateway;
use super::server_header::apply_server_header;

impl Server {
    pub(super) async fn prepare_client_response(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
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
        if ctx.state.llm_gateway {
            gateway::prepare_response(
                ctx,
                session.req_header().version,
                upstream_response,
            )?;
        }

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

    pub(super) fn observe_upstream_response(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        debug!(target: LOG_TARGET, "--> upstream response filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream response filter"););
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
        if !ctx.state.llm_gateway {
            self.prepare_origin_encoding(
                ctx,
                upstream_response,
                session.req_header().version,
            )?;
        }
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
    pub(super) fn forward_upstream_chunk(
        &self,
        session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> pingora::Result<Option<std::time::Duration>> {
        debug!(target: LOG_TARGET, "--> upstream response body filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream response body filter"););

        // Ahead of the plugins: they have to see the plaintext this produces.
        self.decode_origin_chunk(session, ctx, body, end_of_stream)?;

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
}
