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

//! Request head validation, trusted address resolution and location matching.

use super::{Result, Server};

use crate::LOG_TARGET;
use pingap_core::new_internal_error;
use pingap_core::{Ctx, LocationInstance, PluginStep, ensure_client_ip};
use pingora::http::RequestHeader;
use pingora::modules::http::grpc_web::GrpcWebBridge;
use pingora::proxy::Session;
use std::net::IpAddr;
use tracing::debug;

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
pub(super) fn host_is_optional(header: &RequestHeader) -> bool {
    host_is_optional_parts(header.version, header.uri.path())
}

pub(super) fn host_is_optional_parts(
    version: http::Version,
    path: &str,
) -> bool {
    if matches!(version, http::Version::HTTP_09 | http::Version::HTTP_10) {
        return true;
    }
    HOST_OPTIONAL_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}
impl Server {
    #[inline]
    pub(super) async fn find_and_apply_location(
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
}
