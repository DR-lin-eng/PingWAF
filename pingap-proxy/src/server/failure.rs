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

//! Map proxy failures to a safe response before any final headers are sent.

use super::Server;

use crate::LOG_TARGET;
use ahash::AHashMap;
use bytes::Bytes;
use http::StatusCode;
use pingap_core::Ctx;
use pingap_core::HttpResponse;
use pingora::http::ResponseHeader;
use pingora::protocols::http::error_resp;
use pingora::proxy::FailToProxy;
use pingora::proxy::Session;
use scopeguard::defer;
use std::sync::LazyLock;
use tracing::{debug, error, info};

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
pub(super) fn public_etype(etype: &pingora::ErrorType) -> &'static str {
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
pub(super) fn public_error_message(error_type: &str) -> &'static str {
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
pub(super) fn classify_proxy_error(e: &pingora::Error) -> (u16, bool) {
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
impl Server {
    /// Preserve any response already on the wire. For an open client with
    /// no response, send the gateway error or the listener's error template.
    pub(super) async fn respond_to_failure(
        &self,
        session: &mut Session,
        e: &pingora::Error,
        ctx: &mut Ctx,
    ) -> FailToProxy {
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
        if ctx.state.request_id.is_none()
            && self
                .site_api_route
                .is_some_and(|matches| matches(&host, method, path))
        {
            ctx.state.llm_gateway = true;
        }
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
        let request_id = ctx.state.request_id.as_deref().unwrap_or_default();
        let buf = if ctx.state.llm_gateway {
            let _ = resp.insert_header(http::header::CACHE_CONTROL, "no-store");
            HttpResponse::api_error_body(code, request_id)
        } else {
            Bytes::from(self.error_template.render(
                pingap_util::get_pkg_version(),
                public_error_message(error_type),
                error_type,
                request_id,
                &code.to_string(),
            ))
        };
        let content_type =
            if ctx.state.llm_gateway || self.error_template.is_json() {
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
}
