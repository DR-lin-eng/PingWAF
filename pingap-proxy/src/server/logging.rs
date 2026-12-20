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

//! Finalize counters, telemetry, access logging and connection state.

use super::Server;

use crate::LOG_TARGET;
#[cfg(feature = "tracing")]
use crate::tracing::set_otel_request_attrs;
use bstr::ByteSlice;
use pingap_core::{CompressionStat, Ctx};
#[cfg(feature = "tracing")]
use pingap_otel::trace::Span;
use pingap_performance::end_request;
use pingora::modules::http::compression::ResponseCompression;
use pingora::proxy::Session;
use scopeguard::defer;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, error, info};

/// Access-log lines dropped because the async logger channel was full.
static ACCESS_LOG_DROPPED: AtomicU64 = AtomicU64::new(0);
impl Server {
    /// Performs request logging and cleanup after request completion.
    /// Handles:
    /// - Request counting cleanup
    /// - Compression statistics
    /// - Prometheus metrics
    /// - OpenTelemetry span completion
    /// - Access logging
    pub(super) fn finish_request(&self, session: &mut Session, ctx: &mut Ctx) {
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
