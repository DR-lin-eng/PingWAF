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

//! Plugin invocation and request/response body hook ordering.

use super::Server;

use crate::LOG_TARGET;
use pingap_core::new_internal_error;
use pingap_core::{
    Ctx, PluginStep, RequestPluginResult, ResponseBodyPluginResult,
    ResponsePluginResult,
};
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use std::time::Instant;
use tracing::debug;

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
}
