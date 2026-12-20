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

use super::{Error, get_bool_conf, get_hash_key, get_int_conf, get_str_conf};
use async_trait::async_trait;
use http::HeaderValue;
use http::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE,
};
use pingap_config::PluginConf;
use pingap_core::encoding::{
    Coding, Preferences, no_transform, transform_headers, vary_accept_encoding,
};
use pingap_core::{
    Ctx, Plugin, PluginStep, RequestPluginResult, ResponseBodyPluginResult,
    ResponsePluginResult,
};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::compression::ResponseCompression;
use pingora::proxy::Session;
use std::borrow::Cow;
use std::str::FromStr;
use std::sync::LazyLock;
use tracing::debug;

type Result<T, E = Error> = std::result::Result<T, E>;

// Pingora 0.9 selects its first recognized coding. Its request filter
// appends the client's list after EarlyRequest. Supply the negotiated
// choice to that module first, without rewriting any client headers.
static PREFERRED: LazyLock<[RequestHeader; 3]> = LazyLock::new(|| {
    Coding::PRIORITY.map(|coding| {
        let mut header = RequestHeader::build("GET", b"/", Some(1))
            .expect("static compression request");
        header
            .insert_header(ACCEPT_ENCODING, coding.as_str())
            .expect("static encoding");
        header
    })
});

const UPSTREAM_RESPONSE_COMPRESS_MODE: &str = "upstream";

const PLUGIN_ID: &str = "_compress_";

mod encoder;
use encoder::Compressor;
pub use encoder::encode_asset;

const DOWNSTREAM_BR: &str = "pingap.compression.br";

/// Plugin for handling HTTP response compression
/// Supports multiple compression algorithms with configurable compression levels
pub struct Compression {
    // Zero disables a codec. The HTTP Zstd window restricts the maximum level.
    gzip_level: u32,
    br_level: u32,
    zstd_level: u32,
    // Flag indicating if any compression algorithm is enabled (any level > 0)
    support_compression: bool,
    // Optional setting to control decompression of incoming requests
    decompression: Option<bool>,
    // Defines when this plugin runs in the request processing pipeline
    plugin_step: PluginStep,
    // Response mode or upstream response mode
    mode: String,
    // Minimum length of the response body to be compressed, only for upstream response mode
    min_length: u64,
    // Unique identifier for caching and tracking plugin instances
    hash_value: String,
}

// Implementation to create Compression from configuration
impl TryFrom<&PluginConf> for Compression {
    type Error = Error;

    /// Attempts to create a Compression instance from plugin configuration
    ///
    /// # Arguments
    /// * `value` - Plugin configuration containing compression settings
    ///
    /// # Returns
    /// * `Result<Self>` - Configured compression plugin or error
    ///
    /// # Configuration Options
    /// * `gzip_level` - Compression level for gzip (0-9)
    /// * `br_level` - Compression level for brotli (0-11)
    /// * `zstd_level` - Compression level for zstd (0-19)
    /// * `decompression` - Optional boolean to control request decompression
    fn try_from(value: &PluginConf) -> Result<Self> {
        // Generate unique hash for this configuration
        let hash_value = get_hash_key(value);

        // Parse optional decompression setting
        let mut decompression = None;
        if value.contains_key("decompression") {
            decompression = Some(get_bool_conf(value, "decompression"));
        }

        // Get compression levels from configuration
        let gzip_level = get_int_conf(value, "gzip_level").clamp(0, 9) as u32;
        let br_level = get_int_conf(value, "br_level").clamp(0, 11) as u32;
        // Levels 20–22 can require windows larger than the HTTP maximum
        // (RFC 9659). The pinned Pingora encoder uses level defaults.
        let zstd_level = get_int_conf(value, "zstd_level").clamp(0, 19) as u32;
        let mode = get_str_conf(value, "mode");

        // Enable compression if any algorithm has a non-zero level
        let support_compression = gzip_level + br_level + zstd_level > 0;

        let min_length = get_int_conf(value, "min_length").max(0) as u64;

        let params = Self {
            hash_value,
            gzip_level,
            br_level,
            zstd_level,
            decompression,
            support_compression,
            mode,
            min_length,
            // Plugin runs during early request phase
            plugin_step: PluginStep::EarlyRequest,
        };

        Ok(params)
    }
}

impl Compression {
    /// Creates a new Compression plugin instance from the provided configuration
    ///
    /// # Arguments
    /// * `params` - Plugin configuration containing compression settings
    ///
    /// # Returns
    /// * `Result<Self>` - New compression plugin instance or error
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(params = params.to_string(), "new compression plugin");
        Self::try_from(params)
    }
    fn choose(&self, session: &Session) -> Option<(Coding, u32)> {
        let preferences =
            Preferences::from_headers(&session.req_header().headers);
        let level = |coding| match coding {
            Coding::Zstd => self.zstd_level,
            Coding::Brotli => self.br_level,
            Coding::Gzip => self.gzip_level,
        };
        preferences
            .select(|coding| level(coding) > 0)
            .map(|coding| (coding, level(coding)))
    }
}

fn skip_transform(session: &Session, response: &ResponseHeader) -> bool {
    let request = session.req_header();
    if matches!(request.method, http::Method::HEAD | http::Method::CONNECT)
        || request.headers.contains_key(http::header::RANGE)
        || request.headers.contains_key(http::header::UPGRADE)
        || request
            .headers
            .contains_key(http::header::SEC_WEBSOCKET_KEY)
        || matches!(response.status.as_u16(), 204..=206 | 304)
        || response.headers.contains_key(CONTENT_RANGE)
        || no_transform(&response.headers)
        || no_transform(&request.headers)
    {
        return true;
    }
    response
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|s| s.split(';').next())
        .is_some_and(|mime| {
            [
                "text/event-stream",
                "application/x-ndjson",
                "application/ndjson",
                "application/json-seq",
            ]
            .iter()
            .any(|expected| mime.trim().eq_ignore_ascii_case(expected))
        })
}

/// Turns the downstream compressor off for this response.
///
/// Used for responses that must be passed through byte-for-byte: a range
/// response (Pingora has already selected the range), a `no-transform`
/// response, and a long-lived event stream.
fn disable_compression(session: &mut Session) {
    if let Some(compression) = session
        .downstream_modules_ctx
        .get_mut::<ResponseCompression>()
        && compression.is_header_phase()
    {
        compression.adjust_level(0);
        compression.adjust_decompression(false);
    }
}

#[async_trait]
impl Plugin for Compression {
    /// Returns the unique hash key for this plugin instance
    /// Used for caching and identifying plugin configurations
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    /// Select once for the downstream filter or the upstream cache variant.
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step || ctx.state.llm_gateway {
            return Ok(RequestPluginResult::Skipped);
        }
        let choice = self
            .support_compression
            .then(|| self.choose(session))
            .flatten();
        if self.mode == UPSTREAM_RESPONSE_COMPRESS_MODE
            && let Some((coding, _)) = choice
        {
            ctx.push_cache_key(coding.as_str().to_owned());
        }
        let Some(compression) = session
            .downstream_modules_ctx
            .get_mut::<ResponseCompression>()
        else {
            return Ok(RequestPluginResult::Skipped);
        };
        if self.decompression.unwrap_or_default() {
            compression.adjust_decompression(true);
        }
        if self.mode == UPSTREAM_RESPONSE_COMPRESS_MODE {
            return Ok(RequestPluginResult::Skipped);
        }
        let Some((coding, level)) = choice else {
            return Ok(RequestPluginResult::Skipped);
        };
        if coding == Coding::Brotli {
            // The Pingora writer flushes but does not close the Brotli
            // stream. Remember the negotiated choice before any rewrites.
            ctx.features
                .get_or_insert_default()
                .plugin_state
                .get_or_insert_default()
                .insert(DOWNSTREAM_BR, Box::new(level));
        }
        compression.adjust_algorithm_level(coding.algorithm(), level);
        compression.request_filter(&PREFERRED[coding as usize]);
        Ok(RequestPluginResult::Continue)
    }

    async fn handle_response(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        if ctx.state.llm_gateway {
            disable_compression(session);
            return Ok(ResponsePluginResult::Unchanged);
        }
        if !self.support_compression
            || self.mode == UPSTREAM_RESPONSE_COMPRESS_MODE
            || response.status.is_informational()
        {
            return Ok(ResponsePluginResult::Unchanged);
        }

        if skip_transform(session, response) {
            disable_compression(session);
            return Ok(ResponsePluginResult::Unchanged);
        }
        if let Some(level) = ctx
            .features
            .as_mut()
            .and_then(|f| f.plugin_state.as_mut())
            .and_then(|s| s.remove(DOWNSTREAM_BR))
            .and_then(|v| v.downcast::<u32>().ok())
            && !response.headers.contains_key(CONTENT_ENCODING)
        {
            disable_compression(session);
            if encoder::brotli_eligible(response) {
                let handler = Compressor::new(Coding::Brotli, *level)?;
                transform_headers(response, session.req_header().version)?;
                response.insert_header(CONTENT_ENCODING, "br")?;
                ctx.add_modify_body_handler(DOWNSTREAM_BR, Box::new(handler));
                return Ok(ResponsePluginResult::Modified);
            }
        }
        // Plain variants vary too. A cache hit must not make the first
        // client's encoding apply to subsequent requests.
        if response.headers.contains_key(CONTENT_TYPE)
            && vary_accept_encoding(response)?
        {
            return Ok(ResponsePluginResult::Modified);
        }
        Ok(ResponsePluginResult::Unchanged)
    }

    fn handle_response_body(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        if self.mode == UPSTREAM_RESPONSE_COMPRESS_MODE {
            return Ok(ResponseBodyPluginResult::Unchanged);
        }
        encoder::apply(DOWNSTREAM_BR, session, ctx, body, end)
    }

    fn handle_upstream_response(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        if ctx.state.llm_gateway
            || !self.support_compression
            || self.mode != UPSTREAM_RESPONSE_COMPRESS_MODE
        {
            return Ok(ResponsePluginResult::Unchanged);
        }
        if upstream_response.status.is_informational()
            || skip_transform(session, upstream_response)
            || upstream_response.headers.contains_key(CONTENT_ENCODING)
            || !upstream_response
                .headers
                .get(CONTENT_TYPE)
                .is_some_and(is_compressible_content_type)
        {
            return Ok(ResponsePluginResult::Unchanged);
        }
        let Some((coding, level)) = self.choose(session) else {
            return Ok(if vary_accept_encoding(upstream_response)? {
                ResponsePluginResult::Modified
            } else {
                ResponsePluginResult::Unchanged
            });
        };
        if self.min_length > 0 {
            let is_too_small = upstream_response
                .headers
                .get(CONTENT_LENGTH)
                .and_then(|header| header.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .map(|content_length| content_length < self.min_length)
                .unwrap_or(false);

            if is_too_small {
                return Ok(ResponsePluginResult::Unchanged);
            }
        }

        let handler = Compressor::new(coding, level)?;
        transform_headers(upstream_response, session.req_header().version)?;
        upstream_response.insert_header(CONTENT_ENCODING, coding.as_str())?;
        ctx.add_modify_body_handler(PLUGIN_ID, Box::new(handler));
        Ok(ResponsePluginResult::Modified)
    }

    fn handle_upstream_response_body(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        if self.mode != UPSTREAM_RESPONSE_COMPRESS_MODE {
            return Ok(ResponseBodyPluginResult::Unchanged);
        }
        encoder::apply(PLUGIN_ID, session, ctx, body, end_of_stream)
    }
}

fn is_compressible_content_type(content_type: &HeaderValue) -> bool {
    let Ok(content_type) = content_type.to_str() else {
        return false;
    };
    let Ok(mime) = mime_guess::Mime::from_str(content_type) else {
        return false;
    };
    match mime.essence_str() {
        "application/json" | "application/xml" | "text/html" => true,
        _ => mime.type_() == "text",
    }
}

register_plugin!("compression", Compression);

#[cfg(test)]
mod tests;
