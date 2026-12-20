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

use super::{
    Error, accepts_encoding, get_bool_conf, get_hash_key, get_int_conf,
    get_str_conf,
};
use async_trait::async_trait;
use http::HeaderValue;
use http::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, TRANSFER_ENCODING, VARY,
};
use pingap_config::PluginConf;
use pingap_core::HTTP_HEADER_TRANSFER_CHUNKED;
use pingap_core::{
    Ctx, ModifyResponseBody, Plugin, PluginStep, RequestPluginResult,
    ResponseBodyPluginResult, ResponsePluginResult, new_internal_error,
};
use pingora::cache::cache_control::{CacheControl, DirectiveKey};
use pingora::http::ResponseHeader;
use pingora::modules::http::compression::ResponseCompression;
use pingora::protocols::http::compression::{Algorithm, Encode};
use pingora::proxy::Session;
use std::borrow::Cow;
use std::str::FromStr;
use tracing::debug;

type Result<T, E = Error> = std::result::Result<T, E>;

// Constants defining supported compression algorithm identifiers
const ZSTD: &str = "zstd"; // Zstandard compression
const BR: &str = "br"; // Brotli compression
const GZIP: &str = "gzip"; // Gzip compression

const UPSTREAM_RESPONSE_COMPRESS_MODE: &str = "upstream";

const PLUGIN_ID: &str = "_compress_";

struct Compressor {
    compressor: Box<dyn Encode + Send + Sync>,
}

impl Compressor {
    fn new(algorithm: Algorithm, level: u32) -> pingora::Result<Self> {
        let compressor = algorithm.compressor(level).ok_or_else(|| {
            new_internal_error(
                500,
                format!(
                    "Compress algorithm {} is not supported",
                    algorithm.as_str()
                ),
            )
        })?;
        Ok(Self { compressor })
    }
}

impl ModifyResponseBody for Compressor {
    fn handle(
        &mut self,
        _session: &Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        // if body is some, replace it with the compressed data
        // the compress data will be buffer, so it may be empty some times
        let input_data =
            body.as_ref().map(|data| data.as_ref()).unwrap_or_default();
        let data = self
            .compressor
            .as_mut()
            .encode(input_data, end_of_stream)
            .map_err(|e| new_internal_error(500, e))?;
        *body = Some(data);
        Ok(())
    }
    fn name(&self) -> &str {
        "compression"
    }
}

/// Plugin for handling HTTP response compression
/// Supports multiple compression algorithms with configurable compression levels
pub struct Compression {
    // Compression levels for each algorithm (0-9 for gzip, 0-11 for brotli, 0-22 for zstd)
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
    /// * `zstd_level` - Compression level for zstd (0-22)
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
        let gzip_level = get_int_conf(value, "gzip_level").min(9) as u32;
        let br_level = get_int_conf(value, "br_level").min(11) as u32;
        let zstd_level = get_int_conf(value, "zstd_level").min(22) as u32;
        let mode = get_str_conf(value, "mode");

        // Enable compression if any algorithm has a non-zero level
        let support_compression = gzip_level + br_level + zstd_level > 0;

        let min_length = get_int_conf(value, "min_length") as u64;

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
    fn get_compress_level(&self, session: &Session) -> (u32, u32, u32) {
        // Extract and validate Accept-Encoding header
        let header = session.req_header();
        let Some(accept_encoding) = header.headers.get(ACCEPT_ENCODING) else {
            return (0, 0, 0);
        };
        let accept_encoding = accept_encoding.to_str().unwrap_or_default();
        if accept_encoding.is_empty() {
            return (0, 0, 0);
        }

        // Select compression algorithm based on priority and client support
        // Priority: zstd > br > gzip
        //
        // The match is on token boundaries and honours `q=0`, so `x-gzip` does
        // not enable gzip and `gzip;q=0` is not treated as accepted.
        let mut zstd_level = 0;
        let mut br_level = 0;
        let mut gzip_level = 0;
        if self.zstd_level > 0 && accepts_encoding(accept_encoding, ZSTD) {
            zstd_level = self.zstd_level;
        }
        if self.br_level > 0 && accepts_encoding(accept_encoding, BR) {
            br_level = self.br_level;
        }
        if self.gzip_level > 0 && accepts_encoding(accept_encoding, GZIP) {
            gzip_level = self.gzip_level;
        }
        (zstd_level, br_level, gzip_level)
    }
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

    /// Processes incoming HTTP requests to configure response compression
    ///
    /// # Arguments
    /// * `step` - Current plugin processing step
    /// * `session` - HTTP session containing request/response data
    /// * `_ctx` - Ctx context (unused)
    ///
    /// # Returns
    /// * `pingora::Result<Option<HttpResponse>>` - None if successful, or HTTP response on error
    ///
    /// # Processing Steps
    /// 1. Validates plugin should run at current step
    /// 2. Checks if compression is enabled
    /// 3. Examines client's Accept-Encoding header
    /// 4. Selects best compression algorithm
    /// 5. Configures compression settings in session context
    #[inline]
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if ctx.state.llm_gateway {
            return Ok(RequestPluginResult::Skipped);
        }
        if step == PluginStep::EarlyRequest {
            if self.mode == UPSTREAM_RESPONSE_COMPRESS_MODE {
                let (zstd_level, br_level, gzip_level) =
                    self.get_compress_level(session);
                let key = if zstd_level > 0 {
                    ZSTD
                } else if br_level > 0 {
                    BR
                } else if gzip_level > 0 {
                    GZIP
                } else {
                    ""
                };
                if !key.is_empty() {
                    ctx.push_cache_key(key.to_string());
                }
            }
            if self.decompression.unwrap_or_default()
                && let Some(c) = session
                    .downstream_modules_ctx
                    .get_mut::<ResponseCompression>()
            {
                c.adjust_decompression(true);
            }
        }
        // Early return conditions
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        if !self.support_compression {
            return Ok(RequestPluginResult::Skipped);
        }
        if self.mode == UPSTREAM_RESPONSE_COMPRESS_MODE {
            return Ok(RequestPluginResult::Skipped);
        }
        let (zstd_level, br_level, gzip_level) =
            self.get_compress_level(session);

        debug!(
            zstd_level,
            br_level, gzip_level, "response compression level"
        );

        if zstd_level == 0 && br_level == 0 && gzip_level == 0 {
            return Ok(RequestPluginResult::Skipped);
        }

        // Get compression context from session
        let Some(c) = session
            .downstream_modules_ctx
            .get_mut::<ResponseCompression>()
        else {
            return Ok(RequestPluginResult::Skipped);
        };

        // Configure compression levels for each supported algorithm
        if zstd_level > 0 {
            c.adjust_algorithm_level(Algorithm::Zstd, zstd_level);
        }
        if br_level > 0 {
            c.adjust_algorithm_level(Algorithm::Brotli, br_level);
        }
        if gzip_level > 0 {
            c.adjust_algorithm_level(Algorithm::Gzip, gzip_level);
        }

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

        let no_transform =
            CacheControl::from_resp_headers(response).is_some_and(|control| {
                control.has_directive(&DirectiveKey::NoTransform)
            }) || CacheControl::from_req_headers(session.req_header())
                .is_some_and(|control| {
                    control.has_directive(&DirectiveKey::NoTransform)
                });

        if no_transform
            || response.status == http::StatusCode::PARTIAL_CONTENT
            || response.headers.contains_key(CONTENT_RANGE)
        {
            // The downstream module runs after this filter, including on
            // cache hits, where Pingora has already selected the byte range.
            disable_compression(session);
            return Ok(ResponsePluginResult::Unchanged);
        }

        // A compressor would buffer an event stream until its window fills,
        // delaying every event. Leave these responses identity-encoded.
        let is_event_stream = response
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("text/event-stream")
            });
        if is_event_stream {
            disable_compression(session);
            return Ok(ResponsePluginResult::Unchanged);
        }

        // Pingora emits Vary when the encoder is enabled. Emit it for plain
        // responses too, so a shared cache doesn't reuse the identity
        // response for requests that accept compression.
        if response.headers.contains_key(CONTENT_ENCODING)
            || !response.headers.contains_key(CONTENT_TYPE)
            || response.headers.get_all(VARY).iter().any(|value| {
                value.as_bytes().split(|byte| *byte == b',').any(|name| {
                    let name = name.trim_ascii();
                    name == b"*"
                        || name.eq_ignore_ascii_case(b"accept-encoding")
                })
            })
        {
            return Ok(ResponsePluginResult::Unchanged);
        }
        response.append_header(VARY, "Accept-Encoding")?;

        Ok(ResponsePluginResult::Modified)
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
        if upstream_response.headers.contains_key(CONTENT_ENCODING) {
            return Ok(ResponsePluginResult::Unchanged);
        }
        let Some(content_type) = upstream_response.headers.get(CONTENT_TYPE)
        else {
            return Ok(ResponsePluginResult::Unchanged);
        };
        if !is_compressible_content_type(content_type) {
            return Ok(ResponsePluginResult::Unchanged);
        }
        let (zstd_level, br_level, gzip_level) =
            self.get_compress_level(session);
        if zstd_level == 0 && br_level == 0 && gzip_level == 0 {
            return Ok(ResponsePluginResult::Unchanged);
        }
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

        debug!(
            zstd_level,
            br_level, gzip_level, "upstream response body compression level"
        );
        // Remove content-length since we're modifying the body
        upstream_response.remove_header(&CONTENT_LENGTH);
        // Switch to chunked transfer encoding
        let _ = upstream_response.insert_header(
            TRANSFER_ENCODING,
            HTTP_HEADER_TRANSFER_CHUNKED.1.clone(),
        );
        let (handler, encoding) = if zstd_level > 0 {
            (
                Box::new(Compressor::new(Algorithm::Zstd, zstd_level)?),
                ZSTD,
            )
        } else if br_level > 0 {
            (Box::new(Compressor::new(Algorithm::Brotli, br_level)?), BR)
        } else {
            (
                Box::new(Compressor::new(Algorithm::Gzip, gzip_level)?),
                GZIP,
            )
        };
        ctx.add_modify_body_handler(PLUGIN_ID, handler);
        let _ = upstream_response.insert_header(CONTENT_ENCODING, encoding);

        Ok(ResponsePluginResult::Modified)
    }

    fn handle_upstream_response_body(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        if let Some(modifier) = ctx.get_modify_body_handler(PLUGIN_ID) {
            modifier.handle(session, body, end_of_stream)?;
            let result = if end_of_stream {
                ResponseBodyPluginResult::FullyReplaced
            } else {
                ResponseBodyPluginResult::PartialReplaced
            };
            Ok(result)
        } else {
            Ok(ResponseBodyPluginResult::Unchanged)
        }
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
mod tests {
    use super::*;
    use http::header::CACHE_CONTROL;
    use pingap_config::PluginConf;
    use pingap_core::{Ctx, PluginStep, RequestPluginResult};
    use pingora::modules::http::HttpModules;
    use pingora::modules::http::compression::{
        ResponseCompression, ResponseCompressionBuilder,
    };
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_compression_params() {
        let params = Compression::try_from(
            &toml::from_str::<PluginConf>(
                r###"
step = "early_request"
gzip_level = 9
br_level = 8
zstd_level = 6
"###,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!("early_request", params.plugin_step.to_string());
        assert_eq!(9, params.gzip_level);
        assert_eq!(8, params.br_level);
        assert_eq!(6, params.zstd_level);
    }

    #[tokio::test]
    async fn downstream_compression_negotiates_and_preserves_origin_responses()
    {
        use std::io::Read;

        let config = toml::from_str::<PluginConf>("gzip_level = 6").unwrap();
        let plugin = Compression::new(&config).unwrap();
        let body =
            bytes::Bytes::from_static(b"Example response from the origin. ");
        let mut modules = HttpModules::new();
        modules.add_module(ResponseCompressionBuilder::enable(0));

        for (
            accept_encoding,
            status,
            origin_encoding,
            cache_control,
            expected,
        ) in [
            ("gzip", 200, None, None, Some("gzip")),
            ("identity", 200, None, None, None),
            ("gzip;q=0", 200, None, None, None),
            ("gzip", 200, Some("br"), None, Some("br")),
            ("gzip", 206, None, None, None),
            ("gzip", 200, None, Some("public, no-transform"), None),
        ] {
            let request = format!(
                "GET / HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: {accept_encoding}\r\n\r\n"
            );
            let io = Builder::new().read(request.as_bytes()).build();
            let mut session =
                Session::new_h1_with_modules(Box::new(io), &modules);
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            plugin
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();

            let request = session.req_header().clone();
            session
                .downstream_modules_ctx
                .get_mut::<ResponseCompression>()
                .unwrap()
                .request_filter(&request);

            let mut response = ResponseHeader::build(status, None).unwrap();
            response.insert_header(CONTENT_TYPE, "text/plain").unwrap();
            response
                .insert_header(CONTENT_LENGTH, body.len().to_string())
                .unwrap();
            if let Some(value) = origin_encoding {
                response.insert_header(CONTENT_ENCODING, value).unwrap();
            }
            if let Some(value) = cache_control {
                response.insert_header(CACHE_CONTROL, value).unwrap();
            }
            plugin
                .handle_response(&mut session, &mut ctx, &mut response)
                .await
                .unwrap();
            let compression = session
                .downstream_modules_ctx
                .get_mut::<ResponseCompression>()
                .unwrap();
            compression.response_header_filter(&mut response, false);

            let encoding = response
                .headers
                .get(CONTENT_ENCODING)
                .map(|value| value.to_str().unwrap());
            assert_eq!(
                expected, encoding,
                "Accept-Encoding: {accept_encoding}, status: {status}"
            );
            if status == 200
                && origin_encoding.is_none()
                && cache_control.is_none()
            {
                assert_eq!(
                    response.headers.get(VARY).unwrap(),
                    "Accept-Encoding"
                );
            }
            if encoding == Some("gzip") {
                let compressed = compression
                    .response_body_filter(Some(&body), true)
                    .unwrap();
                let mut decoded = Vec::new();
                flate2::read::GzDecoder::new(compressed.as_ref())
                    .read_to_end(&mut decoded)
                    .unwrap();
                assert_eq!(body.as_ref(), decoded.as_slice());
            } else {
                assert!(compression.get_info().is_none());
            }
        }
    }

    /// Runs the plugin and Pingora's downstream module for one response.
    ///
    /// `extra` lets a case carry the headers a cache hit is delivered with
    /// (`Age`, `X-Cache`, the stored `Cache-Control`): the proxy calls the same
    /// response filter on a hit, so this is the boundary the site switch relies
    /// on.
    async fn compressed_response(
        plugin: &Compression,
        accept_encoding: &str,
        content_type: &str,
        extra: &[(&'static str, &'static str)],
    ) -> ResponseHeader {
        let mut modules = HttpModules::new();
        modules.add_module(ResponseCompressionBuilder::enable(0));
        let request = format!(
            "GET / HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: {accept_encoding}\r\n\r\n"
        );
        let io = Builder::new().read(request.as_bytes()).build();
        let mut session = Session::new_h1_with_modules(Box::new(io), &modules);
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        let request = session.req_header().clone();
        session
            .downstream_modules_ctx
            .get_mut::<ResponseCompression>()
            .unwrap()
            .request_filter(&request);

        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header(CONTENT_TYPE, content_type).unwrap();
        response.insert_header(CONTENT_LENGTH, "64").unwrap();
        for (name, value) in extra {
            response.insert_header(*name, *value).unwrap();
        }
        plugin
            .handle_response(&mut session, &mut ctx, &mut response)
            .await
            .unwrap();
        session
            .downstream_modules_ctx
            .get_mut::<ResponseCompression>()
            .unwrap()
            .response_header_filter(&mut response, false);
        response
    }

    /// A cached response is delivered through the same response filter as a
    /// miss: the switch must still compress it and advertise the variance.
    #[tokio::test]
    async fn cached_responses_are_still_compressed() {
        let config = toml::from_str::<PluginConf>("gzip_level = 6").unwrap();
        let plugin = Compression::new(&config).unwrap();
        let response = compressed_response(
            &plugin,
            "gzip",
            "text/html",
            &[
                ("age", "12"),
                ("x-cache", "HIT"),
                ("cache-control", "public, max-age=60"),
            ],
        )
        .await;
        assert_eq!(
            Some("gzip"),
            response
                .headers
                .get(CONTENT_ENCODING)
                .map(|value| value.to_str().unwrap())
        );
        assert_eq!(
            Some("Accept-Encoding"),
            response
                .headers
                .get(VARY)
                .map(|value| value.to_str().unwrap())
        );
    }

    /// A compressor buffers an event stream until its window fills, so the
    /// plugin must leave `text/event-stream` identity-encoded.
    #[tokio::test]
    async fn event_streams_are_left_uncompressed() {
        let config = toml::from_str::<PluginConf>("gzip_level = 6").unwrap();
        let plugin = Compression::new(&config).unwrap();
        let response = compressed_response(
            &plugin,
            "gzip",
            "text/event-stream",
            &[("cache-control", "no-cache")],
        )
        .await;
        assert!(!response.headers.contains_key(CONTENT_ENCODING));
        assert!(!response.headers.contains_key(VARY));
    }

    #[tokio::test]
    async fn test_compression() {
        let compression = Compression::new(
            &toml::from_str::<PluginConf>(
                r###"
step = "early_request"
gzip_level = 9
br_level = 8
zstd_level = 7
"###,
            )
            .unwrap(),
        )
        .unwrap();

        // gzip
        let headers = ["Accept-Encoding: gzip"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut modules = HttpModules::new();
        modules.add_module(ResponseCompressionBuilder::enable(0));
        let mut session =
            Session::new_h1_with_modules(Box::new(mock_io), &modules);
        session.read_request().await.unwrap();
        let result = compression
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert_eq!(true, result == RequestPluginResult::Continue);
        assert_eq!(
            true,
            session
                .downstream_modules_ctx
                .get::<ResponseCompression>()
                .unwrap()
                .is_enabled()
        );

        // brotli
        let headers = ["Accept-Encoding: br"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut modules = HttpModules::new();
        modules.add_module(ResponseCompressionBuilder::enable(0));
        let mut session =
            Session::new_h1_with_modules(Box::new(mock_io), &modules);
        session.read_request().await.unwrap();
        let result = compression
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert_eq!(true, result == RequestPluginResult::Continue);
        assert_eq!(
            true,
            session
                .downstream_modules_ctx
                .get::<ResponseCompression>()
                .unwrap()
                .is_enabled()
        );

        // zstd
        let headers = ["Accept-Encoding: zstd"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut modules = HttpModules::new();
        modules.add_module(ResponseCompressionBuilder::enable(0));
        let mut session =
            Session::new_h1_with_modules(Box::new(mock_io), &modules);
        session.read_request().await.unwrap();
        let result = compression
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert_eq!(true, result == RequestPluginResult::Continue);
        assert_eq!(
            true,
            session
                .downstream_modules_ctx
                .get::<ResponseCompression>()
                .unwrap()
                .is_enabled()
        );

        // not support compression
        let headers = ["Accept-Encoding: none"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut modules = HttpModules::new();
        modules.add_module(ResponseCompressionBuilder::enable(0));
        let mut session =
            Session::new_h1_with_modules(Box::new(mock_io), &modules);
        session.read_request().await.unwrap();
        let result = compression
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert_eq!(true, result == RequestPluginResult::Skipped);
        assert_eq!(
            false,
            session
                .downstream_modules_ctx
                .get::<ResponseCompression>()
                .unwrap()
                .is_enabled()
        );
    }

    /// Regression: the accept-encoding check used to be a substring test, so a
    /// value that merely contains an algorithm name enabled it.
    #[tokio::test]
    async fn test_compression_matches_encoding_tokens() {
        let compression = Compression::new(
            &toml::from_str::<PluginConf>(
                r###"
gzip_level = 9
br_level = 8
zstd_level = 7
"###,
            )
            .unwrap(),
        )
        .unwrap();

        async fn levels(
            compression: &Compression,
            accept_encoding: &str,
        ) -> (u32, u32, u32) {
            let input_header = format!(
                "GET / HTTP/1.1\r\nAccept-Encoding: {accept_encoding}\r\n\r\n"
            );
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            compression.get_compress_level(&session)
        }

        let c = &compression;
        assert_eq!((0, 0, 9), levels(c, "gzip").await);
        assert_eq!((7, 8, 9), levels(c, "zstd, br, gzip").await);
        // `x-gzip` is a different token and must not enable gzip.
        assert_eq!((0, 0, 0), levels(c, "x-gzip").await);
        assert_eq!((0, 0, 0), levels(c, "gzipx").await);
        // An explicit q=0 means the client does not accept it.
        assert_eq!((0, 0, 0), levels(c, "gzip;q=0").await);
        assert_eq!((0, 8, 0), levels(c, "gzip;q=0, br").await);
        // A weight other than zero is still acceptable.
        assert_eq!((0, 0, 9), levels(c, "gzip;q=0.5").await);
    }
}
