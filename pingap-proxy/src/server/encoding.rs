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

//! Negotiate upstream encoding and undo codings requested by the proxy.

mod zstd;

use super::Server;

use crate::LOG_TARGET;
use bytes::Bytes;
use bytes::BytesMut;
use flate2::read::GzDecoder;
use http::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
};
use pingap_core::encoding::{
    no_transform, transform_headers, vary_accept_encoding,
};
use pingap_core::{Ctx, ModifyResponseBody, new_internal_error};
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use std::io::{ErrorKind, Read};
use tracing::{debug, warn};

/// Ctx key of the body handler that undoes the origin's gzip encoding.
pub(super) const GZIP_DECODE_HANDLER: &str = "_upstream_gzip_decode_";

/// Largest plaintext a single response may be decoded into. A body that would
/// expand past it terminates the response instead of being decoded: a few
/// kilobytes of gzip can describe gigabytes, and the response is not worth a
/// memory lever (the same bound, and for the same reason, as the sub-filter's
/// buffer).
pub(super) const MAX_DECODE_BYTES: usize = 8 * 1024 * 1024;

/// Step the decompressor reads in, so a large plaintext is assembled from
/// bounded pieces instead of one oversized allocation.
const GZIP_DECODE_CHUNK: usize = 64 * 1024;

/// Missing configuration prefers Zstd with a gzip fallback. Keep
/// explicit gzip-only deployments and the empty off switch unchanged.
pub(super) fn parse_upstream_accept_encoding(
    value: Option<&str>,
) -> Option<&'static str> {
    match value {
        None => Some("zstd, gzip;q=0.8"),
        Some(value) if value.eq_ignore_ascii_case("zstd") => Some("zstd"),
        Some("") => None,
        Some(value) if value.eq_ignore_ascii_case("gzip") => Some("gzip"),
        Some(value) => {
            warn!(
                target: LOG_TARGET,
                value,
                "unsupported upstream accept encoding, no encoding is injected"
            );
            None
        },
    }
}

/// Whether the client's `Accept-Encoding` (when it sent one) allows gzip.
///
/// `q=0` excludes the token and every other weight accepts it. `*` is not read
/// as gzip: it would allow it, but a client that took `*` also accepts the
/// plaintext, so the conservative reading never costs anything but a decode.
pub(super) fn accepts_gzip(value: Option<&http::HeaderValue>) -> bool {
    let Some(raw) = value.and_then(|value| value.to_str().ok()) else {
        return false;
    };
    raw.split(',').any(|part| {
        let mut segments = part.split(';');
        let name = segments.next().unwrap_or_default().trim();
        if !(name.eq_ignore_ascii_case("gzip")
            || name.eq_ignore_ascii_case("x-gzip"))
        {
            return false;
        }
        !segments.any(|segment| {
            let segment = segment.trim();
            segment
                .get(..2)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("q="))
                && segment[2..].trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
        })
    })
}

/// Never solicit compression for a byte range, a tunnel or a client
/// requesting an event stream. Explicit client preferences take precedence.
pub(super) fn should_inject_accept_encoding(
    method: &http::Method,
    headers: &http::HeaderMap,
) -> bool {
    if method == http::Method::HEAD || method == http::Method::CONNECT {
        return false;
    }
    if headers.contains_key(http::header::RANGE)
        || headers.contains_key(http::header::UPGRADE)
        || headers.contains_key(http::header::SEC_WEBSOCKET_KEY)
    {
        return false;
    }
    if no_transform(headers)
        || headers.get_all(http::header::ACCEPT).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value.split(',').any(|part| {
                    let mime =
                        part.split(';').next().unwrap_or_default().trim();
                    [
                        "text/event-stream",
                        "application/x-ndjson",
                        "application/ndjson",
                        "application/json-seq",
                    ]
                    .iter()
                    .any(|kind| mime.eq_ignore_ascii_case(kind))
                })
            })
        })
    {
        return false;
    }
    headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .all(|v| v.as_bytes().trim_ascii().is_empty())
}

/// Never interpret a stack of codings as a single layer.
fn single_coding(headers: &http::HeaderMap) -> Option<&str> {
    let mut all = headers.get_all(CONTENT_ENCODING).iter();
    let name = all.next()?.to_str().ok()?.trim();
    (all.next().is_none() && !name.contains(',')).then_some(name)
}

/// Whether a declared length already rules the body out for decoding.
fn exceeds_decode_cap(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|size| size > MAX_DECODE_BYTES)
}

pub(super) fn decode_headers(
    header: &mut ResponseHeader,
    version: http::Version,
) -> pingora::Result<()> {
    header.remove_header(&CONTENT_ENCODING);
    transform_headers(header, version)
}

/// Body handler that turns an origin's gzip response back into the plaintext
/// the client can read, for a request the proxy itself asked to be compressed.
///
/// The whole compressed body is buffered in memory (bounded by
/// [`MAX_DECODE_BYTES`]) until the stream ends, so a response on this
/// path reaches the client no sooner than the upstream finishes sending it —
/// this is the price of a diagnosable failure mode, since flate2's default
/// feature set offers no streaming decoder.
///
/// A decode failure or a body crossing the cap terminates the response with
/// an error: the compressed bytes are never pushed onto the wire as a body
/// whose headers no longer say `Content-Encoding: gzip` — a client would
/// render the gzip framing as garbage plaintext.
pub(super) struct GzipBodyDecoder {
    /// Compressed bytes received so far.
    buffer: BytesMut,
}

impl GzipBodyDecoder {
    pub(super) fn new() -> Self {
        Self {
            buffer: BytesMut::new(),
        }
    }

    /// Decodes `raw` into plaintext, or `None` when the stream cannot be
    /// decoded or would expand past [`MAX_DECODE_BYTES`].
    fn decode(raw: &[u8]) -> Option<Bytes> {
        let mut decoder = GzDecoder::new(raw);
        let mut plaintext = Vec::new();
        let mut chunk = [0u8; GZIP_DECODE_CHUNK];
        loop {
            match decoder.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => {
                    if plaintext.len() + size > MAX_DECODE_BYTES {
                        return None;
                    }
                    plaintext.extend_from_slice(&chunk[..size]);
                },
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        Some(Bytes::from(plaintext))
    }
}

impl ModifyResponseBody for GzipBodyDecoder {
    fn handle(
        &mut self,
        _session: &Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if let Some(data) = body.take() {
            if data.len() > MAX_DECODE_BYTES.saturating_sub(self.buffer.len()) {
                return Err(new_internal_error(
                    502,
                    "origin gzip body exceeded the decode cap",
                ));
            }
            self.buffer.extend_from_slice(&data);
        }
        if !end_of_stream {
            return Ok(());
        }
        let raw = self.buffer.split().freeze();
        match Self::decode(&raw) {
            Some(plaintext) => {
                *body = Some(plaintext);
                Ok(())
            },
            None => {
                warn!(
                    target: LOG_TARGET,
                    size = raw.len(),
                    "failed to decode the origin gzip body; terminating the response"
                );
                Err(pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    "upstream gzip decode failed",
                ))
            },
        }
    }

    fn name(&self) -> &str {
        GZIP_DECODE_HANDLER
    }
}

impl Server {
    /// Run before the cache and response plugins. A representation chosen
    /// for one client cannot be reused for clients with a different offer.
    pub(super) fn prepare_origin_encoding(
        &self,
        ctx: &mut Ctx,
        response: &mut ResponseHeader,
        version: http::Version,
    ) -> pingora::Result<()> {
        if response.status.is_informational()
            || matches!(response.status.as_u16(), 204 | 205 | 304)
            || !response.headers.contains_key(CONTENT_ENCODING)
        {
            return Ok(());
        }
        vary_accept_encoding(response)?;
        if !ctx.upstream_accept_encoding_injected || ctx.state.llm_gateway {
            return Ok(());
        }
        let Some(coding) = single_coding(&response.headers) else {
            return Err(new_internal_error(
                502,
                "unsupported stacked origin encoding",
            ));
        };
        if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
            return Ok(());
        }
        let gzip = coding.eq_ignore_ascii_case("gzip")
            || coding.eq_ignore_ascii_case("x-gzip");
        let zstd = coding.eq_ignore_ascii_case("zstd");
        if (gzip && ctx.client_accepts_gzip)
            || (zstd && ctx.client_accepts_zstd)
        {
            return Ok(());
        }
        if !gzip && !zstd
            || response.status.as_u16() == 206
            || response.headers.contains_key(CONTENT_RANGE)
            || no_transform(&response.headers)
            || exceeds_decode_cap(&response.headers)
        {
            return Err(new_internal_error(
                502,
                "cannot deliver encoded origin representation",
            ));
        }
        if zstd {
            let decoder = zstd::ZstdDecoder::new()?;
            ctx.add_modify_body_handler(zstd::HANDLER, Box::new(decoder));
            ctx.upstream_zstd_decoded = true;
        } else {
            ctx.add_modify_body_handler(
                GZIP_DECODE_HANDLER,
                Box::new(GzipBodyDecoder::new()),
            );
            ctx.upstream_gzip_decoded = true;
        }
        debug!(target: LOG_TARGET, coding, "decoding origin response for client");
        decode_headers(response, version)
    }

    pub(super) fn decode_origin_chunk(
        &self,
        session: &Session,
        ctx: &mut Ctx,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if session.was_upgraded() {
            return Ok(());
        }
        let key = if ctx.upstream_zstd_decoded {
            zstd::HANDLER
        } else if ctx.upstream_gzip_decoded {
            GZIP_DECODE_HANDLER
        } else {
            return Ok(());
        };
        let decoder = ctx.get_modify_body_handler(key).ok_or_else(|| {
            new_internal_error(502, "origin decoder unavailable")
        })?;
        decoder.handle(session, body, end_of_stream)
    }
}
