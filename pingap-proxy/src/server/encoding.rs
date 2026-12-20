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

//! Negotiate upstream encoding and handle the bounded gzip fallback.

use super::Server;

use crate::LOG_TARGET;
use bytes::Bytes;
use bytes::BytesMut;
use flate2::read::GzDecoder;
use http::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, ETAG, TRANSFER_ENCODING,
    VARY,
};
use pingap_core::{Ctx, HTTP_HEADER_TRANSFER_CHUNKED, ModifyResponseBody};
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
pub(super) const MAX_GZIP_DECODE_BYTES: usize = 8 * 1024 * 1024;

/// Step the decompressor reads in, so a large plaintext is assembled from
/// bounded pieces instead of one oversized allocation.
const GZIP_DECODE_CHUNK: usize = 64 * 1024;

/// Parses `[basic] upstream_accept_encoding` into the value to inject.
///
/// Unset and `gzip` both mean "inject `Accept-Encoding: gzip`" - the default -
/// and the empty string switches the injection off. Validation rejects every
/// other value; a config that never went through it still must not inject an
/// encoding the proxy cannot undo, so an unknown value disables the feature
/// rather than reaching an origin.
pub(super) fn parse_upstream_accept_encoding(
    value: Option<&str>,
) -> Option<&'static str> {
    match value {
        None => Some("gzip"),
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

/// Whether the proxy should add `Accept-Encoding: gzip` to the request it
/// sends upstream: the client named no encoding at all (missing header or an
/// empty one) and the message is one that can carry an encoded body.
///
/// A client that named any encoding, `identity` included, is taken at its
/// word. `HEAD` has no body to encode, a `Range` request asks for a slice of
/// the origin's bytes (a byte range of a gzip stream is useless to a client
/// that cannot decode it), and `Upgrade` / `CONNECT` turn the exchange into
/// another protocol or a tunnel, where a body encoding has no meaning - the
/// WebSocket key covers the HTTP/2 handshake, which carries no `Upgrade`.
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
    match headers
        .get(ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
    {
        // Absent, or present but empty: the client said nothing.
        None => true,
        Some(value) => value.trim().is_empty(),
    }
}

/// Whether `headers` claim a body encoding of plain gzip (or its historical
/// `x-gzip` alias).
fn is_gzip(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .is_some_and(|value| {
            value.eq_ignore_ascii_case("gzip")
                || value.eq_ignore_ascii_case("x-gzip")
        })
}

/// Whether a declared length already rules the body out for decoding.
fn exceeds_decode_cap(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|size| size > MAX_GZIP_DECODE_BYTES)
}

/// Whether this response is one the proxy owes the client in plaintext: the
/// origin compressed it because the proxy asked, the client cannot decode it,
/// and the encoding is one the proxy can undo.
pub(super) fn should_decode_gzip(ctx: &Ctx, header: &ResponseHeader) -> bool {
    if !ctx.upstream_accept_encoding_injected || ctx.client_accepts_gzip {
        return false;
    }
    // 1xx and 204/304 carry no body, and a 206 is a slice of the origin's
    // representation whose framing the proxy must not touch.
    let status = header.status;
    if status.is_informational() || matches!(status.as_u16(), 204 | 304 | 206) {
        return false;
    }
    is_gzip(&header.headers) && !exceeds_decode_cap(&header.headers)
}

/// Rewrites the response headers so they describe the plaintext the proxy is
/// about to emit instead of the gzip body the origin sent.
pub(super) fn decode_headers(header: &mut ResponseHeader) {
    // The body is plaintext from here on, and its length is only known once
    // the decode finishes.
    header.remove_header(&CONTENT_ENCODING);
    header.remove_header(&CONTENT_LENGTH);
    // Digests of the compressed body can no longer be correct, and an entity
    // tag describing it is not a strong validator for the plaintext: weaken it
    // (`W/`) instead of dropping it so conditional requests keep working.
    header.remove_header("Content-MD5");
    header.remove_header("Digest");
    if let Some(etag) = header
        .headers
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        && !etag.starts_with("W/")
        && let Ok(value) = http::HeaderValue::from_str(&format!("W/{etag}"))
    {
        let _ = header.insert_header(ETAG, value);
    }
    // Which body a cache may reuse now depends on what the client can decode.
    match header
        .headers
        .get(VARY)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
    {
        None => {
            let _ = header.insert_header(
                VARY,
                http::HeaderValue::from_static("Accept-Encoding"),
            );
        },
        Some(vary) => {
            let has = vary.split(',').any(|part| {
                part.trim().eq_ignore_ascii_case("accept-encoding")
            });
            if !has
                && let Ok(value) = http::HeaderValue::from_str(&format!(
                    "{vary}, Accept-Encoding"
                ))
            {
                let _ = header.insert_header(VARY, value);
            }
        },
    }
    // Length unknown: chunk the body rather than fall back to closing the
    // connection to mark its end.
    let _ = header.insert_header(
        TRANSFER_ENCODING,
        HTTP_HEADER_TRANSFER_CHUNKED.1.clone(),
    );
}

/// Body handler that turns an origin's gzip response back into the plaintext
/// the client can read, for a request the proxy itself asked to be compressed.
///
/// The whole compressed body is buffered in memory (bounded by
/// [`MAX_GZIP_DECODE_BYTES`]) until the stream ends, so a response on this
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
    /// decoded or would expand past [`MAX_GZIP_DECODE_BYTES`].
    fn decode(raw: &[u8]) -> Option<Bytes> {
        let mut decoder = GzDecoder::new(raw);
        let mut plaintext = Vec::new();
        let mut chunk = [0u8; GZIP_DECODE_CHUNK];
        loop {
            match decoder.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => {
                    if plaintext.len() + size > MAX_GZIP_DECODE_BYTES {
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
            self.buffer.extend_from_slice(&data);
        }
        if !end_of_stream {
            // A chunked response declares no length, so the cap is enforced as
            // the chunks arrive: rather than forwarding half a compressed
            // stream to a client expecting plaintext, the response is
            // terminated here.
            if self.buffer.len() > MAX_GZIP_DECODE_BYTES {
                let size = self.buffer.len();
                warn!(
                    target: LOG_TARGET,
                    size,
                    "origin gzip body exceeded the decode cap; terminating the response"
                );
                return Err(pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    "upstream gzip body exceeded the decode cap",
                ));
            }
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
    /// Undoes the origin's gzip encoding for a response the proxy asked to be
    /// compressed on behalf of a client that cannot decode it.
    ///
    /// Runs before the `UpstreamResponse` plugins and long before every body
    /// hook, so a `sub_filter` in the chain classifies this response as
    /// plaintext: `Content-Encoding` is already gone when it looks.
    pub(super) fn apply_upstream_gzip_fallback(
        &self,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) {
        if should_decode_gzip(ctx, upstream_response) {
            decode_headers(upstream_response);
            ctx.upstream_gzip_decoded = true;
            ctx.add_modify_body_handler(
                GZIP_DECODE_HANDLER,
                Box::new(GzipBodyDecoder::new()),
            );
            debug!(
                target: LOG_TARGET,
                "decoding the origin gzip body for a client without accept-encoding"
            );
            return;
        }
        // Worth a line only when the proxy asked for the encoding itself: from
        // then on the client has no way to read what the origin sent, and the
        // reason is in the encoding it chose.
        if ctx.upstream_accept_encoding_injected
            && !ctx.client_accepts_gzip
            && let Some(encoding) = upstream_response
                .headers
                .get(CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok())
        {
            debug!(
                target: LOG_TARGET,
                encoding, "origin encoding is left untouched"
            );
        }
    }

    /// Drives the gzip fallback body handler.
    ///
    /// Deliberately called before the body plugins: the plaintext a
    /// `sub_filter` is going to rewrite has to exist first, whichever step
    /// that plugin was configured for.
    pub(super) fn handle_upstream_gzip_decode(
        &self,
        session: &Session,
        ctx: &mut Ctx,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        // After a 101 the connection carries the upgraded protocol, not an HTTP
        // body - the same guard `handle_response_body_plugin` applies.
        if !ctx.upstream_gzip_decoded || session.was_upgraded() {
            return Ok(());
        }
        if let Some(decoder) = ctx.get_modify_body_handler(GZIP_DECODE_HANDLER)
        {
            decoder.handle(session, body, end_of_stream)?;
        }
        Ok(())
    }
}
