//! Bounded response codecs shared by the content replacer and error shield.
//! Callers choose whether to pass through or reject an undecodable response.
use bytes::Bytes;
use flate2::Compression;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use std::io::{Cursor, Read, Write};

/// The single content encodings supported for bounded inspection.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentEncoding {
    /// No meaningful encoding: run the replacement on the raw bytes.
    #[default]
    Plain,
    /// `gzip` / `x-gzip`.
    Gzip,
    /// `deflate` (zlib wrapper; raw deflate is attempted as a fallback).
    Deflate,
    /// `br` (Brotli, RFC 7932).
    Brotli,
    /// `zstd` (Zstandard, RFC 8878).
    Zstd,
}

/// Classifies the `Content-Encoding` of a response.
///
/// An unsupported encoding cannot be rewritten. Callers must either
/// forward the original representation or withhold it.
pub(crate) fn classify_content_encoding(
    headers: &http::HeaderMap,
) -> Option<ContentEncoding> {
    // No header at all is the overwhelmingly common case and means the body
    // is plain: `?` here would classify every uncompressed response as
    // "unsupported" and skip the filter (2026-10-21 regression).
    let mut fields = headers.get_all(http::header::CONTENT_ENCODING).iter();
    let Some(raw) = fields.next() else {
        return Some(ContentEncoding::Plain);
    };
    if fields.next().is_some() {
        return None;
    }
    let value = raw.to_str().ok()?.trim();
    match value.to_ascii_lowercase().as_str() {
        "" | "identity" => Some(ContentEncoding::Plain),
        "gzip" | "x-gzip" => Some(ContentEncoding::Gzip),
        "deflate" => Some(ContentEncoding::Deflate),
        "br" => Some(ContentEncoding::Brotli),
        "zstd" => Some(ContentEncoding::Zstd),
        // Multi-value (`gzip, br`) or anything unknown: the bytes cannot be
        // decoded independently, so the response is left untouched.
        _ => None,
    }
}

impl ContentEncoding {
    /// Decompresses the buffered bytes into plaintext, or `None` when the
    /// stream cannot be decoded. `deflate` is ambiguous in the wild, so the
    /// zlib-wrapped form is tried first and raw deflate second.
    pub(crate) fn decompress(
        self,
        raw: &[u8],
        limit: usize,
    ) -> Option<Vec<u8>> {
        // Bound the decoded representation independently of the wire size.
        let decode = |decoder: &mut dyn Read| -> Option<Vec<u8>> {
            let mut plaintext = Vec::new();
            decoder
                .take(limit as u64 + 1)
                .read_to_end(&mut plaintext)
                .ok()?;
            if plaintext.len() > limit {
                return None;
            }
            Some(plaintext)
        };
        match self {
            ContentEncoding::Plain => {
                (raw.len() <= limit).then(|| raw.to_vec())
            },
            ContentEncoding::Gzip => decode(&mut MultiGzDecoder::new(raw)),
            ContentEncoding::Deflate => decode(&mut ZlibDecoder::new(raw))
                .or_else(|| decode(&mut DeflateDecoder::new(raw))),
            // A corrupt or truncated stream makes `read_to_end` fail; a
            // `zstd` frame whose header cannot be parsed fails at
            // `Decoder::new`. Both fall back to the original bytes.
            ContentEncoding::Brotli => {
                decode(&mut brotli::Decompressor::new(Cursor::new(raw), 4096))
            },
            ContentEncoding::Zstd => {
                let mut decoder =
                    zstd::stream::read::Decoder::new(Cursor::new(raw)).ok()?;
                decoder.window_log_max(23).ok()?;
                decode(&mut decoder)
            },
        }
    }
    /// Recompresses the replaced plaintext with the same algorithm the body
    /// arrived with.
    pub(crate) fn recompress(self, plaintext: &[u8]) -> std::io::Result<Bytes> {
        let bytes = match self {
            ContentEncoding::Plain => plaintext.to_vec(),
            ContentEncoding::Gzip => {
                let mut encoder =
                    GzEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(plaintext)?;
                encoder.finish()?
            },
            ContentEncoding::Deflate => {
                // flate2's `Zlib*` types are the zlib-wrapped `deflate`
                // encoding; the raw form was handled by the decoder above.
                let mut encoder =
                    ZlibEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(plaintext)?;
                encoder.finish()?
            },
            ContentEncoding::Brotli => {
                // Quality 5 and the standard 22-bit window: the body is
                // capped at 8 MiB, so a stronger setting buys little and
                // costs CPU on every rewritten response.
                let mut writer =
                    brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
                writer.write_all(plaintext)?;
                // `into_inner` flushes the final block into the sink; the
                // explicit flush keeps that independent of the internals.
                writer.flush()?;
                writer.into_inner()
            },
            ContentEncoding::Zstd => {
                let mut encoder =
                    zstd::stream::write::Encoder::new(Vec::new(), 3)?;
                encoder.write_all(plaintext)?;
                encoder.finish()?
            },
        };
        Ok(Bytes::from(bytes))
    }
}
