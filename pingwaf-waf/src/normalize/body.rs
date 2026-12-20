//! Request-body decoding for the detectors.
//!
//! Two evasions are closed here:
//!
//! * **Non-UTF-8 bodies.** The body used to be skipped entirely unless it
//!   was valid UTF-8 — `if let Ok(text) = str::from_utf8(body) { … }` with
//!   no `else`. Appending a single `0xFF` byte to an otherwise blatant
//!   payload therefore removed it from the scan surface: no form parsing,
//!   no JSON unpacking, no decoded value at all. Binary bodies are exactly
//!   what a file upload or a protobuf endpoint looks like, so the fix is to
//!   always produce scannable text rather than to always reject.
//! * **Compressed bodies.** Decode gzip, deflate and Zstd before inspection.
//!   Unsupported or broken encodings are reported, including when a valid
//!   prefix could still be scanned.
//!
//! Decompression is bounded. A request body is attacker-controlled and
//! `gzip` expands at roughly 1000:1, so the decoder reads through a
//! `Read::take` cap: a decompression bomb stops at [`MAX_DECOMPRESSED_BODY`]
//! instead of expanding, and nothing here allocates at a size the attacker
//! chose. The truncation is lossless for detection purposes — a payload
//! that only appears past 1 MiB of decompressed body has already been
//! staged out by the caller's own `max_body_size` cap.

use std::borrow::Cow;
mod codec;

use crate::normalize::url::bytes_to_scannable;

/// Ceiling on the decompressed body handed to the detectors.
///
/// The proxy stages at most a few tens of KiB before the engine is reached
/// (`max_body_size`, 64 KiB by default) and truncates at that cap itself, so
/// a generous 1 MiB never lets a normal request grow while still leaving
/// room for a caller that raises the cap. What matters is that the size is
/// *ours* and not the attacker's.
pub const MAX_DECOMPRESSED_BODY: usize = 1024 * 1024;

/// Largest expansion accepted for a compressed body: 100:1.
///
/// A form post compresses far below this; a 1.5 KiB body expanding to 1 MiB
/// is an amplification attack, not a request. Stopping at the ratio keeps
/// the per-request scan work proportional to what the client sent — the
/// 2026-11-13 audit used exactly that shape to allocate ~80 MB from a 1.5 KiB
/// gzip body.
const MAX_EXPANSION_RATIO: usize = 100;
/// Bodies smaller than this are never ratio-limited: a tiny input's "ratio"
/// says nothing about intent, and 64 KiB is the default staging cap anyway.
const MIN_EXPANSION_FLOOR: usize = 64 * 1024;

/// Decompression ceiling for one body, bounded by both the ratio and the
/// absolute cap.
pub(crate) fn decompression_cap(input_len: usize) -> usize {
    input_len
        .saturating_mul(MAX_EXPANSION_RATIO)
        .clamp(MIN_EXPANSION_FLOOR, MAX_DECOMPRESSED_BODY)
}

/// What fraction of the request body actually reached the detectors.
///
/// A body that was not inspected must never look like a clean pass: the
/// engine copies this into the verdict details, and the data plane turns it
/// into a security event. Keeping it as a first-class value is what stops a
/// new budget from silently becoming another blind spot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyInspection {
    /// Every byte was handed to the engine.
    Inspected,
    /// Only a prefix was inspected; `reason` names the budget that ran out.
    Prefix {
        checked: usize,
        reason: PrefixReason,
    },
    /// Nothing meaningful was inspected (unsupported/corrupt encoding).
    Uninspected { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixReason {
    /// [`MAX_DECOMPRESSED_BODY`] was reached while undoing
    /// `Content-Encoding`.
    DecompressedCap,
    /// The decompressed body exceeded [`MAX_EXPANSION_RATIO`] times the wire
    /// size. The prefix is still scanned; the rest is an amplification bomb.
    ExpansionRatio,
}

impl BodyInspection {
    /// A stable, log-friendly marker, or `None` when the body was fully
    /// inspected.
    pub fn detail(&self) -> Option<String> {
        match self {
            Self::Inspected => None,
            Self::Prefix { checked, reason } => Some(format!(
                "body=prefix(checked={checked}, reason={reason:?})"
            )),
            Self::Uninspected { reason } => {
                Some(format!("body=uninspected({reason})"))
            },
        }
    }
}

/// The body text plus how much of the body it represents.
pub struct DecodedBody<'a> {
    pub text: Cow<'a, str>,
    pub inspection: BodyInspection,
}

/// Undo `Content-Encoding`, apply the declared charset, then decode the bytes
/// as text for scanning.
///
/// `headers` is the request's own header list, used for `Content-Encoding`
/// and the `charset` parameter of `Content-Type`. The result is always
/// scannable text when the caller passed a body: a body that is not valid
/// UTF-8 still comes back as bytes mapped through Latin-1, so the detectors
/// see the payload instead of a hole. `inspection` records whether that text
/// covers the whole body or only a prefix. Only the absence of a body yields
/// `None`.
pub fn decode_body<'a>(
    headers: &[(String, String)],
    body: &'a [u8],
) -> Option<DecodedBody<'a>> {
    let content_type = header_value(headers, "content-type");
    let decoded = match codec::decode(headers, body) {
        Ok(value) => value,
        Err(reason) => {
            return Some(DecodedBody {
                text: text_from_bytes(body),
                inspection: BodyInspection::Uninspected { reason },
            })
        },
    };
    if let Some(codec::Decoded {
        bytes: decoded,
        limit,
        incomplete,
    }) = decoded
    {
        let cap = decompression_cap(body.len());
        // Charset applies to the decoded octets, not the wire bytes, so the
        // `Content-Encoding` layer is undone first (RFC 9110).
        let decoded =
            transcode_to_utf8(content_type, &decoded).unwrap_or(decoded);
        // Judge the cap on the bytes actually handed to the detectors: a
        // UTF-16-to-UTF-8 transcode can grow the buffer past the decoder cap.
        let decoded_len = decoded.len();
        let truncated = decoded_len >= cap;
        // `String::from_utf8` consumes the Vec without copying when the bytes
        // are valid UTF-8, which is the normal JSON/form case.
        let text = match String::from_utf8(decoded) {
            Ok(text) => text,
            Err(err) => bytes_to_scannable(err.as_bytes()),
        };
        let inspection = if incomplete {
            BodyInspection::Uninspected {
                reason: "incomplete-content-encoding".into(),
            }
        } else if truncated || limit.is_some() {
            BodyInspection::Prefix {
                checked: decoded_len,
                reason: limit.unwrap_or(if cap < MAX_DECOMPRESSED_BODY {
                    PrefixReason::ExpansionRatio
                } else {
                    PrefixReason::DecompressedCap
                }),
            }
        } else {
            BodyInspection::Inspected
        };
        return Some(DecodedBody {
            text: Cow::Owned(text),
            inspection,
        });
    }
    if let Some(transcoded) = transcode_to_utf8(content_type, body) {
        let text = match String::from_utf8(transcoded) {
            Ok(text) => text,
            Err(err) => bytes_to_scannable(err.as_bytes()),
        };
        return Some(DecodedBody {
            text: Cow::Owned(text),
            inspection: BodyInspection::Inspected,
        });
    }
    // No `Content-Encoding` and no UTF-16 charset: borrow the wire bytes when
    // they already are UTF-8, which is the overwhelmingly common case and
    // keeps this path allocation-free.
    Some(DecodedBody {
        text: text_from_bytes(body),
        inspection: BodyInspection::Inspected,
    })
}

fn text_from_bytes<'a>(body: &'a [u8]) -> Cow<'a, str> {
    match std::str::from_utf8(body) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(bytes_to_scannable(body)),
    }
}

/// First value of `name` in `headers`, case-insensitively.
fn header_value<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The `charset` parameter of a `Content-Type` value, lower-cased.
fn charset_of(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("charset") {
            return None;
        }
        Some(value.trim().trim_matches('"').to_ascii_lowercase())
    })
}

/// Rewrites a UTF-16 body as UTF-8.
///
/// A UTF-16LE JSON payload is *valid UTF-8* as far as `from_utf8` is
/// concerned (NUL is a legal scalar), so without this the detectors scan
/// `<NUL>s<NUL>c<NUL>…` and every signature misses while the origin still
/// parses the payload. The BOM wins over the header; `utf-16` without a BOM
/// defaults to little-endian, as browsers do. `None` when no conversion is
/// needed.
fn transcode_to_utf8(
    content_type: Option<&str>,
    body: &[u8],
) -> Option<Vec<u8>> {
    // Byte-oriented form bodies are parsed by the origin from the raw octets:
    // a leading UTF-16 BOM is just two bytes there, not a charset
    // declaration. Honouring it here rewrote the whole body as UTF-16 and
    // hid the payload from the form parser while the origin still decoded it
    // (2026-11-13 audit, P1). Only text-shaped bodies are transcoded.
    let ctype = content_type.unwrap_or_default().to_ascii_lowercase();
    if ctype.contains("application/x-www-form-urlencoded")
        || ctype.contains("multipart/form-data")
    {
        return None;
    }
    let (big_endian, skip) = if body.starts_with(&[0xFE, 0xFF]) {
        (true, 2)
    } else if body.starts_with(&[0xFF, 0xFE]) {
        (false, 2)
    } else {
        let charset = content_type.and_then(charset_of);
        match charset.as_deref() {
            Some("utf-16le") => (false, 0),
            Some("utf-16be") => (true, 0),
            Some("utf-16") => (false, 0),
            _ => return None,
        }
    };

    let payload = &body[skip..];
    let units: Vec<u16> = payload
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            if big_endian {
                u16::from_be_bytes(*pair)
            } else {
                u16::from_le_bytes(*pair)
            }
        })
        .collect();
    Some(String::from_utf16_lossy(&units).into_bytes())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::GzEncoder;
    use flate2::Compression;

    use super::*;

    fn header(name: &str, value: &str) -> Vec<(String, String)> {
        vec![(name.to_string(), value.to_string())]
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    #[test]
    fn plain_utf8_body_is_borrowed() {
        let decoded = decode_body(&[], b"name=value").expect("body is present");
        assert!(matches!(decoded.text, Cow::Borrowed("name=value")));
    }

    #[test]
    fn non_utf8_body_still_yields_scannable_text() {
        let mut body = b"q=1' OR 1=1--".to_vec();
        body.push(0xFF);
        let decoded = decode_body(&[], &body).expect("body is present");
        // The payload survives byte-for-byte; only the trailing byte is
        // remapped. Before the fix this whole body was skipped.
        assert!(decoded.text.starts_with("q=1' OR 1=1--"));
        assert!(decoded.text.chars().any(|c| c == '\u{ff}'));
    }

    /// Regression (2026-11-13 audit, P1): a `FF FE` prefix on a byte-oriented
    /// form body must not be read as a UTF-16 BOM. The origin parses the raw
    /// octets and still sees the payload; transcoding here rewrote the body
    /// and hid it from the form parser.
    #[test]
    fn bom_does_not_rewrite_form_bodies() {
        assert!(transcode_to_utf8(
            Some("application/x-www-form-urlencoded"),
            b"\xFF\xFE&q=%27+OR+1%3D1--"
        )
        .is_none());
        assert!(transcode_to_utf8(
            Some("multipart/form-data; boundary=----B"),
            b"\xFF\xFE&q=1"
        )
        .is_none());
        // Text-shaped bodies keep the BOM behaviour that closes the
        // UTF-16-as-UTF-8 evasion.
        assert!(
            transcode_to_utf8(Some("application/json"), b"\xFF\xFEa").is_some()
        );
    }

    #[test]
    fn utf16le_json_is_transcoded_before_scanning() {
        let payload = r#"{"a":"<script>alert(1)</script>"}"#;
        let mut body = Vec::new();
        for unit in payload.encode_utf16() {
            body.extend_from_slice(&unit.to_le_bytes());
        }
        let headers =
            header("content-type", "application/json; charset=utf-16le");
        let decoded = decode_body(&headers, &body).expect("body is present");
        assert!(
            decoded.text.contains("<script>"),
            "detectors must see the payload, got {:?}",
            decoded.text
        );
    }

    #[test]
    fn utf16_bom_is_honoured_without_a_charset() {
        let payload = "q=1' OR 1=1--";
        let mut body = vec![0xFF, 0xFE];
        for unit in payload.encode_utf16() {
            body.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_body(&[], &body).expect("body is present");
        assert_eq!(decoded.text.as_ref(), payload);
    }

    #[test]
    fn gzip_body_is_decompressed() {
        let body = gzip(b"q=1' OR 1=1--");
        let decoded = decode_body(&header("content-encoding", "gzip"), &body)
            .expect("body is present");
        assert_eq!(decoded.text.as_ref(), "q=1' OR 1=1--");
    }

    #[test]
    fn content_encoding_name_is_case_insensitive() {
        let body = gzip(b"payload");
        let decoded = decode_body(&header("Content-Encoding", "GZIP"), &body)
            .expect("body is present");
        assert_eq!(decoded.text.as_ref(), "payload");
    }

    #[test]
    fn zstd_is_bounded_and_supports_multiple_fields_and_frames() {
        let mut bytes = zstd::stream::encode_all(&b"hello"[..], 1).unwrap();
        bytes.extend(zstd::stream::encode_all(&b" world"[..], 1).unwrap());
        let mut headers = header("Content-Encoding", "ZsTd");
        let decoded = decode_body(&headers, &bytes).unwrap();
        assert_eq!(decoded.text, "hello world");
        assert_eq!(decoded.inspection, BodyInspection::Inspected);
        headers.push(("content-encoding".into(), "gzip".into()));
        assert_eq!(
            decode_body(&headers, &gzip(&bytes)).unwrap().text,
            "hello world"
        );
        let raw = vec![b'a'; MAX_DECOMPRESSED_BODY + 1];
        let compressed = zstd::stream::encode_all(raw.as_slice(), 1).unwrap();
        let decoded = decode_body(&headers[..1], &compressed).unwrap();
        assert_eq!(decoded.text.len(), decompression_cap(compressed.len()));
        assert!(matches!(decoded.inspection, BodyInspection::Prefix { .. }));
        for invalid in [&b"bad zstd"[..], &bytes[..bytes.len() - 2]] {
            let decoded = decode_body(&headers[..1], invalid).unwrap();
            assert!(matches!(
                decoded.inspection,
                BodyInspection::Uninspected { .. }
            ));
        }
    }

    #[test]
    fn identity_encoding_scans_the_wire_bytes() {
        let decoded =
            decode_body(&header("content-encoding", "identity"), b"raw")
                .expect("body is present");
        assert_eq!(decoded.text.as_ref(), "raw");
    }

    #[test]
    fn unsupported_encoding_is_marked_uninspected() {
        // `br` is not decoded: the body must not vanish, but it must also
        // not be reported as inspected. The wire bytes stay scannable while
        // the inspection status tells the truth.
        let decoded = decode_body(&header("content-encoding", "br"), b"abc")
            .expect("body is present");
        assert_eq!(decoded.text.as_ref(), "abc");
        assert!(matches!(
            decoded.inspection,
            BodyInspection::Uninspected { .. }
        ));
    }

    #[test]
    fn corrupt_gzip_falls_back_to_the_encoded_bytes() {
        let decoded =
            decode_body(&header("content-encoding", "gzip"), b"\x1f\x8b\x00")
                .expect("body is present");
        assert!(!decoded.text.is_empty());
    }

    #[test]
    fn truncated_gzip_keeps_the_decoded_prefix() {
        let body = gzip(b"payload=1' OR 1=1--");
        // Drop the CRC/trailer: flate2 yields the complete plaintext and then
        // reports UnexpectedEof. The prefix must still reach the detectors.
        let truncated = &body[..body.len() - 4];
        let decoded =
            decode_body(&header("content-encoding", "gzip"), truncated)
                .expect("body is present");
        assert_eq!(decoded.text.as_ref(), "payload=1' OR 1=1--");
    }

    #[test]
    fn decompression_stops_at_the_cap() {
        // The ratio cap binds without depending on a compressor backend: a
        // 1 KiB input cannot expand past 100 KiB even from an infinite
        // reader.
        assert_eq!(decompression_cap(1024), 100 * 1024);
        // A tiny input is floored, not ratio-limited: the ratio says nothing
        // about intent below the default staging size.
        assert_eq!(decompression_cap(16), MIN_EXPANSION_FLOOR);

        // A real gzip bomb is bounded by one of the two caps and reported.
        let bomb = gzip(&vec![b'A'; 2 * MAX_DECOMPRESSED_BODY]);
        assert!(bomb.len() < 64 * 1024);
        let decoded = decode_body(&header("content-encoding", "gzip"), &bomb)
            .expect("body is present");
        assert_eq!(decoded.text.len(), decompression_cap(bomb.len()));
        assert!(decoded.text.len() <= MAX_DECOMPRESSED_BODY);
        assert!(matches!(decoded.inspection, BodyInspection::Prefix { .. }));
    }

    #[test]
    fn layered_encodings_are_undone_in_reverse_order() {
        // Applied gzip-then-zlib on the wire, so the header lists them in
        // that order and decoding starts from the last one.
        let inner = gzip(b"SELECT 1");
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&inner).expect("zlib write");
        let outer = encoder.finish().expect("zlib finish");

        let decoded =
            decode_body(&header("content-encoding", "gzip, deflate"), &outer)
                .expect("body is present");
        assert_eq!(decoded.text.as_ref(), "SELECT 1");
    }

    #[test]
    fn unknown_layer_leaves_the_body_alone() {
        let body = gzip(b"payload");
        let decoded =
            decode_body(&header("content-encoding", "gzip, br"), &body)
                .expect("body is present");
        // Not decompressed — the raw gzip bytes are what gets scanned, and
        // the inspection status says so instead of pretending it was clean.
        assert!(!decoded.text.contains("payload"));
        assert!(matches!(
            decoded.inspection,
            BodyInspection::Uninspected { .. }
        ));
    }
}
