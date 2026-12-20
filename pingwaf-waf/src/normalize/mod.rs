//! Input normalization: URL decoding, HTML entity decoding, escape-sequence
//! decoding, path collapsing, query string and cookie parsing.
//!
//! Everything the detection stages look at flows through here first so that
//! signature matching and libinjection always see attacker-decoded payloads
//! rather than their obfuscated wire form.
//!
//! The normalized view *borrows* the request's headers and body instead of
//! copying them — the wire-format data already lives in [`RequestData`]
//! upstream, and duplicating it per request was the engine's largest
//! avoidable allocation cost.

pub mod body;
pub mod html;
pub mod path;
pub mod uploads;
pub mod url;

mod encoded;
mod fields;
mod structured;
#[cfg(test)]
mod tests;

use encoded::{expand_b64_substrings, expand_base64};
use fields::{
    multipart_boundary, multipart_part_name, parse_cookies, parse_form_body,
    parse_query,
};
use std::borrow::Cow;
use structured::{looks_like_json, unpack_json, unpack_string_json};

use once_cell::sync::Lazy;

use crate::normalize::body::{decode_body, BodyInspection};
use crate::normalize::html::decode_entities;
use crate::normalize::path::normalize as normalize_path;
use crate::normalize::url::multi_decode;

/// Where a particular decoded value came from. Used for logging and for
/// per-source weight tuning in the rule engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueSource {
    QueryParam,
    Header,
    Cookie,
    Body,
    Path,
}

impl ValueSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ValueSource::QueryParam => "query",
            ValueSource::Header => "header",
            ValueSource::Cookie => "cookie",
            ValueSource::Body => "body",
            ValueSource::Path => "path",
        }
    }
}

/// A single normalized field of the request, paired with its decoded form.
#[derive(Debug, Clone)]
pub struct DecodedValue<'a> {
    pub source: ValueSource,
    /// Parameter / header / cookie name (empty for the path itself).
    pub name: Cow<'a, str>,
    /// Value after URL-decoding, entity decoding and (optionally) escape
    /// decoding. Borrowed when the wire form needed no transformation, which
    /// is the common case and avoids one String per field.
    pub decoded: Cow<'a, str>,
    /// `true` when the value is a discrete input field (query param, cookie,
    /// header, form member, JSON member) rather than an opaque body blob.
    /// Typed fields are the classic injection surface and carry full
    /// severity; bulk blobs (analytics JSON dumps, pasted HTML) often
    /// contain the same strings benignly, so the engine weights blob hits
    /// as weak signals.
    pub field: bool,
    /// Full severity despite not being a field.
    ///
    /// The blob path is chosen by the *container*, and the container is
    /// attacker-controlled: malformed JSON, a multipart part that declares
    /// `application/octet-stream`, or a payload past the form cap all land in
    /// the blob. Demoting those made "type one brace less" a bypass
    /// (2026-11-19 review, DR32-01/02). This flag marks a blob whose content
    /// is textual and was *not* fully unpacked into members — the only
    /// carrier of what the client sent — so the detectors score it normally.
    /// A blob that was parsed into members, or that is binary, keeps the weak
    /// weighting.
    pub text: bool,
}

/// Fully normalized view of an inbound HTTP request. Borrows the request's
/// headers and body; only decoded/parsed material is owned.
#[derive(Debug, Clone)]
pub struct NormalizedRequest<'a> {
    /// Uppercased method — borrowed when the wire form was already uppercase
    /// (the common case), owned otherwise.
    pub method: Cow<'a, str>,
    pub path: Cow<'a, str>,
    /// Path plus `?query`, with the path portion normalized.
    pub full_uri: String,
    /// The request's own header list, borrowed verbatim. Header lookups are
    /// ASCII case-insensitive.
    pub headers: &'a [(String, String)],
    /// Effective host resolved by the site router, or the header fallback when
    /// the caller did not supply one. HTTP/2 authority lives in the URI and is
    /// not part of the header list.
    pub host: &'a str,
    pub body: Option<&'a [u8]>,
    /// The body as text for the detectors: `Content-Encoding` undone and
    /// non-UTF-8 bytes mapped through Latin-1 instead of dropping the whole
    /// body. Borrows the wire bytes when they were already plain UTF-8.
    pub body_text: Option<Cow<'a, str>>,
    /// Whether `body_text` covers the whole body or only a prefix. The engine
    /// copies this into the verdict so a truncated/undecoded body can never
    /// look like a clean pass.
    pub body_inspection: BodyInspection,
    pub cookies: Vec<(Cow<'a, str>, Cow<'a, str>)>,
    /// Flat list of every decoded value the detectors should scan.
    pub decoded_values: Vec<DecodedValue<'a>>,
    /// Scan-surface truncations that happened while normalizing. Kept apart
    /// from `body_inspection` because a query or a form can be truncated
    /// without any body-encoding issue.
    pub truncation: Truncation,
}

/// Scan-surface truncations that happened while normalizing.
///
/// A request that fell out of the scan surface must never look like a clean
/// pass: the engine copies this into the verdict, the data plane turns it
/// into an event, and `body_stage_policy = strict` rejects it. The previous
/// shape dropped the bytes silently, which made "pad the payload past an
/// internal cap" a stable bypass (2026-11-13 audit, P1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Truncation {
    pub query_params: bool,
    pub form_params: bool,
    pub multipart_parts: bool,
    /// A single multipart part was longer than the per-value decode cap. This
    /// is a *value* truncation, not a structural one: the part list is intact,
    /// the tail of one field was not decoded. Keeping it separate matters
    /// because `multipart-parts` is the marker an operator reads as "the part
    /// list was cut" (review of 0.32.33, H1).
    pub multipart_values: bool,
    pub decoded_values: bool,
    pub value_len: bool,
    pub body_scan_cap: bool,
}

impl Truncation {
    pub fn is_empty(self) -> bool {
        !(self.query_params
            || self.form_params
            || self.multipart_parts
            || self.multipart_values
            || self.decoded_values
            || self.value_len
            || self.body_scan_cap)
    }

    /// A stable, log-friendly marker, or `None` when nothing was truncated.
    pub fn detail(self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut reasons: Vec<&str> = Vec::new();
        if self.query_params {
            reasons.push("query-params");
        }
        if self.form_params {
            reasons.push("form-params");
        }
        if self.multipart_parts {
            reasons.push("multipart-parts");
        }
        if self.multipart_values {
            reasons.push("multipart-values");
        }
        if self.decoded_values {
            reasons.push("decoded-values");
        }
        if self.value_len {
            reasons.push("value-len");
        }
        if self.body_scan_cap {
            reasons.push("body-scan-cap");
        }
        Some(format!("request=truncated({})", reasons.join(",")))
    }
}

impl NormalizedRequest<'_> {
    /// Body as text for rule evaluation. `None` only when the request had no
    /// body; a body that is binary or compressed still yields text (see
    /// [`body_text`](Self::body_text)).
    pub fn body_str(&self) -> Option<&str> {
        self.body_text.as_deref()
    }

    /// Case-insensitive header lookup; returns the first match.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Host header (falls back to `:authority` for HTTP/2 captures).
    pub fn host(&self) -> &str {
        self.host
    }

    /// User-Agent header (empty when absent).
    pub fn user_agent(&self) -> &str {
        self.header("user-agent").unwrap_or("")
    }
}

/// Headers whose value should never be inspected as user-controlled data.
/// Skipping these keeps the signature engine from firing on, e.g., the
/// `Cookie` header itself when we already inspect its parsed components.
const SKIP_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "proxy-authorization",
    "content-length",
    "transfer-encoding",
];

/// ASCII case-insensitive substring test for content-type sniffing. The
/// content type is a header value the detectors never scan, so a lowercased
/// copy per request was pure cost; `eq_ignore_ascii_case` on a sliding window
/// is allocation-free and byte-equivalent to `to_ascii_lowercase().contains()`.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Decode and normalize an entire request.
///
/// `max_decode_layers` caps how many URL-decoding passes are applied to defend
/// against double / triple-encoded payloads without opening a CPU DoS.
/// `decode_escapes` additionally resolves `\xHH` / `\uHHHH` sequences — a
/// Strict-level extra pass, off by default to keep the Normal hot path lean.
#[allow(clippy::too_many_arguments)]
pub fn normalize_request<'a>(
    method: &'a str,
    raw_path: &'a str,
    raw_query: &'a str,
    headers: &'a [(String, String)],
    body: Option<&'a [u8]>,
    max_decode_layers: usize,
    decode_escapes: bool,
) -> NormalizedRequest<'a> {
    normalize_request_with_host(
        method,
        raw_path,
        raw_query,
        headers,
        body,
        max_decode_layers,
        decode_escapes,
        None,
    )
}

/// Like [`normalize_request`], but uses the host already resolved by the site
/// router. HTTP/2 requests carry their authority in the URI, not in the
/// ordinary header list, so deriving `http.host` from headers alone makes a
/// rule written against the visible site name miss.
#[allow(clippy::too_many_arguments)]
pub fn normalize_request_with_host<'a>(
    method: &'a str,
    raw_path: &'a str,
    raw_query: &'a str,
    headers: &'a [(String, String)],
    body: Option<&'a [u8]>,
    max_decode_layers: usize,
    decode_escapes: bool,
    effective_host: Option<&'a str>,
) -> NormalizedRequest<'a> {
    let decoded_path_raw = multi_decode(raw_path, max_decode_layers);
    // Path normalization is a no-op for the overwhelming majority of paths
    // (no `%`, no `//`, no dot segments, no fragment); keep the decoded form
    // borrowed instead of materializing a fresh String for it.
    let normalized_path: Cow<'a, str> = match &decoded_path_raw {
        Cow::Borrowed(raw) => match normalize_path(raw) {
            Cow::Borrowed(_) => Cow::Borrowed(*raw),
            Cow::Owned(owned) => Cow::Owned(owned),
        },
        Cow::Owned(decoded) => Cow::Owned(normalize_path(decoded).into_owned()),
    };

    let mut decoded_values = Vec::with_capacity(8);
    let mut truncation = Truncation::default();
    decoded_values.push(DecodedValue {
        source: ValueSource::Path,
        name: Cow::Borrowed(""),
        decoded: decoded_path_raw,
        field: true,
        text: true,
    });

    // Build the decoded URI in one allocation; `parse_query` appends the
    // `?k=v&…` suffix while it parses, so no intermediate Vec of pairs and no
    // second join pass exist. NOTE: the raw query is split on `&` *before*
    // decoding so that an encoded `%26` inside a value is not mistaken for a
    // separator. Each key/value is then multi-decoded inside `parse_query`.
    let mut full_uri =
        String::with_capacity(normalized_path.len() + raw_query.len() + 1);
    full_uri.push_str(&normalized_path);
    parse_query(
        raw_query,
        max_decode_layers,
        decode_escapes,
        &mut decoded_values,
        &mut truncation,
        &mut full_uri,
    );

    // The method only needs re-allocating when the wire form was not already
    // uppercase; proxy stacks hand us uppercase methods ~always.
    let method = if method.bytes().any(|b| b.is_ascii_lowercase()) {
        Cow::Owned(method.to_ascii_uppercase())
    } else {
        Cow::Borrowed(method)
    };

    let mut cookies = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            parse_cookies(
                v,
                max_decode_layers,
                decode_escapes,
                &mut cookies,
                &mut decoded_values,
            );
            continue;
        }
        if SKIP_HEADERS.iter().any(|s| k.eq_ignore_ascii_case(s)) {
            continue;
        }
        let decoded = decode_value(v, max_decode_layers, decode_escapes);
        decoded_values.push(DecodedValue {
            source: ValueSource::Header,
            name: Cow::Borrowed(k.as_str()),
            decoded,
            field: true,
            text: true,
        });
    }

    // Decoded once and reused: the same text feeds both the per-value scan
    // list built below and the rule engine's `body` operand. `Content-Encoding`
    // is undone first, and a body that is not valid UTF-8 is mapped rather
    // than skipped — see `normalize::body` for why the old early exit was an
    // evasion.
    let decoded_body = body.and_then(|bytes| decode_body(headers, bytes));
    let (body_text, body_inspection) = match decoded_body {
        Some(decoded) => (Some(decoded.text), decoded.inspection),
        None => (None, BodyInspection::Inspected),
    };
    let body_values_start = decoded_values.len();

    if let Some(text) = body_text.as_deref() {
        // Bound the parse/scan surface independently of the decompression
        // cap: parsing a 1 MiB form into values costs far more than the
        // request's wire size, and the excess would only be dropped by the
        // per-value cap afterwards. The prefix is still scanned; the engine
        // marks the request truncated so the data plane can reject it.
        let text = if text.len() > MAX_SCAN_BODY_BYTES {
            let mut end = MAX_SCAN_BODY_BYTES;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            truncation.body_scan_cap = true;
            &text[..end]
        } else {
            text
        };
        // Form-encoded bodies are split into parameters so each value is
        // inspected separately; anything else is scanned as a single blob.
        let content_type = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or_default();
        if contains_ci(content_type, "multipart/form-data") {
            // Boundaries are case-sensitive, so the parser takes the original
            // header value rather than the lower-cased copy. Textual parts
            // become typed fields; without that the whole body stayed one
            // `field: false` blob and a single SQLi/XSS hit only scored 2.
            let mut uncovered_part = false;
            if let Some(boundary) = multipart_boundary(content_type) {
                let delimiter = format!("--{boundary}");
                let mut parts = text.split(&delimiter);
                // A part we cannot read as text is not "covered" by a typed
                // member: its bytes only exist in the blob below, so the blob
                // must score normally when it is textual. Skipping the part
                // used to make `Content-Type: application/octet-stream` a way
                // to hide a payload from the field-level detectors.
                for part in parts.by_ref().take(MAX_MULTIPART_PARTS) {
                    let part = part.strip_prefix("\r\n").unwrap_or(part);
                    if part.is_empty() || part.starts_with("--") {
                        continue;
                    }
                    let Some((head, content)) = part
                        .split_once("\r\n\r\n")
                        .or_else(|| part.split_once("\n\n"))
                    else {
                        continue;
                    };
                    let head_lower = head.to_ascii_lowercase();
                    // File parts are bytes, not form input: the blob below
                    // still scans them.
                    if head_lower.contains("filename=") {
                        // A file the operator uploaded is not a typed form
                        // field: keep the weak weighting so uploading a SQL
                        // dump, an access log or an ASCII-heavy PDF does not
                        // block on strings those files legitimately contain.
                        continue;
                    }
                    if head_lower.contains("content-type:")
                        && !head_lower.contains("text/")
                        && !head_lower.contains("json")
                        && !head_lower.contains("xml")
                    {
                        uncovered_part = true;
                        continue;
                    }
                    let content =
                        content.strip_suffix("\r\n").unwrap_or(content);
                    let content = content.strip_suffix('\n').unwrap_or(content);
                    // Bound the decode work per part as well: the global
                    // truncation below caps the scan surface, but decoding a
                    // 100 MB textual part first would already have cost the
                    // memory. A long tail is a binary upload, not form input.
                    let content = if content.len() > MAX_DECODED_VALUE_LEN {
                        let mut end = MAX_DECODED_VALUE_LEN;
                        while end > 0 && !content.is_char_boundary(end) {
                            end -= 1;
                        }
                        // The tail of this part was not decoded into a member;
                        // the blob below is the only place it is scanned. It is
                        // a value-level cut, not a structural one.
                        truncation.multipart_values = true;
                        &content[..end]
                    } else {
                        content
                    };
                    decoded_values.push(DecodedValue {
                        source: ValueSource::Body,
                        name: Cow::Owned(multipart_part_name(head)),
                        // Owned: the part slices borrow the temporarily
                        // decompressed body, which is moved into the result
                        // further down.
                        decoded: Cow::Owned(
                            decode_value_form(
                                content,
                                max_decode_layers,
                                decode_escapes,
                            )
                            .into_owned(),
                        ),
                        field: true,
                        text: true,
                    });
                }
                if parts.next().is_some() {
                    truncation.multipart_parts = true;
                }
            }
            // Keep the raw body as a blob too: file parts are not form
            // fields, and the blob scan still covers them. When the parts
            // were fully unpacked the members carry the payload, so the blob
            // stays weak; a truncated part surface means the blob is the only
            // carrier and must score normally.
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let full = (truncation.multipart_parts
                || truncation.multipart_values
                || uncovered_part)
                && looks_textual(&blob);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: full,
            });
        } else if contains_ci(content_type, "application/x-www-form-urlencoded")
        {
            parse_form_body(
                text,
                max_decode_layers,
                decode_escapes,
                &mut decoded_values,
                &mut truncation,
            );
            // Keep the raw body as a blob too, matching multipart/JSON: a
            // payload that a per-value cap cut off is still covered by the
            // linear blob scan. A truncated form surface leaves the tail in
            // this blob only, so it scores normally instead of as a weak
            // signal (DR32-02: parameter 513 used to be a free bypass).
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let full = truncation.form_params && looks_textual(&blob);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: full,
            });
        } else if contains_ci(content_type, "json") || looks_like_json(text) {
            // Structured bodies: keep the raw blob (bulk content can be
            // benign), then add every string member as a *field* so the
            // detectors see typed inputs — with JSON escape handling
            // (`\u003c`) resolved by the parser itself.
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let blob_index = decoded_values.len();
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: false,
            });
            let before = decoded_values.len();
            let members_truncated = unpack_json(
                text,
                max_decode_layers,
                decode_escapes,
                &mut decoded_values,
            );
            // A body the parser could not unpack (or could only partly
            // unpack) has no members to carry the payload: the blob is the
            // request. This is the DR32-01 shape — one missing brace used to
            // turn a blocked statement into a 2-point weak signal.
            if decoded_values.len() == before || members_truncated {
                if let Some(blob) = decoded_values.get_mut(blob_index) {
                    blob.text = looks_textual(&blob.decoded);
                }
            }
        } else {
            // No container to unpack: whatever the client sent is the input.
            let decoded = decode_value(text, max_decode_layers, decode_escapes);
            let blob = decoded.into_owned();
            let full = looks_textual(&blob);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(blob),
                field: false,
                text: full,
            });
        }
    }

    // Body values may borrow `body_text`, which is a local Cow (and may be
    // owned after decompression). Copy only the borrowed body entries before
    // moving `body_text` into the returned struct; query/header/path values
    // keep their zero-copy borrows.
    for value in &mut decoded_values[body_values_start..] {
        let owned = match &value.decoded {
            Cow::Borrowed(text) => Some(text.to_string()),
            Cow::Owned(_) => None,
        };
        if let Some(text) = owned {
            value.decoded = Cow::Owned(text);
        }
    }

    expand_base64(&mut decoded_values, max_decode_layers, decode_escapes);
    expand_b64_substrings(&mut decoded_values, decode_escapes);

    // Bound the total scan surface, not just individual parser inputs. A
    // 64 KiB query or a base64-expanded form can otherwise create thousands of
    // values (and thousands of AC/regex passes) from one small request.
    if decoded_values.len() > MAX_DECODED_VALUES {
        truncation.decoded_values = true;
        decoded_values.truncate(MAX_DECODED_VALUES);
    }
    for value in &mut decoded_values {
        if value.decoded.len() > MAX_DECODED_VALUE_LEN {
            truncation.value_len = true;
            let mut end = MAX_DECODED_VALUE_LEN;
            while end > 0 && !value.decoded.is_char_boundary(end) {
                end -= 1;
            }
            // Truncate an owned buffer in place (the large body blobs are
            // owned) and re-slice a borrowed one; the old shape always
            // allocated a second copy while the original was still alive.
            let truncated: Option<&'a str> = match &value.decoded {
                Cow::Borrowed(borrowed) => {
                    let borrowed: &'a str = borrowed;
                    Some(&borrowed[..end])
                },
                Cow::Owned(_) => None,
            };
            match truncated {
                Some(borrowed) => value.decoded = Cow::Borrowed(borrowed),
                None => {
                    if let Cow::Owned(owned) = &mut value.decoded {
                        owned.truncate(end);
                    }
                },
            }
        }
    }

    let host = effective_host
        .filter(|host| !host.is_empty())
        .or_else(|| {
            headers
                .iter()
                .find(|(name, _)| {
                    name.eq_ignore_ascii_case("host")
                        || name.eq_ignore_ascii_case(":authority")
                })
                .map(|(_, value)| value.as_str())
        })
        .unwrap_or("");

    NormalizedRequest {
        method,
        path: normalized_path,
        full_uri,
        headers,
        host,
        body,
        body_text,
        body_inspection,
        cookies,
        decoded_values,
        truncation,
    }
}

/// Canonical path used for scope and exemption matching.
///
/// Decoding and dot-segment resolution only run when the raw path could hide
/// a different path (`%`, `..`, `//`, `/.`), so the common case stays an
/// allocation-free borrow. `None` means the path cannot be scoped safely (a
/// fragment or matrix-parameter smuggling) and callers must not match it
/// against a scope. This is the one implementation shared by path exceptions,
/// the WAF scope filter and the challenge exemption list; the raw-path prefix
/// comparison they used to have let `/api/../admin` match `/api/*` while the
/// origin resolved it to `/admin` (2026-11-13 audit, P1).
pub fn canonical_scope_path(path: &str) -> Option<Cow<'_, str>> {
    if path.contains('#') || path.contains("..;") {
        return None;
    }
    if !(path.contains('%')
        || path.contains("..")
        || path.contains("//")
        || path.contains("/."))
    {
        return Some(Cow::Borrowed(path));
    }
    // Keep this in lock-step with the engine's default decode depth. A site
    // configured for more layers may see a more-decoded path in the engine;
    // the conservative safe reading is to scope what three layers expose.
    let decoded = url::multi_decode(path, 3);
    Some(Cow::Owned(path::normalize(&decoded).into_owned()))
}

/// Run URL multi-decoding plus HTML entity decoding, returning a stable form
/// safe for signature matching. With `decode_escapes`, `\xHH` / `\uHHHH`
/// sequences are resolved as well.
pub fn decode_value<'a>(
    input: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
) -> Cow<'a, str> {
    let url_decoded = multi_decode(input, max_decode_layers);
    // `decode_entities` copies whenever the value contains `&`; only do that
    // when an entity actually decodes (URLs in Referer headers, form-encoded
    // bodies and JSON strings all contain bare `&`).
    let out = if url_decoded.contains('&')
        && html::has_decodable_entity(&url_decoded)
    {
        Cow::Owned(decode_entities(&url_decoded))
    } else {
        url_decoded
    };
    // Escape resolution is only meaningful when a marker is present. The
    // previous shape wrapped `decode_escapes_owned` in `Cow::Owned`
    // unconditionally, which allocated and copied the whole value for every
    // Strict-level request even when nothing changed — the very fast path
    // `decode_escapes` exists for was thrown away one layer up.
    let out = if decode_escapes && has_escape_marker(&out) {
        Cow::Owned(decode_escapes_owned(&out))
    } else {
        out
    };
    // Escape resolution can expose a fresh percent layer (`\u0025\u0032\u0035`
    // → `%25`) that the pre-escape multi_decode never saw; re-run the bounded
    // percent pass so the innermost form is readable to the detectors.
    if out.contains('%') && url::has_percent_escape(&out) {
        Cow::Owned(multi_decode(&out, max_decode_layers).into_owned())
    } else {
        out
    }
}

/// `decode_value` with form-encoding semantics: a bare `+` means space, the
/// way every mainstream runtime (nginx, PHP, Tomcat, …) parses query strings
/// and `application/x-www-form-urlencoded` bodies. Without it a payload like
/// `' OR 1=1--` sent as `%27+OR+1%3D1--` keeps its `+` separators and every
/// whitespace-sensitive detector (fingerprinting, regexes) sees one token and
/// walks past. Literal `+` stays reachable via `%2B`, and header / cookie /
/// path values use plain [`decode_value`] because there `+` is a literal.
fn decode_value_form<'a>(
    input: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
) -> Cow<'a, str> {
    if input.contains('+') {
        return Cow::Owned(
            decode_value(
                &input.replace('+', " "),
                max_decode_layers,
                decode_escapes,
            )
            .into_owned(),
        );
    }
    decode_value(input, max_decode_layers, decode_escapes)
}

/// `true` when `input` carries a `\xHH` / `\uHHHH` escape marker. Shared by
/// [`decode_escapes`] (its fast path) and [`decode_value`] (so the Strict
/// level can skip the owned copy when no marker is present).
fn has_escape_marker(input: &str) -> bool {
    input.contains("\\x")
        || input.contains("\\X")
        || input.contains("\\u")
        || input.contains("\\U")
}

/// Resolve `\xHH` and `\uHHHH` escape sequences. Returns the input untouched
/// (borrowed) when it contains no escape marker, so the Normal-level path
/// never allocates for this.
pub fn decode_escapes(input: &str) -> Cow<'_, str> {
    if !has_escape_marker(input) {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'x' | b'X' | b'u' | b'U')
        {
            let width = if matches!(bytes[i + 1], b'x' | b'X') {
                2
            } else {
                4
            };
            let hex_end = (i + 2 + width).min(bytes.len());
            if hex_end == i + 2 + width
                && bytes[i + 2..hex_end].iter().all(|b| b.is_ascii_hexdigit())
            {
                let n = u32::from_str_radix(&input[i + 2..hex_end], 16)
                    .unwrap_or(0);
                if let Some(c) = char::from_u32(n) {
                    out.push(c);
                    i = hex_end;
                    continue;
                }
            }
        }
        // Copy one full UTF-8 scalar (not one byte) so multi-byte sequences
        // pass through verbatim.
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    Cow::Owned(out)
}

fn decode_escapes_owned(input: &str) -> String {
    match decode_escapes(input) {
        Cow::Borrowed(s) => s.to_string(),
        Cow::Owned(s) => s,
    }
}

/// Whether a decoded blob is text a client could have typed.
///
/// Binary uploads decode (lossily) into replacement characters and control
/// bytes; an injection typed into a body does not. This is what keeps the
/// weak weighting for genuine file uploads while a textual payload that the
/// container hid from the parser scores normally.
fn looks_textual(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut total = 0usize;
    let mut control = 0usize;
    for ch in value.chars() {
        total += 1;
        if ch == '\u{FFFD}'
            || (ch.is_control() && ch != '\t' && ch != '\n' && ch != '\r')
        {
            control += 1;
        }
    }
    control * 20 <= total
}

/// Hard caps for the query/decoded scan surface. These are deliberately
/// independent of the wire body cap: one 64 KiB query can otherwise expand
/// into thousands of independently scanned values.
const MAX_QUERY_PARAMS: usize = 256;
/// Form parameters parsed per request. Parsing stops here instead of parsing
/// a 1 MiB body into hundreds of thousands of values and truncating after
/// the fact (2026-11-13 audit, P1: 1.5 KiB of gzip expanded to ~80 MB).
const MAX_FORM_PARAMS: usize = 512;
const MAX_DECODED_VALUES: usize = 2048;
const MAX_DECODED_VALUE_LEN: usize = 8 * 1024;
const MAX_MULTIPART_PARTS: usize = 64;
/// Parse/scan surface for one body. Staging caps the wire bytes at 64 KiB by
/// default; this bounds the decompressed form so parsing work stays
/// proportional to a request a normal client sends.
const MAX_SCAN_BODY_BYTES: usize = 256 * 1024;
