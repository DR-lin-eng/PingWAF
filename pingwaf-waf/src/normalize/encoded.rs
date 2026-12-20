//! Bounded base64 expansion of request fields.

use super::*;

/// Upper bounds for the base64 value-unwrapping pass: nesting depth (a value
/// that is base64 of base64 of a payload) and the byte size above which a
/// value is bulk content, not a transport-wrapped parameter. 16KB covers the
/// transport-wrapped XML/JSON attack bodies observed in the wild (a 5KB wire
/// value carrying an OGNL `#context.get` payload in `\u`-escaped JSON used to
/// fall between this gate and every detector); the charset + printability
/// gates inside `b64_decode_value` remain the real quality filter.
const B64_MAX_DEPTH: usize = 2;
const B64_MAX_VALUE_LEN: usize = 16384;

/// Expand values whose entire content is base64 (`eyJpZCI6IjEgYW5kIDE9MiJ9`
/// is `{"id":"1 and 1=2"}`): whole payloads get wrapped in a transport
/// encoding the backend is known to unwrap, and no detector can see through
/// it from the wire form. For every discrete field that decodes as base64
/// into printable text an additional decoded value (`<name>.b64`) is pushed
/// and scanned like any other field — including a JSON unpack when the
/// decoded text is structured, and one URL-decode when it carries `%`
/// escapes. Values that decode to non-text (hashes, binary tokens) stay
/// untouched. Bounded by [`B64_MAX_DEPTH`] and [`B64_MAX_VALUE_LEN`].
pub(super) fn expand_base64<'a>(
    decoded_values: &mut Vec<DecodedValue<'a>>,
    max_decode_layers: usize,
    decode_escapes: bool,
) {
    let mut layer_start = 0usize;
    let mut layer_end = decoded_values.len();
    let mut depth = 0usize;
    while layer_start < layer_end && depth < B64_MAX_DEPTH {
        // Snapshot only the indices: expanding pushes into the same vector,
        // and cloning `name`/`decoded` here copied every owned body value
        // (up to 16KB each) just to read it once.
        let layer: Vec<usize> = (layer_start..layer_end)
            .filter(|&index| {
                let v = &decoded_values[index];
                v.field
                    && v.decoded.len() >= 10
                    && v.decoded.len() <= B64_MAX_VALUE_LEN
                    && v.decoded.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || b == b'+'
                            || b == b'/'
                            || b == b'='
                    })
            })
            .collect();
        for index in layer {
            // 10B floor: `MSBhbmQgMT0y` (`1 and 1=2`, 12B) rides inside JSON
            // members and falls between the old 16B gate and the 12B core
            // gate inside `b64_decode_value`. The charset + printability
            // gates there remain the real quality filter; this length check
            // only bounds work.
            let value = &decoded_values[index].decoded;
            if value.len() < 10 || value.len() > B64_MAX_VALUE_LEN {
                continue;
            }
            let Some(mut decoded) = b64_decode_value(value) else {
                continue;
            };
            // Transport-wrapped payloads often carry a second obfuscation
            // layer inside (`\u0074…` JavaScript/Java escapes); the decoded
            // value is already a deliberately encoded surface, so the escape
            // pass runs regardless of level.
            if decoded.contains("\\u") || decoded.contains("\\x") {
                decoded = decode_escapes_owned(&decoded);
            }
            if decoded.contains('%') || decoded.contains("&#") {
                decoded =
                    decode_value(&decoded, max_decode_layers, decode_escapes)
                        .into_owned();
            }
            if decoded.is_empty() || decoded.len() > B64_MAX_VALUE_LEN {
                continue;
            }
            // Transport padding smuggles bare control characters past the
            // 90% printability gate (stray NUL between `OR` and the block
            // comment, lone CR): every SQL keyword lexer downstream loses
            // the token (`or\0` is not `\bor\b`). Replace them with spaces —
            // same trade as the JSON control-char retry below, spaces keep
            // token boundaries a delete would glue away.
            if decoded.chars().any(|c| {
                c.is_ascii_control() && c != '\t' && c != '\n' && c != '\r'
            }) {
                decoded = decoded
                    .chars()
                    .map(|c| {
                        if c.is_ascii_control()
                            && c != '\t'
                            && c != '\n'
                            && c != '\r'
                        {
                            ' '
                        } else {
                            c
                        }
                    })
                    .collect();
            }
            let source = decoded_values[index].source;
            let name = Cow::Owned(if decoded_values[index].name.is_empty() {
                "b64".to_string()
            } else {
                format!("{}.b64", decoded_values[index].name)
            });
            // The decoded value becomes a field, so a cut inside it is not a
            // blob-coverage question; the scratch flag is discarded.
            let mut ignored_truncation = false;
            if looks_like_json(&decoded)
                && unpack_string_json(
                    &decoded,
                    0,
                    &name,
                    max_decode_layers,
                    decode_escapes,
                    decoded_values,
                    &mut ignored_truncation,
                )
            {
                continue;
            }
            // Obfuscated transports sometimes carry bare control characters
            // in JSON structure positions (stray CR between key and colon,
            // NUL before the closing brace) — a strict parse refuses those,
            // so replace them with spaces and retry once. Space keeps the
            // token boundaries a plain delete would glue away (`droP\n1`
            // must not become `droP1`).
            if looks_like_json(&decoded) {
                let had_control = decoded.chars().any(|c| c.is_ascii_control());
                if had_control {
                    let stripped: String = decoded
                        .chars()
                        .map(|c| if c.is_ascii_control() { ' ' } else { c })
                        .collect();
                    if unpack_string_json(
                        &stripped,
                        0,
                        &name,
                        max_decode_layers,
                        decode_escapes,
                        decoded_values,
                        &mut ignored_truncation,
                    ) {
                        continue;
                    }
                }
            }
            decoded_values.push(DecodedValue {
                source,
                name,
                decoded: Cow::Owned(decoded),
                field: true,
                text: true,
            });
        }
        layer_start = layer_end;
        layer_end = decoded_values.len();
        depth += 1;
    }
}

/// Quoted-run b64 extraction. Some transports hide the payload inside a
/// larger text surface (a JSON array of `\uXXXX`-escaped strings, a quoted
/// member in a form field): the whole value is not base64 so
/// [`expand_base64`] skips it, but the classic b64 run sits inside string
/// quotes after the escape pass. Require the run to open and close inside
/// matching string quotes — UA tokens and header blobs never do — and let
/// the charset + printability gates inside [`b64_decode_value`] reject hex
/// hashes and camelCase words. Strict-only: the escape pass that exposes
/// these runs does not run below Strict.
pub(super) fn expand_b64_substrings<'a>(
    decoded_values: &mut Vec<DecodedValue<'a>>,
    strict: bool,
) {
    if !strict {
        return;
    }
    let layer: Vec<usize> = (0..decoded_values.len())
        .filter(|&index| {
            let v = &decoded_values[index];
            v.field
                && !v.name.contains(".b64")
                && v.decoded.len() >= 16
                && (v.decoded.contains('"') || v.decoded.contains('\''))
        })
        .collect();
    for index in layer {
        // Collect the decoded runs first: `decoded_values` cannot be pushed
        // to while `value` is borrowed, and the old snapshot copied every
        // candidate value just to work around that.
        let mut runs: Vec<String> = Vec::new();
        {
            let value = &decoded_values[index].decoded;
            let bytes = value.as_bytes();
            let mut i = 0usize;
            while i + 1 < bytes.len() && runs.len() < 4 {
                // Run must open right behind a string quote. Single quotes
                // count too: SQL/Python string literals carry payloads the
                // same way (`{'id': 'MCcgfHwg…='}` unwraps to a
                // UNION/tautology chain), and the white corpus's only
                // single-quoted runs are camelCase API names that the
                // printability gate inside [`b64_decode_value`] rejects
                // after decoding.
                if bytes[i] != b'"' && bytes[i] != b'\'' {
                    i += 1;
                    continue;
                }
                let quote = bytes[i];
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'+'
                        || bytes[end] == b'/'
                        || bytes[end] == b'=')
                {
                    end += 1;
                }
                let run_len = end - start;
                // Close straight into the matching quote; padding may
                // precede it.
                if run_len >= 16 && end < bytes.len() && bytes[end] == quote {
                    if let Some(decoded) = b64_decode_value(&value[start..end])
                    {
                        runs.push(decoded);
                    }
                    i = end + 1;
                } else {
                    i = end.max(start + 1);
                }
            }
        }
        let source = decoded_values[index].source;
        for decoded in runs {
            let name = Cow::Owned(if decoded_values[index].name.is_empty() {
                "b64q".to_string()
            } else {
                format!("{}.b64q", decoded_values[index].name)
            });
            decoded_values.push(DecodedValue {
                source,
                name,
                decoded: Cow::Owned(decoded),
                field: true,
                text: true,
            });
        }
    }
}

/// Decode a value that is *entirely* base64 into text. `None` when the value
/// carries anything outside the base64 alphabet (data URIs, signed tokens,
/// hex hashes decode to binary and fail the printability gate anyway).
/// Lenient decode engine: the stock STANDARD engine rejects non-canonical
/// trailing bits, but mainstream server decoders (python `binascii`, Java
/// `util.Base64` without strict flags) accept them — a payload wrapped by
/// such an encoder (`…S0` ending in a symbol whose low bits are nonzero)
/// decodes on the backend while the WAF's `b64_decode_value` returned None,
/// hiding the whole transport layer. The charset and printability gates
/// around the decode are the quality filter; trailing-bit leniency only
/// widens what reaches them.
static B64_ENGINE: Lazy<base64::engine::general_purpose::GeneralPurpose> =
    Lazy::new(|| {
        use base64::engine::GeneralPurposeConfig as Cfg;
        base64::engine::general_purpose::GeneralPurpose::new(
            &base64::alphabet::STANDARD,
            Cfg::new().with_decode_allow_trailing_bits(true),
        )
    });

fn b64_decode_value(s: &str) -> Option<String> {
    use base64::Engine as _;
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
    }) {
        return None;
    }
    let core = s.trim_end_matches('=');
    if core.len() < 12 {
        return None;
    }
    let pad = (4 - core.len() % 4) % 4;
    if pad == 3 {
        return None;
    }
    let mut buf = String::with_capacity(core.len() + pad);
    buf.push_str(core);
    for _ in 0..pad {
        buf.push('=');
    }
    let raw = B64_ENGINE.decode(buf.as_bytes()).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let printable = text
        .bytes()
        .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    if printable * 10 < text.len() * 9 {
        return None;
    }
    Some(text)
}
