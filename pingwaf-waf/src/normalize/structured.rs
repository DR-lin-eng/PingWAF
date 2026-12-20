//! Extract bounded JSON values, including nested JSON strings.

use super::*;

/// Upper bounds that keep JSON unpacking a bounded operation regardless of
/// what the client sends: recursion depth, per-value byte length and the
/// total number of extracted members. The depth budget covers a nested
/// serialized-JSON string (telemetry beacons embed JSON-in-JSON three to
/// four levels deep), so the walk may descend into a string member's own
/// object tree as well.
const JSON_MAX_DEPTH: usize = 6;
const JSON_MAX_VALUE_LEN: usize = 4096;
const JSON_MAX_VALUES: usize = 64;

/// A JSON-looking body: JSON content type or an object/array opening brace
/// after leading whitespace. The sniff only *enables* the parse — a parse
/// failure falls back to blob-only scanning.
pub(super) fn looks_like_json(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

/// Recursively extract string members of a JSON body as typed fields. The
/// parser resolves JSON escape sequences (`\u003c`, `\/`) for us, closing
/// the escape-obfuscation gap without turning on the Strict escape pass.
/// Bounded by [`JSON_MAX_DEPTH`], [`JSON_MAX_VALUE_LEN`] and
/// [`JSON_MAX_VALUES`]; a parse failure simply yields nothing.
pub(super) fn unpack_json<'a>(
    body: &str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
) -> bool {
    if body.len() > JSON_MAX_VALUE_LEN * 64 {
        return true;
    }
    let Ok(root) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let mut count = 0usize;
    let mut truncated = false;
    walk_json(
        &root,
        0,
        String::new(),
        max_decode_layers,
        decode_escapes,
        decoded_values,
        &mut count,
        &mut truncated,
    );
    truncated
}

/// Parse a string value that is itself serialized JSON and unpack its
/// members into `decoded_values` under `path`. Returns `true` when the value
/// was replaced by its unpacked members — the caller must then *not* push
/// the container string itself (the `"key":value` shape trips libinjection's
/// quote-keyword fingerprint on benign structured payloads). Depth shares
/// the [`JSON_MAX_DEPTH`] budget of the surrounding walk.
pub(super) fn unpack_string_json<'a>(
    s: &str,
    depth: usize,
    path: &str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
    truncated: &mut bool,
) -> bool {
    if depth >= JSON_MAX_DEPTH || s.is_empty() || s.len() > JSON_MAX_VALUE_LEN {
        return false;
    }
    // A quoting wrapper around the payload (`id='{"id":"…"}'` in a query —
    // a SQL/string-concatenation artifact the backend still strips before
    // parsing) must not hide the members. One shell layer, matching quotes.
    let stripped = s.trim();
    let stripped = {
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2
            && (bytes[0] == b'\'' || bytes[0] == b'"')
            && bytes[bytes.len() - 1] == bytes[0]
        {
            &stripped[1..stripped.len() - 1]
        } else {
            stripped
        }
    };
    if !looks_like_json(stripped) {
        return false;
    }
    let Ok(nested) = serde_json::from_str::<serde_json::Value>(stripped) else {
        return false;
    };
    let before = decoded_values.len();
    let mut count = 0usize;
    // The nested walk shares the caller's truncation flag: a member hidden by
    // the budget inside a serialized-JSON string is just as unextracted as one
    // at the top level, and the container is replaced either way.
    walk_json(
        &nested,
        depth + 1,
        path.to_string(),
        max_decode_layers,
        decode_escapes,
        decoded_values,
        &mut count,
        truncated,
    );
    // Replace the container only when members were actually extracted —
    // a value the depth budget rejected stays put rather than vanishing.
    decoded_values.len() > before
}

#[allow(clippy::too_many_arguments)]
fn walk_json<'a>(
    value: &serde_json::Value,
    depth: usize,
    path: String,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
    count: &mut usize,
    truncated: &mut bool,
) {
    if *count >= JSON_MAX_VALUES {
        // Members past the extraction budget are not in the field set; the
        // blob is the only place their bytes are scanned, so the caller must
        // know the extraction was partial (2026-11-19 review, M2).
        *truncated = true;
        return;
    }
    match value {
        serde_json::Value::String(s) => {
            if s.is_empty() {
                return;
            }
            if s.len() > JSON_MAX_VALUE_LEN {
                *truncated = true;
                return;
            }
            // A string member that is itself serialized JSON (nested
            // telemetry payloads, icons, embedded config blobs) is unpacked
            // in place instead of being scanned as a container — see
            // [`unpack_string_json`].
            if unpack_string_json(
                s,
                depth,
                &path,
                max_decode_layers,
                decode_escapes,
                decoded_values,
                truncated,
            ) {
                *count += 1;
                return;
            }
            let decoded = decode_value(s, max_decode_layers, decode_escapes);
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Owned(path),
                decoded: Cow::Owned(decoded.into_owned()),
                field: true,
                text: true,
            });
            *count += 1;
        },
        serde_json::Value::Array(items) => {
            if depth >= JSON_MAX_DEPTH {
                *truncated = true;
                return;
            }
            for (i, item) in items.iter().enumerate() {
                walk_json(
                    item,
                    depth + 1,
                    format!("{path}[{i}]"),
                    max_decode_layers,
                    decode_escapes,
                    decoded_values,
                    count,
                    truncated,
                );
            }
        },
        serde_json::Value::Object(map) => {
            if depth >= JSON_MAX_DEPTH {
                *truncated = true;
                return;
            }
            for (k, v) in map {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                walk_json(
                    v,
                    depth + 1,
                    child,
                    max_decode_layers,
                    decode_escapes,
                    decoded_values,
                    count,
                    truncated,
                );
            }
        },
        // Scalars become scannable strings so a nested container made only
        // of numbers/booleans still yields members (keeping the
        // container-replacement rule honest). Scalar values carry no
        // injection payload on their own.
        serde_json::Value::Number(n) => {
            if *count >= JSON_MAX_VALUES {
                return;
            }
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Owned(path),
                decoded: Cow::Owned(n.to_string()),
                field: true,
                text: true,
            });
            *count += 1;
        },
        serde_json::Value::Bool(b) => {
            if *count >= JSON_MAX_VALUES {
                return;
            }
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Owned(path),
                decoded: Cow::Owned(b.to_string()),
                field: true,
                text: true,
            });
            *count += 1;
        },
        _ => {},
    }
}
