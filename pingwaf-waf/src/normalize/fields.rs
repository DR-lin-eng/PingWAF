//! Bounded query, form, cookie and part parsing.

use super::*;

/// Split a query string on `&` and decode each key/value pair, pushing
/// every value into `decoded_values` for downstream scanning and appending
/// the decoded `?k=v&…` suffix to `full_uri` as it goes.
pub(super) fn parse_query<'a>(
    query: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'a>>,
    truncation: &mut Truncation,
    full_uri: &mut String,
) {
    if query.is_empty() {
        return;
    }
    let mut first = true;
    // Split on `&` only. `;` is *not* treated as a separator: doing so would
    // cut classic command-injection payloads (`cmd=;cat /etc/passwd`) into an
    // empty value plus a name-only fragment, hiding the attack from the
    // detectors.
    // `splitn(cap + 1)` keeps the unparsed remainder as the last slice, so
    // the tail can be scanned without collecting (or re-joining) it.
    let mut pairs = query.splitn(MAX_QUERY_PARAMS + 1, '&');
    for _ in 0..MAX_QUERY_PARAMS {
        let Some(pair) = pairs.next() else {
            break;
        };
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        // The key runs the full value chain (percent + entity + escape
        // resolution): `\u0025\u0032\u0035…` keys and `redirect:%24%7B…` keys
        // are the same onion as values, just glued into the name position.
        let key_decoded =
            decode_value_form(k, max_decode_layers, decode_escapes);
        let val_decoded =
            decode_value_form(v, max_decode_layers, decode_escapes);
        // Preserve the old `format!("{key}={value}")` shape, including
        // `flag=` for a bare flag; rules may match on the `=`.
        full_uri.push(if first { '?' } else { '&' });
        first = false;
        full_uri.push_str(&key_decoded);
        full_uri.push('=');
        full_uri.push_str(&val_decoded);
        // A query value that is itself serialized JSON (`?id={"id":"…"}`) is
        // unpacked in place, same as form fields — the container shape hides
        // the member payloads from every detector otherwise.
        let mut nested_truncated = false;
        if !val_decoded.is_empty()
            && unpack_string_json(
                &val_decoded,
                0,
                &key_decoded,
                max_decode_layers,
                decode_escapes,
                decoded_values,
                &mut nested_truncated,
            )
        {
            continue;
        }
        // The key itself is request input too: `?redirect:%24%7B%23a%3D%23…`
        // carries the whole OGNL payload in an *encoded* key with an empty
        // value, invisible to the detectors unless the key joins the scan
        // surface. Bounded so a pathological word-list key cannot mirror a
        // value-sized blob; 1KB still covers the transport-wrapped SQLi keys
        // observed in the wild (a 564B key once slipped past the 512 gate).
        if !key_decoded.is_empty() && key_decoded.len() <= 1024 {
            decoded_values.push(DecodedValue {
                source: ValueSource::QueryParam,
                name: Cow::Borrowed(""),
                decoded: key_decoded.clone(),
                field: true,
                text: true,
            });
        }
        decoded_values.push(DecodedValue {
            source: ValueSource::QueryParam,
            name: key_decoded,
            decoded: val_decoded,
            field: true,
            text: true,
        });
    }
    if let Some(tail) = pairs.next() {
        // The tail past the parameter cap is still request input: scan it as
        // one blob instead of dropping it. Decode it like any other value —
        // the raw form would hide a percent-encoded payload from the
        // detectors (2026-11-13 audit follow-up).
        truncation.query_params = true;
        decoded_values.push(DecodedValue {
            source: ValueSource::QueryParam,
            name: Cow::Borrowed(""),
            decoded: Cow::Owned(
                decode_value_form(tail, max_decode_layers, decode_escapes)
                    .into_owned(),
            ),
            field: false,
            // Query values never reach the weak branch (`source` is not
            // `Body`), so this flag is inert here; `false` keeps it honest.
            text: false,
        });
    }
}

/// The `boundary` parameter of a `multipart/form-data` content type.
pub(super) fn multipart_boundary(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let value = value.trim().trim_matches('"');
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// The `name` attribute of a part's `Content-Disposition` header.
pub(super) fn multipart_part_name(head: &str) -> String {
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        let Some(pos) = lower.find("name=") else {
            continue;
        };
        let rest = line[pos + 5..].trim_start();
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        let end = rest.find('"').unwrap_or(rest.len());
        return rest[..end].to_string();
    }
    String::new()
}

/// Parse a `application/x-www-form-urlencoded` body. Same shape as
/// [`parse_query`] but tags every value with [`ValueSource::Body`] so the
/// engine can weight body hits differently from query-string hits.
pub(super) fn parse_form_body(
    body: &str,
    max_decode_layers: usize,
    decode_escapes: bool,
    decoded_values: &mut Vec<DecodedValue<'_>>,
    truncation: &mut Truncation,
) {
    if body.is_empty() {
        return;
    }
    // See `parse_query` — `;` must stay part of the value. Parsing stops at
    // the parameter cap so a compressed form cannot expand into hundreds of
    // thousands of allocations; the unparsed tail is scanned as one blob.
    let mut pairs = body.splitn(MAX_FORM_PARAMS + 1, '&');
    for _ in 0..MAX_FORM_PARAMS {
        let Some(pair) = pairs.next() else {
            break;
        };
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        // Same full-chain key decode as `parse_query`: percent + entity +
        // escape resolution, so `\u00…`/`%25…` onions glued into the name
        // position are readable.
        let key_decoded =
            decode_value_form(k, max_decode_layers, decode_escapes);
        let val_decoded =
            decode_value_form(v, max_decode_layers, decode_escapes);
        // A form field whose value is itself serialized JSON (APIs that
        // embed `param={"add":5,"delete":0}`) is unpacked in place — the
        // `"key":value` container shape trips libinjection's quote-keyword
        // fingerprint on completely benign payloads.
        let mut nested_truncated = false;
        if !val_decoded.is_empty()
            && unpack_string_json(
                &val_decoded,
                0,
                &key_decoded,
                max_decode_layers,
                decode_escapes,
                decoded_values,
                &mut nested_truncated,
            )
        {
            if nested_truncated {
                truncation.form_params = true;
            }
            continue;
        }
        // Mirror the query-side key scan surface (1KB bound) — form keys are
        // request input too (`ip[0 or updatexml(…)%23]=x`).
        if !key_decoded.is_empty() && key_decoded.len() <= 1024 {
            decoded_values.push(DecodedValue {
                source: ValueSource::Body,
                name: Cow::Borrowed(""),
                decoded: Cow::Owned(key_decoded.to_string()),
                field: true,
                text: true,
            });
        }
        decoded_values.push(DecodedValue {
            source: ValueSource::Body,
            name: Cow::Owned(key_decoded.into_owned()),
            decoded: Cow::Owned(val_decoded.into_owned()),
            field: true,
            text: true,
        });
    }
    if let Some(tail) = pairs.next() {
        truncation.form_params = true;
        decoded_values.push(DecodedValue {
            source: ValueSource::Body,
            name: Cow::Borrowed(""),
            decoded: Cow::Owned(
                decode_value_form(tail, max_decode_layers, decode_escapes)
                    .into_owned(),
            ),
            field: false,
            // Form pairs past the cap: nothing else carries them.
            text: true,
        });
    }
}

/// Parse a `Cookie:` header value (`a=b; c=d`) and decode each pair.
pub(super) fn parse_cookies<'a>(
    header: &'a str,
    max_decode_layers: usize,
    decode_escapes: bool,
    cookies: &mut Vec<(Cow<'a, str>, Cow<'a, str>)>,
    decoded_values: &mut Vec<DecodedValue<'a>>,
) {
    for pair in header.split(';') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (pair, ""),
        };
        let key_decoded = multi_decode(k, max_decode_layers);
        let val_decoded = decode_value(v, max_decode_layers, decode_escapes);
        cookies.push((key_decoded.clone(), val_decoded.clone()));
        decoded_values.push(DecodedValue {
            source: ValueSource::Cookie,
            name: key_decoded,
            decoded: val_decoded,
            field: true,
            text: true,
        });
    }
}
