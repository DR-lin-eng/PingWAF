use super::*;

#[test]
fn decode_value_without_escape_marker_borrows() {
    // Strict-level `decode_value` used to wrap `decode_escapes_owned` in
    // `Cow::Owned` unconditionally, allocating and copying every value
    // even when no `\x`/`\u` marker was present.
    let decoded = decode_value("plain-value", 3, true);
    assert!(matches!(decoded, Cow::Borrowed(_)));
    assert_eq!(decoded, "plain-value");

    // A real marker is still resolved.
    assert_eq!(decode_value(r"a\x41", 3, true), "aA");
}

#[test]
fn key_only_b64_and_escape_onions_join_scan_surface() {
    // `?JTI1MjhzZWxlY3Q…` — the whole SQLi payload rides in a 564B
    // key-only parameter: base64 → `%2528select…` → `(select
    // extractvalue(…`. It must clear the 512-era gate (1KB now) and the
    // b64 unwrap must run for keys.
    let key = "JTI1MjhzZWxlY3QlMjUyMGV4dHJhY3R2YWx1ZSUyNTI4eG1sdHlwZSUyNTI4JTI1MjclMjUzQyUyNTNGeG1sJTI1MjB2ZXJzaW9uJTI1M0QlMjUyMjEuMCUyNTIyJTI1MjBlbmNvZGluZyUyNTNEJTI1MjJVVEYtOCUyNTIyJTI1M0YlMjUzRSUyNTNDJTI1MjFET0NUWVBFJTI1MjByb290JTI1MjAlMjU1QiUyNTIwJTI1M0MlMjUyMUVOVElUWSUyNTIwJTI1MjUlMjUyMHZhcG90JTI1MjBTWVNURU0lMjUyMCUyNTIyJTI1MjclMjU3QyUyNTdDJTI1MjhzZWxlY3QlMjUyMHZlcnNpb24lMjUyMGZyb20lMjUyMHYlMjUyNGluc3RhbmNlJTI1MjklMjU3QyUyNTdDJTI1MjdCdXJwJTI1MkYlMjUyMiUyNTNFJTI1MjV2YXBvdCUyNTNCJTI1NUQlMjUzRSUyNTI3JTI1MjklMjUyQyUyNTI3JTI1MkZsJTI1MjclMjUyOSUyNTIwZnJvbSUyNTIwZHVhbCUyNTI5";
    let req = normalize_request("GET", "/", key, &[], None, 3, true);
    let unwrapped = req
        .decoded_values
        .iter()
        .find(|v| v.name == "b64" || v.name.ends_with(".b64"))
        .expect("b64-unwrapped key");
    assert!(
        unwrapped.decoded.contains("(select extractvalue"),
        "decoded head: {:?}",
        &unwrapped.decoded[..unwrapped.decoded.len().min(80)]
    );

    // `\u0025\u0032\u0035\u0032\u0038select…` as a percent-encoded
    // key-only parameter: the escape pass resolves to `%2528select`, and
    // the freshly exposed percent layer must be decoded again instead of
    // stopping at one visible form.
    let escaped_key = "%5Cu0025%5Cu0032%5Cu0035%5Cu0032%5Cu0038s%5Cu0065%5Cu006C%5Cu0065%5Cu0063%5Cu0074%5Cu0020%5Cu0074";
    let req = normalize_request("GET", "/", escaped_key, &[], None, 3, true);
    assert!(
        req.decoded_values
            .iter()
            .any(|v| v.decoded.contains("(select t")),
        "no value carries the twice-decoded form; got {:?}",
        req.decoded_values
            .iter()
            .map(|v| v.decoded.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn parses_query_and_cookies() {
    let headers = vec![
        ("User-Agent".to_string(), "curl/8.0".to_string()),
        ("Cookie".to_string(), "a=1; b=hello%20world".to_string()),
    ];
    let req = normalize_request(
        "get",
        "/foo/./bar",
        "x=1&y=hello%20world",
        &headers,
        None,
        3,
        false,
    );
    assert_eq!(req.method, "GET");
    assert_eq!(req.path, "/foo/bar");
    assert_eq!(req.full_uri, "/foo/bar?x=1&y=hello world");
    let cookies: Vec<(&str, &str)> = req
        .cookies
        .iter()
        .map(|(k, v)| (k.as_ref(), v.as_ref()))
        .collect();
    assert_eq!(cookies, vec![("a", "1"), ("b", "hello world")]);
    // path + 2 query keys + 2 query values + UA + 2 cookies
    assert_eq!(req.decoded_values.len(), 8);
}

#[test]
fn double_encoded_payloads_are_decoded() {
    let req = normalize_request(
        "GET",
        "/x",
        "p=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
        &[],
        None,
        3,
        false,
    );
    let v = req
        .decoded_values
        .iter()
        .find(|v| v.name == "p")
        .expect("param p");
    assert_eq!(v.decoded, "../../etc/passwd");
}

#[test]
fn skips_authorization_header() {
    let headers = vec![("Authorization".to_string(), "Bearer xyz".to_string())];
    let req = normalize_request("GET", "/", "", &headers, None, 3, false);
    assert!(!req
        .decoded_values
        .iter()
        .any(|v| v.source == ValueSource::Header && v.name == "authorization"));
}

#[test]
fn overlong_utf8_is_restored() {
    // `%C0%BC` is the overlong encoding of `<`; the byte-wise decoder
    // must restore it and keep scanning the payload behind it.
    let req = normalize_request(
        "GET",
        "/",
        "q=%C0%BCscript%3Ealert(1)%3C/script%3E",
        &[],
        None,
        3,
        false,
    );
    let v = req
        .decoded_values
        .iter()
        .find(|v| v.name == "q")
        .expect("param q");
    assert_eq!(v.decoded, "<script>alert(1)</script>");
}

#[test]
fn base64_wrapped_json_payload_is_expanded() {
    // `eyJpZCI6IjEgYW5kIDE9MiJ9` = `{"id":"1 and 1=2"}`: the b64 pass
    // must surface the decoded container's members as scannable fields.
    let req = normalize_request(
        "GET",
        "/",
        "name=eyJpZCI6IjEgYW5kIDE9MiJ9",
        &[],
        None,
        3,
        false,
    );
    let b64 = req
        .decoded_values
        .iter()
        .find(|v| v.name == "name.b64.id")
        .expect("expanded b64 JSON member");
    assert_eq!(b64.decoded, "1 and 1=2");
    assert!(b64.field);
    // The container itself is replaced by its members (the `"k":v`
    // shape trips quote-keyword), so only the member is present.
    assert!(!req.decoded_values.iter().any(|v| v.name == "name.b64"));
}

#[test]
fn base64_double_wrap_is_expanded() {
    // b64(b64("1 union select password from users"))
    let inner = "1 union select password from users";
    use base64::Engine as _;
    let once =
        base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
    let twice =
        base64::engine::general_purpose::STANDARD.encode(once.as_bytes());
    let query = format!("q={twice}");
    let req = normalize_request("GET", "/", &query, &[], None, 3, false);
    let expanded = req
        .decoded_values
        .iter()
        .find(|v| v.name == "q.b64.b64")
        .expect("second-layer expansion");
    assert_eq!(expanded.decoded, inner);
}

#[test]
fn base64_binary_and_hex_stay_untouched() {
    // An md5 hex string is base64-alphabet-compatible but decodes to
    // binary — it must not surface as an expanded value.
    let req = normalize_request(
        "GET",
        "/",
        "h=d41d8cd98f00b204e9800998ecf8427e",
        &[],
        None,
        3,
        false,
    );
    assert!(!req
        .decoded_values
        .iter()
        .any(|v| v.name.starts_with("h.b64")));
    // Data-URI prefixes carry ':'/';' and never match the alphabet.
    let req = normalize_request(
        "GET",
        "/",
        "d=data%3Aimage%2Fpng%3Bbase64%2CiVBORw0KGgoAAAANSUhEUg",
        &[],
        None,
        3,
        false,
    );
    assert!(!req
        .decoded_values
        .iter()
        .any(|v| v.name.starts_with("d.b64")));
}

#[test]
fn headers_are_borrowed_not_copied() {
    let headers = vec![("X-Custom".to_string(), "probe".to_string())];
    let body = b"payload".to_vec();
    let req =
        normalize_request("GET", "/", "", &headers, Some(&body), 3, false);
    assert_eq!(req.headers.len(), 1);
    assert_eq!(req.body, Some(body.as_slice()));
    assert_eq!(req.body_str(), Some("payload"));
}

#[test]
fn method_borrowed_when_uppercase() {
    let req = normalize_request("GET", "/", "", &[], None, 3, false);
    assert!(matches!(req.method, Cow::Borrowed("GET")));
    let req = normalize_request("get", "/", "", &[], None, 3, false);
    assert!(matches!(req.method, Cow::Owned(_)));
    assert_eq!(req.method, "GET");
}

#[test]
fn escapes_decoded_only_when_enabled() {
    let headers = vec![];
    let req = normalize_request(
        "GET",
        "/x",
        r"p=%5Cx3cscript%3E",
        &headers,
        None,
        3,
        false,
    );
    let v = req
        .decoded_values
        .iter()
        .find(|v| v.name == "p")
        .expect("param p");
    assert_eq!(v.decoded, r"\x3cscript>");
    assert!(!v.decoded.contains("<script"));

    let req = normalize_request(
        "GET",
        "/x",
        r"p=%5Cx3cscript%3E",
        &headers,
        None,
        3,
        true,
    );
    let v = req
        .decoded_values
        .iter()
        .find(|v| v.name == "p")
        .expect("param p");
    assert_eq!(v.decoded, "<script>");
}

#[test]
fn unicode_escape_decoded() {
    assert_eq!(decode_escapes(r"a\u003cb"), "a<b");
    assert_eq!(decode_escapes("no escapes"), "no escapes");
    // Incomplete / invalid escapes stay verbatim.
    assert_eq!(decode_escapes(r"\xzz"), r"\xzz");
    assert_eq!(decode_escapes(r"\uD83D"), r"\uD83D");
}

#[test]
fn multipart_text_parts_are_typed_fields() {
    let body = "--XyZ\r\n\
        Content-Disposition: form-data; name=\"q\"\r\n\r\n\
        1' OR '1'='1\r\n\
        --XyZ\r\n\
        Content-Disposition: form-data; name=\"upload\"; filename=\"a.bin\"\r\n\
        Content-Type: application/octet-stream\r\n\r\n\
        BINARY\r\n\
        --XyZ--\r\n";
    let headers = vec![(
        "content-type".to_string(),
        "multipart/form-data; boundary=XyZ".to_string(),
    )];
    let req = normalize_request(
        "POST",
        "/upload",
        "",
        &headers,
        Some(body.as_bytes()),
        3,
        true,
    );
    let field = req
        .decoded_values
        .iter()
        .find(|value| value.field && value.name == "q")
        .expect("the text part must be a typed field");
    assert!(field.decoded.contains("1' OR '1'='1"));
    // The file part is not a form field; it stays in the blob scan.
    assert!(!req
        .decoded_values
        .iter()
        .any(|value| value.field && value.name == "upload"));
}

/// H1: a part longer than the per-value decode cap is a *value* cut, not a
/// structural one. The marker an operator reads must not say "the part
/// list was truncated" when only one field was long.
#[test]
fn a_long_part_reports_a_value_cut_not_a_structural_one() {
    let long = "x".repeat(MAX_DECODED_VALUE_LEN + 64);
    let body = format!(
        "--X\r\nContent-Disposition: form-data; name=\"body\"\r\n\
         Content-Type: text/plain\r\n\r\n{long}\r\n--X--\r\n"
    );
    let headers = vec![(
        "Content-Type".to_string(),
        "multipart/form-data; boundary=X".to_string(),
    )];
    let req = normalize_request(
        "POST",
        "/comment",
        "",
        &headers,
        Some(body.as_bytes()),
        3,
        false,
    );
    assert!(req.truncation.multipart_values, "{:?}", req.truncation);
    assert!(!req.truncation.multipart_parts, "{:?}", req.truncation);
    let detail = req.truncation.detail().unwrap_or_default();
    assert!(detail.contains("multipart-values"), "{detail}");
}

#[test]
fn multipart_parts_are_bounded() {
    // More parts than the cap must not create more than the cap of typed
    // fields; the excess is covered by the blob scan only.
    let mut body = String::new();
    for i in 0..(MAX_MULTIPART_PARTS + 16) {
        body.push_str(&format!(
            "--X\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv{i}\r\n"
        ));
    }
    body.push_str("--X--\r\n");
    let headers = vec![(
        "content-type".to_string(),
        "multipart/form-data; boundary=X".to_string(),
    )];
    let req = normalize_request(
        "POST",
        "/upload",
        "",
        &headers,
        Some(body.as_bytes()),
        3,
        false,
    );
    let fields = req
        .decoded_values
        .iter()
        .filter(|value| value.field && value.name.starts_with('f'))
        .count();
    assert!(fields <= MAX_MULTIPART_PARTS);
    assert!(fields > 0);
}

/// Regression (2026-11-13 audit, P1): the parameter past the cap must
/// still reach the scan surface as a blob, and the truncation must be
/// reported instead of silently dropped.
#[test]
fn query_tail_past_the_cap_is_scanned_and_reported() {
    let mut query = (0..MAX_QUERY_PARAMS)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    // Percent-encoded on purpose: the tail blob must be decoded, or an
    // attacker who pads past the cap hides the payload from the engine.
    query.push_str("&q=%27+OR+1%3D1--");
    let req = normalize_request("GET", "/", &query, &[], None, 3, false);
    assert!(req.truncation.query_params);
    assert!(req
        .decoded_values
        .iter()
        .any(|value| value.decoded.contains("OR 1=1--")));
    assert!(req
        .truncation
        .detail()
        .is_some_and(|detail| detail.contains("query-params")));
}

#[test]
fn form_tail_past_the_cap_is_scanned_and_reported() {
    let mut body = (0..MAX_FORM_PARAMS)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    body.push_str("&q=1' OR 1=1--");
    let headers = vec![(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let req = normalize_request(
        "POST",
        "/login",
        "",
        &headers,
        Some(body.as_bytes()),
        3,
        false,
    );
    assert!(req.truncation.form_params);
    assert!(req
        .decoded_values
        .iter()
        .any(|value| value.decoded.contains("OR 1=1--")));
}

/// Regression (2026-11-13 audit, P1): `FF FE` on a urlencoded body is
/// two bytes to the origin, not a UTF-16 BOM. The form payload must stay
/// in the scan surface.
#[test]
fn bom_prefixed_form_body_stays_scannable() {
    let headers = vec![(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let body = b"\xFF\xFE&q=%27+OR+1%3D1--";
    let req =
        normalize_request("POST", "/login", "", &headers, Some(body), 3, false);
    assert!(
        req.decoded_values
            .iter()
            .any(|value| value.decoded.contains("' OR 1=1--")),
        "payload missing from scan surface: {:?}",
        req.decoded_values
            .iter()
            .map(|value| value.decoded.as_ref())
            .collect::<Vec<_>>()
    );
}

#[test]
fn decoded_values_and_lengths_are_bounded() {
    // A huge query must not explode into unbounded scan values; every
    // surviving value is capped at MAX_DECODED_VALUE_LEN.
    let query = (0..MAX_QUERY_PARAMS * 4)
        .map(|i| format!("k{i}={}", "a".repeat(200)))
        .collect::<Vec<_>>()
        .join("&");
    let req = normalize_request("GET", "/", &query, &[], None, 3, false);
    assert!(req.decoded_values.len() <= MAX_DECODED_VALUES);
    assert!(req
        .decoded_values
        .iter()
        .all(|v| v.decoded.len() <= MAX_DECODED_VALUE_LEN));
}

#[test]
fn plus_is_space_in_query_and_form_body() {
    let req =
        normalize_request("GET", "/", "id=%27+OR+1%3D1--", &[], None, 3, false);
    let v = req
        .decoded_values
        .iter()
        .find(|v| v.name == "id")
        .expect("param id");
    assert_eq!(v.decoded, "' OR 1=1--");

    let headers = vec![(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let req = normalize_request(
        "POST",
        "/",
        "",
        &headers,
        Some(b"q=waitfor+delay+%270:0:10%27".as_slice()),
        3,
        false,
    );
    let v = req
        .decoded_values
        .iter()
        .find(|v| v.name == "q")
        .expect("body param q");
    assert_eq!(v.decoded, "waitfor delay '0:0:10'");
}

#[test]
fn plus_stays_literal_in_headers_and_encoded_plus() {
    let headers = vec![("User-Agent".to_string(), "C++_runtime".to_string())];
    let req =
        normalize_request("GET", "/a+b", "k=%2B", &headers, None, 3, false);
    let ua = req
        .decoded_values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case("user-agent"))
        .expect("ua value");
    assert_eq!(ua.decoded, "C++_runtime");
    let v = req
        .decoded_values
        .iter()
        .find(|v| v.name == "k")
        .expect("param k");
    assert_eq!(v.decoded, "+");
}

#[test]
fn json_valued_query_param_is_unpacked() {
    // `?j={"id":"1 and 1=2"}` — the container shape hides the member
    // from the detectors unless the query parser unpacks it like form
    // fields do. URL-encoded form: %7B%22id%22%3A%221%20and%201%3D2%22%7D
    let req = normalize_request(
        "GET",
        "/",
        "j=%7B%22id%22%3A%221%20and%201%3D2%22%7D",
        &[],
        None,
        3,
        false,
    );
    let member = req
        .decoded_values
        .iter()
        .find(|v| v.name == "j.id")
        .expect("unpacked JSON member");
    assert_eq!(member.decoded, "1 and 1=2");
    assert!(member.field);
    // The container itself is replaced by its members (its `"k":v`
    // shape trips quote-keyword on benign payloads).
    assert!(!req.decoded_values.iter().any(|v| v.name == "j"));
}

#[test]
fn base64_json_with_unicode_escapes_is_expanded() {
    // b64 of `{"id":"1 un\u0069on select password from users"}` — the
    // transport-decoded text carries literal `\u` escapes that would
    // leave the union keyword invisible behind the escape sequence.
    use base64::Engine as _;
    let inner = r#"{"id":"1 un\u0069on select password from users"}"#;
    let wrapped =
        base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
    let query = format!("q={wrapped}");
    let req = normalize_request("GET", "/", &query, &[], None, 3, false);
    let member = req
        .decoded_values
        .iter()
        .find(|v| v.name == "q.b64.id")
        .expect("expanded b64 JSON member");
    assert_eq!(member.decoded, "1 union select password from users");
}

#[test]
fn base64_json_with_bare_control_chars_is_unpacked() {
    // b64 of a JSON container with bare control bytes in structure
    // positions (stray CR after a key, NUL before the closing brace):
    // the strict parse refuses them, so the unpack must strip and
    // retry — and the member value here is itself base64 (layer 2),
    // `` ; echo `/bin/cat /etc/hosts` ``.
    use base64::Engine as _;
    let inner = "{\r\t\"trajectory\"\r:false,\"policy\":\t\"OyBlY2hvIGAvYmluL2NhdCAvZXRjL2hvc3RzYA==\"\x00} ";
    let wrapped =
        base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
    let query = format!("q={wrapped}");
    let req = normalize_request("GET", "/", &query, &[], None, 3, false);
    let layer2 = req
        .decoded_values
        .iter()
        .find(|v| v.name == "q.b64.policy.b64")
        .expect("layer-2 expansion");
    assert_eq!(layer2.decoded, "; echo `/bin/cat /etc/hosts`");
}

#[test]
fn unencoded_query_and_header_values_are_borrowed() {
    let query = "q=plain-value";
    let headers = vec![("x-test".to_string(), "plain-header".to_string())];
    let req = normalize_request("GET", "/", query, &headers, None, 3, false);
    let query_value = req
        .decoded_values
        .iter()
        .find(|value| {
            value.source == ValueSource::QueryParam && value.name == "q"
        })
        .expect("query value");
    assert!(matches!(query_value.decoded, Cow::Borrowed(_)));
    let header_value = req
        .decoded_values
        .iter()
        .find(|value| value.source == ValueSource::Header)
        .expect("header value");
    assert!(matches!(header_value.decoded, Cow::Borrowed(_)));
}

#[test]
fn full_uri_is_built_without_changing_query_shape() {
    let req = normalize_request(
        "GET",
        "/a%2Fb",
        "x=1&flag&y=%2F",
        &[],
        None,
        3,
        false,
    );
    assert_eq!(req.full_uri, "/a/b?x=1&flag=&y=/");
}
