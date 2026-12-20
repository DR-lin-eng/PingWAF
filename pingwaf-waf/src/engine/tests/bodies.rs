use super::*;

/// DR32-01: a body the JSON parser could not read is the only carrier of
/// what the client sent. Demoting it to a weak signal made "omit one
/// brace" a stable bypass.
#[test]
fn malformed_json_body_keeps_full_severity() {
    let e = engine();
    let mut r = req("POST", "/api/feedback", "");
    r.headers
        .push(("Content-Type".into(), "application/json".into()));
    r.body = Some(bytes::Bytes::from_static(br#"{"q":"1' OR 1=1--""#));
    assert_eq!(e.inspect(&r).action, WafAction::Block);
}

/// The control for the test above: the same statement, in a body the
/// parser *can* read, is caught through its member.
#[test]
fn well_formed_json_body_member_is_detected() {
    let e = engine();
    let mut r = req("POST", "/api/feedback", "");
    r.headers
        .push(("Content-Type".into(), "application/json".into()));
    r.body = Some(bytes::Bytes::from_static(br#"{"q":"1' OR 1=1--"}"#));
    assert_eq!(e.inspect(&r).action, WafAction::Block);
}

/// DR32-02: pairs past the form-parameter cap land in the tail blob. They
/// are still input, so they must not be scored as a weak signal.
#[test]
fn form_parameter_past_the_cap_keeps_full_severity() {
    let e = engine();
    let mut body = String::new();
    for index in 0..520 {
        body.push('f');
        body.push_str(&index.to_string());
        body.push_str("=x&");
    }
    body.push_str("tail=1' OR 1=1--");
    let mut r = req("POST", "/api/feedback", "");
    r.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = Some(bytes::Bytes::from(body));
    assert_eq!(e.inspect(&r).action, WafAction::Block);
}

/// DR32-01, multipart shape: declaring a binary content type on a part
/// used to hide it from the field-level detectors.
#[test]
fn multipart_part_behind_a_binary_content_type_keeps_full_severity() {
    let e = engine();
    let body = "--X\r\nContent-Disposition: form-data; name=\"c\"\r\n\
                Content-Type: application/octet-stream\r\n\r\n\
                1' OR 1=1--\r\n--X--\r\n";
    let mut r = req("POST", "/api/upload", "");
    r.headers.push((
        "Content-Type".into(),
        "multipart/form-data; boundary=X".into(),
    ));
    r.body = Some(bytes::Bytes::from(body.as_bytes().to_vec()));
    assert_eq!(e.inspect(&r).action, WafAction::Block);
}

/// False-positive guard: a genuinely binary body keeps the weak weighting,
/// so an uploaded archive that happens to contain quote characters is not
/// turned into a blocking verdict.
#[test]
fn binary_body_keeps_the_weak_weighting() {
    let e = engine();
    let mut bytes = vec![0u8, 159, 146, 150, 1, 2, 3];
    bytes.extend_from_slice(b"' OR 1=1--");
    bytes.extend_from_slice(&[0u8, 255, 254, 253]);
    let mut r = req("POST", "/api/upload", "");
    r.headers
        .push(("Content-Type".into(), "application/octet-stream".into()));
    r.body = Some(bytes::Bytes::from(bytes));
    assert_ne!(e.inspect(&r).action, WafAction::Block);
}

/// M1: an uploaded file is not a typed form field. The operator's audit
/// log, SQL dump or an ASCII-heavy PDF legitimately contains strings the
/// detectors match, so a file part keeps the weak weighting.
#[test]
fn multipart_file_upload_keeps_the_weak_weighting() {
    let e = engine();
    let body = "--X\r\nContent-Disposition: form-data; name=\"dump\"; \
                filename=\"dump.sql\"\r\nContent-Type: application/sql\r\n\r\n\
                INSERT INTO t VALUES ('x'); -- 1' OR 1=1--\r\n--X--\r\n";
    let mut r = req("POST", "/api/upload", "");
    r.headers.push((
        "Content-Type".into(),
        "multipart/form-data; boundary=X".into(),
    ));
    r.body = Some(bytes::Bytes::from(body.as_bytes().to_vec()));
    assert_ne!(e.inspect(&r).action, WafAction::Block);
}

/// M2: JSON extraction stops at its member budget. Members past it only
/// exist in the blob, so the blob must score normally — the same shape as
/// the form-parameter cap fixed for DR32-02.
#[test]
fn json_member_overflow_keeps_full_severity() {
    let e = engine();
    let mut members: Vec<String> =
        (0..70).map(|i| format!("\"k{i}\":\"v\"")).collect();
    members.push("\"tail\":\"1' OR 1=1--\"".to_string());
    let body = format!("{{{}}}", members.join(","));
    let mut r = req("POST", "/api/feedback", "");
    r.headers
        .push(("Content-Type".into(), "application/json".into()));
    r.body = Some(bytes::Bytes::from(body));
    assert_eq!(e.inspect(&r).action, WafAction::Block);
}

#[test]
fn form_json_field_is_unpacked_not_libinjection_matched() {
    // `param={"add":5,"delete":0}` (Aliyun console sample): the
    // `"key":value` container shape trips libinjection's quote-keyword
    // fingerprint, so the container string is replaced by its unpacked
    // members.
    let e = engine();
    let mut r = req("POST", "/buyapi/api/agreement/logAction.json", "");
    r.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = Some(bytes::Bytes::from(
        b"action=configureSecurityGroupPermissions\
          &param=%7B%22add%22%3A5%2C%22delete%22%3A0%7D"
            .to_vec(),
    ));
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn nested_json_string_member_is_unpacked() {
    // A JSON member that is itself serialized JSON (telemetry icon
    // blobs) expands into typed members instead of staying an opaque
    // container string.
    let raw_body: &[u8] = br#"{"__logs__":[{"value":"{\"key\":\"HelpDoc\",\"icon\":\"\\n<svg t=\\\"1682594285904\\\" class=\\\"icon\\\" viewBox=\\\"0 0 1024 1024\\\">\"}"}]}"#;
    let headers =
        vec![("Content-Type".to_string(), "application/json".to_string())];
    let req_data = normalize_request(
        "POST",
        "/track",
        "",
        &headers,
        Some(raw_body),
        3,
        false,
    );
    let names: Vec<&str> = req_data
        .decoded_values
        .iter()
        .map(|v| v.name.as_ref())
        .collect();
    // The container string is gone; members are addressed by path.
    assert!(
        !names.iter().any(|n| n.contains("value") && n.is_empty()),
        "container kept: {names:?}"
    );
    assert!(
        names.iter().any(|n| n.contains("icon")),
        "icon member missing: {names:?}"
    );
}

#[test]
fn non_utf8_body_is_still_inspected() {
    // Regression for the body-skip evasion: the body block used to run
    // only `if let Ok(text) = str::from_utf8(body)`, so a single
    // trailing 0xFF byte took the whole payload out of the scan
    // surface — no form parsing, no decoded value, score 0.
    let e = engine();
    let mut body = b"q=1' OR 1=1--".to_vec();
    body.push(0xFF);
    let v = e.inspect(&post_form("/api/search", body));
    assert!(v.score > 0, "body was skipped: {}", v.details);
    assert!(!v.matched_rules.is_empty(), "details: {}", v.details);
}

#[test]
fn gzip_encoded_body_is_inspected() {
    // Same body, `Content-Encoding: gzip`. The request path had no
    // decompressor at all, so the deflate stream reached the detectors
    // as binary and — not being UTF-8 — hit the same early exit.
    use std::io::Write;

    use flate2::write::GzEncoder;
    use flate2::Compression;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(b"q=1' OR 1=1--").expect("gzip write");
    let body = encoder.finish().expect("gzip finish");

    let e = engine();
    let mut r = post_form("/api/search", body);
    r.headers.push(("Content-Encoding".into(), "gzip".into()));
    let v = e.inspect(&r);
    assert!(v.score > 0, "gzip body was skipped: {}", v.details);
    assert!(!v.matched_rules.is_empty(), "details: {}", v.details);
}

#[test]
fn form_body_values_stay_separately_addressed() {
    // Decoding must not collapse the body into one blob: each form
    // value is its own typed field, which is what makes the SQLi
    // detectors fire on the payload rather than on the whole body.
    let headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let normalized = normalize_request(
        "POST",
        "/api/search",
        "",
        &headers,
        Some(b"page=1&q=1'%20OR%201=1--"),
        3,
        false,
    );
    let names: Vec<&str> = normalized
        .decoded_values
        .iter()
        .filter(|v| v.source == ValueSource::Body && v.field)
        .map(|v| v.name.as_ref())
        .collect();
    assert!(names.contains(&"q"), "values: {names:?}");
    assert!(names.contains(&"page"), "values: {names:?}");
}
