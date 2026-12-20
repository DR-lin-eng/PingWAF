use super::*;

#[test]
fn json_members_are_scanned_as_fields() {
    // A JSON member is a typed input: full severity at Normal, unlike
    // the demoted bulk blob.
    let e = engine();
    let v = e.inspect(&post_json(
        "/api/items",
        r#"{"q":"<script>alert(1)</script>","page":1}"#,
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn json_unicode_escapes_resolved_by_parser() {
    // serde_json resolves \u escapes before scanning, so \u003cscript\u003e
    // is visible at Normal even with the escape pass off.
    let e = engine();
    let v = e.inspect(&post_json(
        "/api/comment",
        r#"{"text":"\u003cscript\u003ealert(1)\u003c/script\u003e"}"#,
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn json_sqli_member_blocks_at_normal() {
    let e = engine();
    let v = e.inspect(&post_json(
        "/api/login",
        r#"{"user":"admin' OR 1=1 --","pass":"x"}"#,
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn nested_json_members_scanned() {
    let e = engine();
    let v = e.inspect(&post_json(
        "/api/profile",
        r#"{"meta":{"tags":["x"],"html":"<script>alert(1)</script>"}}"#,
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn crlf_in_query_is_critical() {
    // Decoded CRLF in a query value is response splitting; a body blob
    // (JSON pretty-printing) stays the only CRLF-tolerant surface.
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/redirect",
        "next=https%3A%2F%2Fevil.example%2F%0d%0aX-Injected%3A%201",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn encoded_ssrf_loopback_blocked() {
    let e = engine();
    let v = e.inspect(&req("GET", "/fetch", "u=http://2130706433/admin"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    let v = e.inspect(&req("GET", "/fetch", "u=http://0x7f000001/admin"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    // Plain names are sev4: they score, they do not one-shot.
    let v = e.inspect(&req("GET", "/fetch", "u=http://localhost/admin"));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn powershell_encoded_command_blocked() {
    let e = engine();
    let v = e.inspect(&req("GET", "/deploy", "c=powershell+-enc+SQBFAFgA"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn truncated_tautology_blocked_at_normal() {
    // `1' or ''='` — quote-unbalanced tautology, previously invisible to
    // the six strong regexes.
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/vulnerabilities/sqli/",
        "id=1%27+or+%27%27%3D%27&Submit=Submit",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn bare_select_from_blocked_at_normal() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/vulnerabilities/sqli/",
        "id=SELECT+*+FROM+all_tables&Submit=Submit",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn base64_wrapped_payload_blocked_at_normal() {
    // b64(`{"id":"1 and 1=2"}`) — the wire form hides every literal; the
    // b64 expansion must surface the tautology to the libinjection gate.
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/vulnerabilities/xss_r/",
        "name=eyJpZCI6IjEgYW5kIDE9MiJ9",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn win_ini_and_whoami_pipe_blocked_at_normal() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/common/download/resource",
        "resource=/profile/../../../../Windows/win.ini",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    let mut r = req("POST", "/password_change.cgi", "");
    r.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = Some(bytes::Bytes::from(
        b"user=rootxx&pam=&expired=2&old=test|whoami&new1=test2&new2=test2"
            .to_vec(),
    ));
    let v = e.inspect(&r);
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn overlong_utf8_xss_blocked_at_normal() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/vulnerabilities/xss_r/",
        "name=%C0%BCscript%3Ealert(1)%3C/script%3E",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn dom_prototype_chain_blocked_at_normal() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/vulnerabilities/xss_r/",
        "name=toString.constructor.prototype.toString%3DtoString.\
         constructor.prototype.call",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn ognl_shape_scores_at_normal_blocks_at_strict() {
    let payload = "#url=(@java.lang.System@getProperty('user.dir'))";
    let e = engine();
    let v = e.inspect(&req("GET", "/action", &format!("q={payload}")));
    assert_ne!(
        v.action,
        WafAction::Block,
        "Normal should only score OGNL: {}",
        v.details
    );
    let s = strict_engine();
    let v = s.inspect(&req("GET", "/action", &format!("q={payload}")));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn ognl_runtime_exec_blocked_at_normal() {
    // The exec-carrying OGNL exploit core (Struts2 S2-057 family) is
    // unambiguous RCE: CI-043 must block it even at Normal, while the
    // property-reading shape above stays score-only.
    let payload = "q=(#context=#attr['struts.valueStack'].context).\
                   (@java.lang.Runtime@getRuntime().exec('cat%20/etc/passwd'))";
    let e = engine();
    let v = e.inspect(&req("GET", "/action", payload));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn utl_inaddr_error_based_blocked_at_normal() {
    // Oracle error-based helper (UTL_INADDR.GET_HOST_NAME) is
    // exploit-only vocabulary; SQL-020 blocks it at Normal.
    let payload = "q=0.05)))%20FROM%20%22T%22%20where%20(select%20\
                   utl_inaddr.get_host_name((SELECT%20user%20FROM%20DUAL))\
                   %20from%20dual)%20is%20not%20null%20--";
    let e = engine();
    let v = e.inspect(&req("GET", "/vuln2/", payload));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn php_serialized_record_blocks_at_strict() {
    let payload = "data=s%3A11%3A%22avatar_link%22%3Bs%3A16%3A%22abc%22";
    let s = strict_engine();
    let v = s.inspect(&req("POST", "/api/import", payload));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn union_select_search_phrase_passes_at_normal() {
    // Search phrases are the dominant benign carrier of "union select";
    // without any statement marker (quote break-out, constant probing,
    // comment terminator or FROM clause) Normal keeps the hit weak.
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/AS/Suggestions",
        "bq=site:segmentfault.com+union+select+%E6%95%99%E7%A8%8B",
    ));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn union_select_statements_still_block_at_normal() {
    let e = engine();
    for q in [
        "id=1+union+select+username%2Cpassword+from+users",
        "id=1%27+union+select+user--",
        "id=union+select+1%2C2%2C3",
        "id=1+union+all+select+user+from+users",
    ] {
        let v = e.inspect(&req("GET", "/list", q));
        assert_eq!(v.action, WafAction::Block, "query {q}: {}", v.details);
    }
}

#[test]
fn union_select_search_phrase_passes_at_strict_too() {
    // The search-phrase gate is level-independent: a bare "union select"
    // in a site-search query is benign on every level. Strict still
    // blocks the statement-shaped forms (see below).
    let e = strict_engine();
    let v = e.inspect(&req(
        "GET",
        "/AS/Suggestions",
        "bq=site:segmentfault.com+union+select+%E6%95%99%E7%A8%8B",
    ));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    let v = e.inspect(&req("GET", "/list", "id=1%27+union+select+user--"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn sqli_reflected_mirrors_do_not_trip_family_gate() {
    // A search phrase mirrored across query and Referer is one signal,
    // not four: weak hits stay out of the family sub-score, so the
    // 1002 gate cannot be crossed by repetition.
    let mut r = req(
        "GET",
        "/AS/Suggestions",
        "bq=site:segmentfault.com+union+select+%E6%95%99%E7%A8%8B",
    );
    r.headers.push((
        "Referer".into(),
        "https://www.baidu.com/s?wd=site:segmentfault.com union select 教程"
            .into(),
    ));
    let e = engine();
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn sqli_prose_with_from_clause_still_blocks() {
    // Known tradeoff: prose carrying a full "… union select … from …"
    // shape is indistinguishable from an injected statement at the
    // lexical level (benchmark sample 92/49). Pinned so the tradeoff is
    // a conscious one.
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/thread",
        "p=The+union+select+members+from+each+department+to+form+a+committee.",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn crlf_multiline_text_query_passes() {
    // Multi-line form input echoed into a query value: CRLF without a
    // following header-name shape is scored, not blocked.
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/link",
        "query=%E6%9C%89%E4%B8%A4%E4%B8%AA%E9%80%89%E9%A1%B9%0D%0A1.+%E5%90%83%E9%A5%AD%0D%0A2.+%E4%B8%8D%E5%90%83%E9%A5%AD",
    ));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn crlf_in_referer_is_not_critical() {
    // Same rule on the Referer surface: multi-line text there is noise,
    // not response splitting.
    let mut r = req("GET", "/page", "");
    r.headers.push((
        "Referer".into(),
        "https://www.baidu.com/s?wd=line1\r\nline2".into(),
    ));
    let e = engine();
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn form_body_multiline_code_passes() {
    // A form field carrying multi-line source code (mathb.in sample):
    // CRLF inside a body surface is scored, never one-shot blocked.
    let e = engine();
    let mut r = req("POST", "/2", "");
    r.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = Some(bytes::Bytes::from(
        b"code=f(x)\r\n  y = x^2\r\n\r\nNote: plot y\r\n".to_vec(),
    ));
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn normal_scores_rce_without_blocking() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/login/index.php",
        "login=$(ping${IFS}-nc${IFS}2${IFS}`whoami`.)",
    ));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    assert!(v.score > 0);
}

#[test]
fn js_uri_json_container_passes_at_normal() {
    // Telemetry beacons re-serialize DOM attributes verbatim
    // (`{"href":"javascript: void(0);"}`): a script-URI quoted inside a
    // JSON container with no tag structure is collected data, not an
    // injection. The needle and its libinjection twin both stay out.
    let e = engine();
    let mut r = req("POST", "/analytics/v2_upload", "");
    r.headers
        .push(("Content-Type".into(), "application/json".into()));
    r.body = Some(bytes::Bytes::from(
        br#"{"common":{"browser":"Chrome(114)"},"events":[{"mapValue":{"attributes":"{\"href\":\"javascript: void(0);\",\"data-reactid\":\".c.0.1\"}","queryPath":".tc-15-tablist > li > a"}}]}"#
            .to_vec(),
    ));
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn js_uri_with_tag_structure_still_blocks_at_normal() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/search",
        "q=%3Csvg+onload%3Djavascript%3Aalert(1)%3E",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn bare_js_uri_value_still_blocks_at_normal() {
    // A value that *is* the script URI (reflected `?url=` payload) has
    // no container to hide in — the gate keeps it critical.
    let e = engine();
    let v = e.inspect(&req("GET", "/redirect", "url=javascript:alert(1)"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn js_uri_json_container_passes_at_strict_too() {
    // The collected-markup gate is level-independent: beacons
    // re-serialize DOM attributes ("javascript: void(0)") verbatim as
    // JSON, and this exact shape was 17 strict false positives when
    // strict kept the needle critical.
    let e = strict_engine();
    let mut r = req("POST", "/analytics/v2_upload", "");
    r.headers
        .push(("Content-Type".into(), "application/json".into()));
    r.body = Some(bytes::Bytes::from(
        br#"{"events":[{"mapValue":{"attributes":"{\"href\":\"javascript: void(0);\"}"}}]}"#
            .to_vec(),
    ));
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}
