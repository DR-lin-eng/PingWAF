use super::*;

#[test]
fn strict_blocks_structural_ssti() {
    let e = strict_engine();
    let v = e.inspect(&req("GET", "/page", "tpl={{7*7}}"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn normal_does_not_block_structural_ssti() {
    let e = engine();
    let v = e.inspect(&req("GET", "/page", "tpl={{7*7}}"));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    assert!(v.score > 0);
}

#[test]
fn strict_activates_paranoia_level_3_rules() {
    let e = strict_engine();
    // 1051 (very long URI) is a PL3 Log rule; the strict engine's
    // effective paranoia is at least 3, so it fires without extra
    // configuration — but Log only scores, it never forces a block.
    let long = "x".repeat(5000);
    let v = e.inspect(&req("GET", &format!("/{long}"), ""));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    assert!(v.matched_rules.iter().any(|m| m == "PINGWAF-1051"));
}

#[test]
fn strict_body_crlf_is_not_forced_critical() {
    // FP regression guard: bare CRLF pairs inside telemetry/log bodies
    // were the dominant strict false-positive source while the CRLF
    // family was unconditionally critical on strict. Real header
    // injection still blocks through the header-name shape gate and
    // the sev5 CRLF-003/004 needles.
    let e = strict_engine();
    let mut r = req("POST", "/collect", "");
    r.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = Some(bytes::Bytes::from(
        b"log=2024-01-01 12:00:00 INFO started\r\n2024-01-01 INFO done"
            .to_vec(),
    ));
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn strict_path_command_hits_are_not_forced_critical() {
    // `;cat` inside a matrix-parameter path segment is storage-style
    // URL grammar, not a shell: path-source CI/Deser hits lost their
    // strict critical escalation after 18 path false positives.
    let e = strict_engine();
    let v = e.inspect(&req("GET", "/store;cat=5/items", ""));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn strict_js_uri_gate_matches_other_levels() {
    // A bare script URI in a body value has no execution context on any
    // level (collected markup); on a URL-facing surface it is a real
    // reflected-XSS shape and blocks.
    let e = strict_engine();
    let v = e.inspect(&post_json(
        "/profile",
        r#"{"bio":"read it at javascript:void(0)"}"#,
    ));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    let v = e.inspect(&req("GET", "/redirect", "url=javascript:alert(1)"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn strict_blocks_wide_command_separators() {
    let e = strict_engine();
    for q in [
        "cmd=; whoami",
        "cmd=; uname",
        "q=| curl http://x",
        "p=|| ping 127.0.0.1",
        "h=`ping collab.example",
        "h=`curl http://collab.example",
        "e=eval(atob(btoa(1)))",
        "f=)(uid=*)(|(uid=*))",
        "g=*)(objectclass=*",
    ] {
        let v = e.inspect(&req("GET", "/run", q));
        assert_eq!(v.action, WafAction::Block, "query {q}: {}", v.details);
    }
}

#[test]
fn copy_to_program_blocks_at_all_levels() {
    // Postgres COPY ... TO PROGRAM never appears outside an
    // exfiltration statement; the needle is sev5 on both engines.
    for e in [engine(), strict_engine()] {
        let v = e.inspect(&req(
            "GET",
            "/q",
            "s=copy (select '') to program 'nslookup x'",
        ));
        assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    }
}

#[test]
fn web_inf_and_lua_source_paths_block() {
    // Sourced-file disclosure paths are sev5 needles — never a benign
    // path token in any deployed application layout.
    let e = strict_engine();
    for p in ["/manager/WEB-INF/web.xml", "/cn/portal_inc.lua"] {
        let v = e.inspect(&req("GET", p, ""));
        assert_eq!(v.action, WafAction::Block, "path {p}: {}", v.details);
    }
}

#[test]
fn into_file_search_phrase_passes_but_statement_blocks() {
    // "into outfile / into dumpfile" quoted in a search query is a
    // phrase, not a statement — zero value on every level, needle and
    // libinjection fingerprint alike. A real exfiltration carries a
    // quoted file target and blocks.
    for e in [engine(), strict_engine()] {
        let v = e.inspect(&req(
            "GET",
            "/help",
            "q=please explain into outfile and into dumpfile syntax",
        ));
        assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    }
    let e = strict_engine();
    let v = e.inspect(&req(
        "GET",
        "/export",
        "q=select 'x' into outfile '/tmp/pwned.txt'",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn strict_crlf_with_injection_companion_is_critical() {
    // The blanket strict CRLF demotion traded away real
    // response-splitting probes whose line break smuggles a traversal:
    // a same-value injection-family companion (PT here — CI/Deser have
    // their own strict escalation) restores the critical call, while a
    // bare multi-line query value stays quiet.
    let e = strict_engine();
    let v = e.inspect(&req("GET", "/dl", "p=a%0d%0ab%3Fx%3D..%2F..%2Fconf"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    let v = e.inspect(&req("GET", "/log", "q=line1%0d%0aline2 goes on"));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn strict_js_call_blob_passes_but_url_surface_blocks() {
    // Bracket-call text inside an unstructured body blob is collected
    // page prose (skipped entirely, like the search-phrase rule — the
    // RCE sub-score must not re-block what the critical gate let
    // through); the same shape on a URL-facing surface stays critical.
    let e = strict_engine();
    let mut r = req("POST", "/collect", "");
    r.headers.push(("Content-Type".into(), "text/plain".into()));
    r.body = Some(bytes::Bytes::from(
        b"paste: ctx['lookup'](val) worked\r\nnext line".to_vec(),
    ));
    let v = e.inspect(&r);
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    let v = e.inspect(&req("POST", "/w", "tpl=win['constructor'](1)"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn padded_tautology_probe_blocks() {
    // Padding a probe past the 32-byte mark used to be enough to have it
    // filed as a "search phrase" and scored zero — length was the only
    // discriminator, and filler is free. The first payload is the audit's
    // shape; the second needs no quotes at all, because repetition is
    // itself a way to be long.
    let quoted = format!("q={}1'%20OR%20'1'='1", "A".repeat(29));
    let numeric = format!("id={}", ["1 OR 1=1"; 5].join("%20OR%20"));
    for e in [engine(), strict_engine()] {
        for query in [&quoted, &numeric] {
            let v = e.inspect(&req("GET", "/search", query));
            assert_eq!(
                v.action,
                WafAction::Block,
                "{query} should block: {}",
                v.details
            );
        }
    }
}

#[test]
fn tautology_prose_passes_but_probe_blocks() {
    // A tautology fingerprint over a long value is prose quoting the
    // tokens ("1 and 1=1 is a very basic mathematical operation");
    // real probes are tiny, and long comment-bearing ones keep their
    // comment-terminator fingerprint.
    for e in [engine(), strict_engine()] {
        let v = e.inspect(&req(
            "GET",
            "/chat",
            "msg=1%20and%201%3D1%20is%20a%20very%20basic%20mathematical%20operation",
        ));
        assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    }
    let v = strict_engine().inspect(&req("GET", "/id", "id=1+and+1%3D1"));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    let v = strict_engine().inspect(&req(
        "GET",
        "/id",
        "id=111%27+and+1%3D2+union+select+1,schema_name+from+information_schema.schemata--+",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn long_quote_keyword_prose_passes_but_union_blocks() {
    // Keyword-list documents trip the quote-keyword fingerprint via a
    // distant apostrophe; values past 256B are prose. A real long
    // exfiltration carries UNION SELECT, which stays critical.
    let prose = format!(
        "words=can't+{}+didn't+select+a+favorite+from+the+catalog",
        "lorem+ipsum+dolor+sit+amet+".repeat(10)
    );
    assert!(prose.len() > 256);
    let v = strict_engine().inspect(&req("GET", "/help", &prose));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
    let v = strict_engine().inspect(&req(
        "GET",
        "/vuln",
        "id=%27+UNION+SELECT+%27abcdef%27,NULL,NULL--",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn unclosed_script_prose_passes_but_tag_blocks() {
    // `<script` that never closes (`1<script`, "binary<script is
    // incorrect") is a search phrase quoting the word; a real tag —
    // including `+`-spaced URL forms — stays critical.
    for e in [engine(), strict_engine()] {
        for q in [
            "q=1%3Cscript",
            "keyword=for+power,+binary%3Cscript+is+incorrect",
        ] {
            let v = e.inspect(&req("GET", "/search", q));
            assert_ne!(v.action, WafAction::Block, "query {q}: {}", v.details);
        }
    }
    let v = strict_engine().inspect(&req(
        "GET",
        "/x",
        "q=%3Cscript%3Ealert(1)%3C/script%3E",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
    let v = strict_engine().inspect(&req(
        "GET",
        "/x",
        "q=%3Cscript+src%3Ddata:text/javascript%3Bbase64,YWxlcnQoMSk%3D%3E%3C/script%3E",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn compact_script_tag_blocks_on_reflected_sources() {
    // `<script>alert(1)</script>` opens a tag with no attributes — the
    // compact opener is a real payload on reflected surfaces (query).
    let v = engine().inspect(&req(
        "GET",
        "/x",
        "q=%3Cscript%3Ealert(1)%3C/script%3E",
    ));
    assert_eq!(v.action, WafAction::Block, "details: {}", v.details);
}

#[test]
fn script_prose_in_path_passes() {
    // Search prose quoted into a request path (`…binary<script is
    // incorrect`) never opens a tag — no `>` terminator exists.
    let v = engine().inspect(&req(
        "GET",
        "/newview/search/for%20power%2C%20binary%3Cscript%20is%20incorrect",
        "",
    ));
    assert_ne!(v.action, WafAction::Block, "details: {}", v.details);
}
