use super::*;

fn path_exception(
    id: &str,
    path: &str,
    match_type: &str,
    skip_layers: &[&str],
) -> CachePathException {
    CachePathException {
        id: id.to_string(),
        path: path.to_string(),
        match_type: match_type.to_string(),
        skip_layers: skip_layers.iter().map(|l| l.to_string()).collect(),
        enabled: true,
        log_hits: false,
        note: String::new(),
    }
}

#[test]
fn path_exception_match_semantics() {
    let compiled = PathExceptions::build(&[
        path_exception("e1", "/health", "exact", &["waf"]),
        path_exception("e2", "/api", "prefix", &["waf"]),
        path_exception("e3", "/static/*", "wildcard", &["waf"]),
    ])
    .unwrap();

    // Exact: strict equality, no prefix spillover.
    assert_eq!(
        compiled.match_path("/health").unwrap().id,
        "e1",
        "exact matches the path itself"
    );
    assert!(
        compiled.match_path("/health/x").is_none(),
        "exact must not match a subpath"
    );
    assert!(
        compiled.match_path("/healthy").is_none(),
        "exact must not match a shared prefix"
    );

    // Prefix: the path itself or anything below it — never a sibling
    // that merely shares characters.
    assert_eq!(compiled.match_path("/api").unwrap().id, "e2");
    assert_eq!(compiled.match_path("/api/x").unwrap().id, "e2");
    assert!(
        compiled.match_path("/apix").is_none(),
        "/api must not match /apix"
    );
    assert!(compiled.match_path("/api/x/y").is_some());

    // Wildcard: a single trailing `*`, segment prefix of the stripped
    // pattern.
    assert_eq!(compiled.match_path("/static/x").unwrap().id, "e3");
    assert_eq!(compiled.match_path("/static/x/y").unwrap().id, "e3");
    assert!(
        compiled.match_path("/static").is_none(),
        "/static/* must not match the bare segment"
    );

    // Query strings are ignored by construction; unknown match types
    // degrade to prefix, disabled entries are dropped.
    let degraded = PathExceptions::build(&[
        path_exception("d1", "/legacy", "fuzzy", &["waf"]),
        path_exception("d2", "/off", "prefix", &["waf"]),
    ])
    .unwrap();
    let mut off = path_exception("d2", "/off", "prefix", &["waf"]);
    off.enabled = false;
    let with_disabled = PathExceptions::build(&[
        off,
        path_exception("d1", "/legacy", "fuzzy", &["waf"]),
    ])
    .unwrap();
    assert_eq!(degraded.match_path("/legacy").unwrap().id, "d1");
    assert!(with_disabled.match_path("/off").is_none());
    assert_eq!(with_disabled.match_path("/legacy").unwrap().id, "d1");
}

#[test]
fn path_exception_applies_in_every_waf_mode() {
    let mut rules = site_rules(None);
    rules.observation_mode = false;
    rules.path_exceptions =
        vec![path_exception("e1", "/api", "prefix", &["waf"])];
    let block_site = SiteContext::build(&rules);
    assert!(
        resolve_path_bypass(&block_site, "/api/x").is_some(),
        "block mode must honour an operator-configured exception"
    );

    rules.observation_mode = true;
    let monitor_site = SiteContext::build(&rules);
    let bypass = resolve_path_bypass(&monitor_site, "/api/x")
        .expect("monitor mode honours the exception too");
    assert_eq!(bypass.id, "e1");
}

#[test]
fn path_exception_regex_matches_unanchored_and_case_sensitive() {
    let compiled = PathExceptions::build(&[
        path_exception("r1", r"^/api/(v1|v2)/", "regex", &["waf"]),
        path_exception("r2", r"/Admin/", "regex", &["bot"]),
        path_exception("r3", r"(?i)^/docs/", "regex", &["access"]),
        // A pattern the control plane refuses on save: ignored here, and
        // never widened into a prefix match.
        path_exception("bad", r"^/broken(", "regex", &["waf"]),
        path_exception("e1", "/api/v1/pinned", "exact", &["bot"]),
        path_exception("p1", "/other", "prefix", &["bot"]),
    ])
    .unwrap();

    assert_eq!(compiled.match_path("/api/v1/x").unwrap().id, "r1");
    assert_eq!(compiled.match_path("/api/v2/x").unwrap().id, "r1");
    // Existing match types keep their precedence over regex.
    assert_eq!(compiled.match_path("/api/v1/pinned").unwrap().id, "e1");
    assert_eq!(compiled.match_path("/other/x").unwrap().id, "p1");
    // Unanchored: the pattern matches anywhere in the path…
    assert_eq!(compiled.match_path("/x/Admin/y").unwrap().id, "r2");
    // …and case-sensitive unless the pattern opts in.
    assert!(compiled.match_path("/x/admin/y").is_none());
    assert_eq!(compiled.match_path("/DOCS/a").unwrap().id, "r3");
    // The invalid pattern neither matches nor fails the build.
    assert!(compiled.match_path("/broken").is_none());
}

/// The standalone challenge plugin resolves the same site exceptions
/// itself, so an "all layers" row must suppress its gate even without a
/// WAF pending-access entry (standalone / pre-0.32.17 agents).
#[tokio::test]
async fn path_exception_all_layers_is_visible_to_the_challenge_gate() {
    let (_guard, agent, _dir) = install_test_agent().await;
    agent
        .rule_cache
        .update_from_site_config(&proto::SiteConfig {
            ip_groups: Vec::new(),
            upstream_pq_mode: String::new(),
            server_header: None,
            sites: vec![proto::Site {
                id: "site-1".to_string(),
                name: "example".to_string(),
                domain: "example.com".to_string(),
                alternate_domains: Vec::new(),
                status: 0,
                rules: Some(proto::RuleBundle {
                    site_id: "site-1".to_string(),
                    config_hash: "hash-1".to_string(),
                    path_exceptions: vec![proto::PathException {
                        id: "all-api".to_string(),
                        path: "/api".to_string(),
                        match_type: proto::PathMatchType::PathMatchPrefix
                            as i32,
                        skip_layers: vec!["*".to_string()],
                        enabled: true,
                        log_hits: false,
                        note: String::new(),
                    }],
                    ..Default::default()
                }),
                trust_proxy_headers: false,
                trusted_header: String::new(),
                trust_last_hop: false,
                trusted_proxy_ranges: Vec::new(),
                downstream_timeout_secs: 60,
                forwarded_headers: 0,
            }],
            config_hash: "hash-1".to_string(),
            updated_at: None,
        })
        .unwrap();

    assert!(path_exception_skips_challenge("example.com", "/api/x"));
    assert!(!path_exception_skips_challenge("example.com", "/other"));
    assert!(!path_exception_skips_challenge("unknown.example", "/api"));
}

#[test]
fn path_exception_prefers_the_most_specific_prefix() {
    let compiled = PathExceptions::build(&[
        path_exception("wide", "/api", "prefix", &["waf"]),
        path_exception("deep", "/api/admin", "prefix", &["challenge"]),
    ])
    .unwrap();
    assert_eq!(compiled.match_path("/api/admin/x").unwrap().id, "deep");
}

#[test]
fn path_exception_skip_layers_are_selective() {
    // A subset skips only the named layers.
    let compiled = PathExceptions::build(&[path_exception(
        "e1",
        "/api",
        "prefix",
        &["bot", "rate_limit"],
    )])
    .unwrap();
    let bypass = compiled.match_path("/api/x").unwrap();
    assert!(bypass.layers.skips("bot"));
    assert!(bypass.layers.skips("rate_limit"));
    assert!(!bypass.layers.skips("waf"));
    assert!(!bypass.layers.skips("mtls"));
    assert!(!bypass.layers.skips("basic_auth"));
    assert!(
        !bypass.layers.skips_challenge(),
        "challenge is a distinct layer, not implied by bot"
    );

    // `*` collapses to every layer.
    let compiled = PathExceptions::build(&[path_exception(
        "e2",
        "/api",
        "prefix",
        &["*"],
    )])
    .unwrap();
    let bypass = compiled.match_path("/api").unwrap();
    for layer in ["access", "bot", "waf", "rate_limit"] {
        assert!(bypass.layers.skips(layer));
    }
    // Authentication layers require an explicit name; `*` is detection
    // only, so one click cannot remove client certificates or the gate.
    assert!(!bypass.layers.skips("mtls"));
    assert!(!bypass.layers.skips("basic_auth"));
    assert!(bypass.layers.skips_challenge());

    // An empty list is malformed (the API rejects it). Compiling it must
    // not turn a corrupt row into a total bypass.
    let empty =
        PathExceptions::build(&[path_exception("e4", "/api", "prefix", &[])])
            .unwrap();
    let inert = empty.match_path("/api").unwrap();
    for layer in ["mtls", "access", "basic_auth", "bot", "waf"] {
        assert!(!inert.layers.skips(layer));
    }
    assert!(!inert.layers.skips_challenge());

    // A site with no enabled exceptions compiles to None.
    assert!(PathExceptions::build(&[]).is_none());
    let mut disabled = path_exception("e3", "/api", "prefix", &["waf"]);
    disabled.enabled = false;
    assert!(PathExceptions::build(&[disabled]).is_none());
}

#[test]
fn path_exception_carries_the_log_label() {
    let mut rule = path_exception("e1", "/internal", "exact", &["waf"]);
    rule.log_hits = true;
    rule.note = "internal probe path".to_string();
    let compiled = PathExceptions::build(&[rule]).unwrap();
    let bypass = compiled.match_path("/internal").unwrap();
    assert!(bypass.log_hits);
    // The event label prefers the operator's note, falling back to the
    // path — this is what lands in `rule_name` of the `path_bypass`
    // security event.
    assert_eq!(bypass.name, "internal probe path");

    let compiled = PathExceptions::build(&[path_exception(
        "e2",
        "/anon",
        "exact",
        &["waf"],
    )])
    .unwrap();
    assert_eq!(compiled.match_path("/anon").unwrap().name, "/anon");
}
