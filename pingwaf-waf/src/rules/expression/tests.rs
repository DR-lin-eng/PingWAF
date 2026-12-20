use super::*;

/// Owns the data the borrowed [`EvalContext`] refers to.
struct TestCtx {
    headers: Vec<(String, String)>,
    cookies: Vec<(Cow<'static, str>, Cow<'static, str>)>,
}

impl TestCtx {
    fn new() -> Self {
        Self {
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-custom".into(), "hello".into()),
            ],
            cookies: vec![("session".into(), "abc123".into())],
        }
    }

    fn ctx(&self) -> EvalContext<'_> {
        EvalContext {
            method: "POST",
            path: "/admin/users",
            full_uri: "/admin/users?id=1",
            host: "example.com",
            user_agent: "curl/8.0",
            body: Some("name=test"),
            headers: &self.headers,
            cookies: &self.cookies,
            client_ip: "10.0.0.5",
            parsed_ip: IpAddr::from_str("10.0.0.5").ok(),
            country_code: Some("US"),
            ssl: true,
            waf_score: 25,
            waf_score_sqli: 30,
            waf_score_xss: 10,
            waf_score_rce: 0,
        }
    }
}

fn assert_eval(input: &str, expected: bool) {
    let e = parse_expression(input).unwrap();
    let c = TestCtx::new();
    assert_eq!(evaluate(&e, &c.ctx()), expected, "expression: {input}");
}

#[test]
fn parses_simple_comparison() {
    assert_eval(r#"http.request.method eq "POST""#, true);
}

#[test]
fn parses_and_or_not() {
    assert_eval(
        r#"(http.request.uri.path contains "/admin" or http.request.uri.path contains "/api") and not ip.src.country in {"CN" "RU"}"#,
        true,
    );
}

#[test]
fn parses_cidr_set() {
    assert_eval("ip.src in {192.168.0.0/16 10.0.0.0/8}", true);
}

/// Evaluates `input` with `ip` as the request's client address.
fn eval_with_ip(input: &str, ip: &str) -> bool {
    let e = parse_expression(input).unwrap();
    let c = TestCtx::new();
    let mut ctx = c.ctx();
    ctx.client_ip = ip;
    ctx.parsed_ip = ip.parse().ok();
    evaluate(&e, &ctx)
}

/// A CIDR or address written in the IPv4-mapped form is the IPv4 network /
/// host it stands for, and a mapped client address is matched as its IPv4
/// form — the same normalisation `IpRules` applies. Before this, a mapped
/// range was stored as IPv6 and matched no client at all.
#[test]
fn ip_src_matches_ipv4_mapped_ranges_and_addresses() {
    // A configured prefix in the mapped form.
    let expr = r#"ip.src in {"::ffff:192.168.1.0/120"}"#;
    for ip in ["192.168.1.7", "::ffff:192.168.1.7"] {
        assert!(eval_with_ip(expr, ip), "{ip}");
    }
    for ip in ["192.168.2.1", "::ffff:192.168.2.1", "2001:db8::1"] {
        assert!(!eval_with_ip(expr, ip), "{ip}");
    }

    // A single mapped address is the IPv4 host it stands for.
    let expr = r#"ip.src eq "::ffff:203.0.113.10""#;
    for ip in ["203.0.113.10", "::ffff:203.0.113.10"] {
        assert!(eval_with_ip(expr, ip), "{ip}");
    }
    assert!(!eval_with_ip(expr, "203.0.113.11"));

    // A range written as IPv4 is unchanged.
    let expr = r#"ip.src in {192.168.1.0/24}"#;
    for ip in ["192.168.1.7", "::ffff:192.168.1.7"] {
        assert!(eval_with_ip(expr, ip), "{ip}");
    }
    assert!(!eval_with_ip(expr, "192.168.2.7"));

    // A prefix shorter than 96 also covers addresses that are not mapped,
    // so it stays IPv6-only.
    let expr = r#"ip.src in {"::/0"}"#;
    assert!(eval_with_ip(expr, "2001:db8::1"));
    assert!(!eval_with_ip(expr, "8.8.8.8"));
    assert!(!eval_with_ip(expr, "::ffff:8.8.8.8"));
}

/// The same normalisation applies to a named IP group, which is how the
/// control plane delivers its ranges.
#[test]
fn resolved_ip_group_matches_ipv4_mapped_range() {
    let mut expression =
        parse_expression(r#"ip.src in ip.src.group("verified")"#).unwrap();
    let groups = HashMap::from([(
        "verified".to_string(),
        vec![
            "::ffff:192.168.1.0/120".to_string(),
            "::ffff:203.0.113.10".to_string(),
        ],
    )]);
    expression.resolve_ip_groups(&groups).unwrap();
    assert!(matches!(
        expression,
        Expression::Field {
            value: Value::CidrSet(ref ranges),
            ..
        } if ranges.len() == 2
    ));

    let c = TestCtx::new();
    let eval = |ip: &str| {
        let mut ctx = c.ctx();
        ctx.client_ip = ip;
        ctx.parsed_ip = ip.parse().ok();
        evaluate(&expression, &ctx)
    };
    for ip in ["192.168.1.7", "::ffff:192.168.1.7", "203.0.113.10"] {
        assert!(eval(ip), "{ip}");
    }
    for ip in ["192.168.2.1", "203.0.113.11", "2001:db8::1"] {
        assert!(!eval(ip), "{ip}");
    }
}

#[test]
fn parses_named_ip_group_reference() {
    let expr =
        parse_expression(r#"ip.src in ip.src.group("trusted_networks")"#)
            .unwrap();
    match expr {
        Expression::Field {
            field,
            operator: Operator::In,
            value: Value::IpGroup(key),
        } => {
            assert_eq!(field.kind, FieldKind::IpSrc);
            assert_eq!(key, "trusted_networks");
        },
        other => panic!("unexpected AST for named IP group: {other:?}"),
    }

    let negated =
        parse_expression(r#"ip.src not in ip.src.group("blocked_ranges")"#)
            .unwrap();
    assert!(matches!(
        negated,
        Expression::Field {
            operator: Operator::NotIn,
            value: Value::IpGroup(ref key),
            ..
        } if key == "blocked_ranges"
    ));
}

#[test]
fn unresolved_named_ip_group_does_not_match_under_negation() {
    assert_eval(r#"ip.src not in ip.src.group("missing")"#, false);
    assert_eval(r#"not (ip.src in ip.src.group("missing"))"#, false);
}

#[test]
fn resolves_named_ip_groups_and_rejects_missing_groups() {
    let mut expression =
        parse_expression(r#"ip.src in ip.src.group("trusted_networks")"#)
            .unwrap();
    let groups = HashMap::from([(
        "trusted_networks".to_string(),
        vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()],
    )]);
    expression.resolve_ip_groups(&groups).unwrap();
    assert!(matches!(
        expression,
        Expression::Field {
            value: Value::CidrSet(ref ranges),
            ..
        } if ranges.len() == 2
    ));

    let mut missing =
        parse_expression(r#"ip.src not in ip.src.group("disabled_group")"#)
            .unwrap();
    assert!(missing.resolve_ip_groups(&groups).is_err());
}

#[test]
fn rejects_malformed_or_misplaced_ip_group_references() {
    for expression in [
        r#"ip.src in ip.src.group()"#,
        r#"ip.src in ip.src.group("   ")"#,
        r#"ip.src in ip.src.group("trusted_networks""#,
        r#"http.host in ip.src.group("trusted_networks")"#,
        r#"ip.src eq ip.src.group("trusted_networks")"#,
    ] {
        assert!(
            parse_expression(expression).is_err(),
            "should reject {expression}"
        );
    }
}

#[test]
fn parses_header_lookup() {
    assert_eval(r#"http.request.headers["x-custom"] eq "hello""#, true);
}

#[test]
fn header_lookup_is_case_insensitive() {
    // Rule authors may write `X-Custom`; header names arrive lower-cased
    // and the lookup must not allocate a lowercased needle per request.
    assert_eval(r#"http.request.headers["X-Custom"] eq "hello""#, true);
    assert_eval(
        r#"http.request.headers["CONTENT-TYPE"] contains "json""#,
        true,
    );
    assert_eval(r#"http.request.headers["missing"] eq "x""#, false);
}

#[test]
fn parses_numeric_threshold() {
    assert_eval("cf.waf.score.sqli lt 20", false);
    assert_eval("cf.waf.score.sqli gt 20", true);
}

#[test]
fn parses_regex_match() {
    assert_eval(r#"http.request.uri.path matches "^/admin/.*$""#, true);
}

#[test]
fn parses_not_contains() {
    assert_eval(r#"http.request.uri.path not contains "/secret""#, true);
}

#[test]
fn parses_ssl_bool() {
    assert_eval("ssl eq true", true);
}

#[test]
fn rejects_unknown_operator() {
    assert!(parse_expression(r#"http.host bogus "x""#).is_err());
}

#[test]
fn rejects_unbalanced_parens() {
    assert!(parse_expression("(http.host eq \"x\"").is_err());
}

#[test]
fn rejects_deeply_nested_expressions() {
    let deep = format!(
        "{}http.host eq \"x\"{}",
        "(".repeat(MAX_EXPRESSION_DEPTH + 1),
        ")".repeat(MAX_EXPRESSION_DEPTH + 1)
    );
    assert!(parse_expression(&deep).is_err());
}

#[test]
fn rejects_long_not_chains() {
    let chain = format!(
        "{}http.host eq \"x\"",
        "not ".repeat(MAX_EXPRESSION_DEPTH + 1)
    );
    assert!(parse_expression(&chain).is_err());
}

#[test]
fn rejects_oversized_or_token_dense_expressions() {
    assert!(parse_expression(&"a".repeat(MAX_EXPRESSION_LEN + 1)).is_err());
    let dense =
        vec!["http.host eq \"x\""; MAX_EXPRESSION_TOKENS / 3 + 1].join(" or ");
    assert!(parse_expression(&dense).is_err());
}

/// Several `Cookie` fields are one jar: `http.cookie` must see every
/// field, not only the first one (issue #114).
#[test]
fn cookie_alias_reads_every_cookie_field() {
    let mut split = TestCtx::new();
    split.headers = vec![
        ("cookie".into(), "theme=dark".into()),
        ("cookie".into(), "session=SECRET-VALUE".into()),
    ];
    let ctx = split.ctx();
    // The needle lives in the second field only.
    let e = parse_expression(r#"http.cookie contains "session=""#).unwrap();
    assert!(evaluate(&e, &ctx), "second Cookie field must be visible");
    // The first field still matches.
    let e = parse_expression(r#"http.cookie contains "theme=""#).unwrap();
    assert!(evaluate(&e, &ctx), "first Cookie field must still match");

    // A single field stays byte-identical: the join adds no separator.
    let mut single = TestCtx::new();
    single.headers = vec![("cookie".into(), "a=b".into())];
    let ctx = single.ctx();
    let e = parse_expression(r#"http.cookie eq "a=b""#).unwrap();
    assert!(evaluate(&e, &ctx));
    let e = parse_expression(r#"http.cookie eq "a=b; ""#).unwrap();
    assert!(!evaluate(&e, &ctx), "no trailing separator for one field");

    // The per-cookie path is unchanged.
    let e = parse_expression(r#"http.request.cookies["session"] eq "abc123""#)
        .unwrap();
    let base = TestCtx::new();
    let ctx = base.ctx();
    assert!(evaluate(&e, &ctx));
}

#[test]
fn reports_the_fields_no_request_provides() {
    let known = parse_expression(
        r#"http.request.uri.path contains "/a" and http.referer contains "x" and http.request.headers["x-a"] eq "1""#,
    )
    .unwrap();
    assert!(known.unknown_fields().is_empty());

    // Each name once, in order of appearance, through every node kind.
    let unknown = parse_expression(
        r#"http.response.status eq "404" or not (http.request.path eq "/" and http.response.status ne "200")"#,
    )
    .unwrap();
    assert_eq!(
        unknown.unknown_fields(),
        vec!["http.response.status", "http.request.path"]
    );
}

#[test]
fn upload_extension_is_a_positive_multi_file_predicate() {
    let field = "http.request.body.file_ext";
    let headers = vec![(
        "Content-Type".into(),
        "multipart/form-data; boundary=F".into(),
    )];
    let fixture = TestCtx::new();
    let ctx=EvalContext{headers:&headers,body:Some("--F\r\nContent-Disposition: form-data; filename=a.jpg\r\n\r\nsample\r\n--F\r\nContent-Disposition: form-data; filename=another.JSP\r\n\r\nsample\r\n--F--\r\n"),..fixture.ctx()};
    for predicate in [r#"eq "jpg""#, r#"in {"php" "Jsp"}"#] {
        let expr = parse_expression(&format!("{field} {predicate}")).unwrap();
        assert!(evaluate(&expr, &ctx));
        assert!(!evaluate(&expr, &EvalContext { body: None, ..ctx }));
    }
    for predicate in [
        r#"ne "txt""#,
        r#"eq ".php""#,
        r#"contains "pdf""#,
        r#"in {}"#,
        r#"in {"php" "bad ext"}"#,
    ] {
        assert!(parse_expression(&format!("{field} {predicate}")).is_err());
    }
    assert!(parse_expression(&format!("not ({field} eq \"txt\")")).is_err());
}
