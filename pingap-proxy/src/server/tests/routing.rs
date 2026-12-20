use super::*;
use pretty_assertions::assert_eq;

/// L3-007/L3-008: unknown methods are refused with 405 and a single
/// header field over 8 KiB with 431; the standard set (including
/// OPTIONS/HEAD/PURGE) passes untouched.
#[test]
fn test_validate_request_head_method_and_header_size() {
    for method in ["GET", "HEAD", "POST", "OPTIONS", "PURGE", "PATCH"] {
        assert!(
            validate_request_head(&req_header_for(method, "/")).is_ok(),
            "{method} must stay allowed"
        );
    }
    assert_eq!(
        validate_request_head(&req_header_for("FOO", "/"))
            .unwrap_err()
            .0,
        405
    );

    let mut big = req_header_for("GET", "/");
    big.insert_header("X-Big", "x".repeat(8192).as_str())
        .unwrap();
    assert_eq!(validate_request_head(&big).unwrap_err().0, 431);

    let mut ok = req_header_for("GET", "/");
    ok.insert_header("X-Ok", "x".repeat(8000).as_str()).unwrap();
    assert!(validate_request_head(&ok).is_ok());
}

/// L3-009: Host is mandatory on HTTP/1.1+ outside the internal paths,
/// and optional on HTTP/1.0/0.9 and those paths.
#[test]
fn test_host_is_optional_boundaries() {
    assert!(host_is_optional(&req_header_for("GET", "/healthz")));
    assert!(host_is_optional(&req_header_for("GET", "/ready/x")));
    assert!(host_is_optional(&req_header_for("GET", "/metrics")));
    assert!(!host_is_optional(&req_header_for("GET", "/")));

    assert!(host_is_optional_parts(http::Version::HTTP_10, "/"));
    assert!(host_is_optional_parts(http::Version::HTTP_09, "/"));
    assert!(!host_is_optional_parts(http::Version::HTTP_11, "/"));
    assert!(!host_is_optional_parts(http::Version::HTTP_2, "/"));
}

#[test]
fn test_get_digest_detail() {
    let digest = Digest {
        timing_digest: vec![Some(TimingDigest {
            established_ts: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(10))
                .unwrap(),
            ..Default::default()
        })],
        ssl_digest: Some(Arc::new(SslDigest {
            cipher: "123".into(),
            version: "1.3".into(),
            organization: None,
            serial_number: None,
            cert_digest: vec![],
            extension: SslDigestExtension::default(),
        })),
        ..Default::default()
    };
    let result = get_digest_detail(&digest);
    assert_eq!(10000, result.tcp_established);
    assert_eq!("1.3", result.tls_version.unwrap_or_default());
}

/// A route-level path rewrite the data plane cannot apply is a
/// configuration error, not a silently ignored field: `/v2?x=1` would
/// smuggle a query into the path the client's own query is appended to, a
/// relative value would make the rebuilt target relative, and
/// `strip_prefix` needs a prefix path that only a prefix location has.
#[test]
fn test_location_path_rewrite_validation() {
    let load = |path: Option<&str>, extra: &str| {
        let path = path
            .map(|p| format!("path = \"{p}\"\n"))
            .unwrap_or_default();
        let toml = format!(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:8080"]

[locations.lo]
upstream = "api"
{path}{extra}
"#
        );
        PingapConfig::new(toml.as_bytes(), false)
            .and_then(|conf| conf.validate().map(|()| conf))
    };

    // Accepted shapes: an absolute replacement (the root included), and an
    // empty one, which the data plane treats as "no replacement".
    for rewrite in ["/v2", "/", "/api/v1/users"] {
        let conf = load(Some("/api"), &format!("rewrite_path = \"{rewrite}\""))
            .expect("a valid rewrite_path should load");
        assert_eq!(
            conf.locations
                .get("lo")
                .and_then(|l| l.rewrite_path.clone()),
            Some(rewrite.to_string())
        );
    }
    assert!(load(Some("/api"), "rewrite_path = \"\"").is_ok());

    // Rejected shapes.
    for bad in ["/v2?x=1", "/v2#frag", "v2", "/v 2", "/v2/ x"] {
        assert!(
            load(Some("/api"), &format!("rewrite_path = \"{bad}\"")).is_err(),
            "{bad} must be rejected"
        );
    }

    // Control characters are checked too; a TOML document cannot carry
    // them, so the field is exercised directly.
    let conf = pingap_config::LocationConf {
        path: Some("/api".to_string()),
        rewrite_path: Some("/v\u{7}2".to_string()),
        ..Default::default()
    };
    assert!(pingap_config::Validate::validate(&conf).is_err());

    // `strip_prefix` only makes sense for a prefix location.
    assert!(load(Some("/api"), "strip_prefix = true").is_ok());
    assert!(load(Some("=/api"), "strip_prefix = true").is_err());
    assert!(load(Some("~/api.*"), "strip_prefix = true").is_err());
    assert!(load(None, "strip_prefix = true").is_err());
    // ... and false is always fine, including on the fallback `/`.
    assert!(load(None, "strip_prefix = false").is_ok());
    assert!(load(Some("/"), "strip_prefix = false").is_ok());
}

/// Regression: the location was picked by the path as sent, so an
/// encoded or roundabout spelling of `/admin` missed the location for
/// `/admin` - and its plugins - on its way to an upstream that reads it
/// as `/admin`.
#[tokio::test]
async fn test_location_is_matched_by_the_normalized_path() {
    let toml = TEST_TOML.replace("path = \"/\"", "path = \"/admin\"");
    let server = new_server_from(&toml, None);
    let matched = async |path: &str| {
        let mock_io = Builder::new()
            .read(
                format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").as_bytes(),
            )
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        // The request is forwarded as it came.
        assert_eq!(path, session.req_header().uri.path());
        ctx.upstream.location.as_ref() == "lo"
    };
    for path in [
        "/admin",
        "/admin/users",
        "/%61dmin/users",
        "/%61%64%6d%69%6e",
        "//admin/users",
        "/./admin",
        "/public/../admin/users",
        "/public/%2e%2e/admin",
        "/public/..%2fadmin",
    ] {
        assert_eq!(true, matched(path).await, "{path}");
    }
    for path in [
        "/",
        "/public",
        "/public/admin",
        "/admin/../public",
        "/%2561dmin",
    ] {
        assert_eq!(false, matched(path).await, "{path}");
    }
}

#[tokio::test]
async fn test_no_matching_location_is_404() {
    let server = new_server();
    let input_header = "GET /nowhere HTTP/1.1\r\nHost: nomatch.example\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // No location matched during the early filter: the request must
    // fail as a routing miss, not as a server error.
    let mut ctx = Ctx::default();
    let err = server
        .request_filter(&mut session, &mut ctx)
        .await
        .expect_err("a request without a location cannot be served");
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(404)),
        "{err}"
    );
    assert_eq!(
        true,
        err.to_string()
            .contains("No matching location, host:nomatch.example"),
        "{err}"
    );
}

#[tokio::test]
async fn test_request_filter() {
    let server = new_server();

    let headers = [""].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let location = server.location_provider.get("lo").unwrap();
    let mut ctx = Ctx {
        upstream: UpstreamInfo {
            location: "lo".to_string().into(),
            location_instance: Some(location.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let done = server.request_filter(&mut session, &mut ctx).await.unwrap();
    assert_eq!(false, done);
}

#[tokio::test]
async fn test_handle_acme_challenge_not_enabled() {
    let server = new_server();

    let mut session = create_session("/");
    session.read_request().await.unwrap();

    let result = server
        .handle_acme_challenge(&mut session, &mut Ctx::default())
        .await;
    assert!(
        result.is_none(),
        "When ACME not enabled, should return None"
    );
}

#[tokio::test]
async fn test_handle_acme_challenge_non_challenge_returns_none() {
    let mut server = new_server();
    server.enable_lets_encrypt();

    let test_paths = ["/", "/api", "/test.html", "/normal/path"];

    for path in test_paths {
        let mut session = create_session(path);
        session.read_request().await.unwrap();

        let result = server
            .handle_acme_challenge(&mut session, &mut Ctx::default())
            .await;
        assert!(
            result.is_none(),
            "Path '{}' should return None to continue processing (bug returns Some(Ok(false)))",
            path
        );
    }
}

/// A location's processing count is decremented in `logging` for every
/// request that recorded the instance, so the instance must only be
/// recorded once the request has been counted: a 413 used to leave the
/// count one too low each time, and a 429 has to be undone the same
/// way as any completed request.
#[tokio::test]
async fn test_rejected_requests_keep_location_counters_straight() {
    let toml = TEST_TOML.replace(
        "weight = 1024",
        "weight = 1024\nclient_max_body_size = \"1kb\"\nmax_processing = 1",
    );
    let server = new_server_from(&toml, None);
    let location = server.location_provider.get("lo").unwrap();
    async fn run(
        server: &Server,
        request: &str,
    ) -> (Session, Ctx, pingora::Result<()>) {
        let mock_io = Builder::new().read(request.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = server.early_request_filter(&mut session, &mut ctx).await;
        (session, ctx, result)
    }

    // Too large a body: rejected before the location counts it, so
    // there is nothing for `logging` to undo.
    let (mut session, mut ctx, result) = run(
            &server,
            "POST /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\nContent-Length: 2048\r\n\r\n",
        )
        .await;
    let err = result.unwrap_err();
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
        "{err}"
    );
    assert_eq!("lo", ctx.upstream.location.as_ref());
    assert_eq!(true, ctx.upstream.location_instance.is_none());
    assert_eq!(0, location.stats().processing);
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(0, location.stats().processing);

    // Over `max_processing`: counted, rejected, undone once logged.
    let (mut first_session, mut first_ctx, result) = run(
        &server,
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
    )
    .await;
    result.unwrap();
    assert_eq!(1, location.stats().processing);
    let (mut session, mut ctx, result) = run(
        &server,
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
    )
    .await;
    let err = result.unwrap_err();
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(429)),
        "{err}"
    );
    assert_eq!(true, ctx.upstream.location_instance.is_some());
    assert_eq!(2, location.stats().processing);
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(1, location.stats().processing);
    server
        .logging(&mut first_session, None, &mut first_ctx)
        .await;
    assert_eq!(0, location.stats().processing);
}
