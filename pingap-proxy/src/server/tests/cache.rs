use super::*;
use pingora::cache::key::CacheHashKey;
use pretty_assertions::assert_eq;

#[tokio::test]
async fn test_cache_key_callback() {
    let server = new_server();

    let headers = [""].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let key = server
        .cache_key_callback(
            &session,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    namespace: Some("pingap".to_string()),
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    // The namespace is folded into the primary (unframed, exactly as
    // pingora 0.8.1 hashed it) and repeated in user_tag for the storage
    // layer. The hex is what 0.8.1 produced for namespace "pingap" and
    // primary "ss:GET:/vicanso/pingap?size=1"; an on-disk cache written
    // by an older pingap must still be found under it.
    assert_eq!(
        key.primary_key_str(),
        Some("pingapss:GET:/vicanso/pingap?size=1")
    );
    assert_eq!(key.user_tag(), "pingap");
    assert_eq!(key.primary(), "3f80aa94eab3b7e5b9a75482867f48cf");
    assert_eq!(key.variance(), None);
}

#[tokio::test]
async fn test_response_cache_filter() {
    let server = new_server();

    let headers = [""].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Content-Type", "application/json")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(true, result.is_cacheable());

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "no-cache")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "no-store")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "private, max-age=100")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());
}

#[tokio::test]
async fn test_response_cache_filter_vary_star() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "max-age=60")
        .unwrap();
    upstream_response.append_header("Vary", "*").unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::default()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());
}

/// Runs `response_cache_filter` for a request carrying `request_headers`
/// against a 200 response with `response_headers`, and reports whether
/// the response came back cacheable.
async fn cacheable(
    request_headers: &[(&'static str, &'static str)],
    response_headers: &[(&'static str, &'static str)],
    cache: CacheInfo,
) -> bool {
    let server = new_server();
    let mut raw = String::from("GET /vicanso/pingap HTTP/1.1\r\n");
    for (name, value) in request_headers {
        raw.push_str(&format!("{name}: {value}\r\n"));
    }
    raw.push_str("\r\n");
    let mock_io = Builder::new().read(raw.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    for (name, value) in response_headers {
        upstream_response.append_header(*name, *value).unwrap();
    }
    server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(cache)),
                ..Default::default()
            },
        )
        .unwrap()
        .is_cacheable()
}

#[tokio::test]
async fn test_response_cache_filter_rejects_set_cookie() {
    // The response had no Cache-Control at all, so the 1-second
    // freshness in META_DEFAULTS used to make it cacheable — the whole
    // `Set-Cookie` included. Every later visitor then received the
    // session the first one was issued.
    assert!(
        !cacheable(&[], &[("Set-Cookie", "session=abc")], CacheInfo::default())
            .await
    );
    assert!(
        !cacheable(
            &[],
            &[
                ("Set-Cookie", "session=abc"),
                ("Cache-Control", "max-age=600"),
            ],
            CacheInfo::default()
        )
        .await
    );
    // The `max_ttl` floor is a second entry point into the cache: a
    // cookie-bearing response with no Cache-Control at all used to be
    // cached for the whole configured ceiling rather than a second.
    assert!(
        !cacheable(
            &[],
            &[("Set-Cookie", "session=abc")],
            CacheInfo {
                max_ttl: Some(Duration::from_secs(600)),
                ..Default::default()
            }
        )
        .await
    );

    // An origin that marks a cookie-bearing response `public` is
    // stating the cookie is not per-user; the opt-in is honoured, and
    // it is the same pair RFC 9111 names for `Authorization`.
    assert!(
        cacheable(
            &[],
            &[
                ("Set-Cookie", "locale=en"),
                ("Cache-Control", "public, max-age=600"),
            ],
            CacheInfo::default()
        )
        .await
    );
    assert!(
        cacheable(
            &[],
            &[
                ("Set-Cookie", "locale=en"),
                ("Cache-Control", "s-maxage=600"),
            ],
            CacheInfo::default()
        )
        .await
    );

    // A cookie-free response is unaffected.
    assert!(
        cacheable(
            &[],
            &[("Cache-Control", "public, max-age=600")],
            CacheInfo::default()
        )
        .await
    );
}

#[tokio::test]
async fn test_response_cache_filter_honours_request_authorization() {
    // RFC 9111 §3.5: a response to a request with `Authorization` is not
    // storable unless the origin says `public` / `s-maxage` /
    // `must-revalidate`. The flag used to be hard-coded `false` at the
    // call site, so an authenticated response was stored under the
    // anonymous key and served to everyone.
    assert!(
        !cacheable(
            &[("Authorization", "Bearer token")],
            &[("Cache-Control", "max-age=600")],
            CacheInfo::default()
        )
        .await
    );
    // The `max_ttl` floor is a second entry point into the cache, and it
    // needs the same guard for a stronger reason: it synthesises an
    // `s-maxage`, which is itself one of the opt-in directives. An origin
    // that sent no `Cache-Control` at all must not become "opted in" just
    // because the operator configured a ceiling.
    assert!(
        !cacheable(
            &[("Authorization", "Bearer token")],
            &[],
            CacheInfo {
                max_ttl: Some(Duration::from_secs(600)),
                ..Default::default()
            }
        )
        .await
    );

    // Explicit opt-in from the origin: stored. `public` here is the
    // origin's, not ours, so the floored freshness is allowed to ride
    // on it.
    assert!(
        cacheable(
            &[("Authorization", "Bearer token")],
            &[("Cache-Control", "public")],
            CacheInfo {
                max_ttl: Some(Duration::from_secs(600)),
                ..Default::default()
            }
        )
        .await
    );
    for value in [
        "public, max-age=600",
        "s-maxage=600",
        "must-revalidate, max-age=600",
    ] {
        assert!(
            cacheable(
                &[("Authorization", "Bearer token")],
                &[("Cache-Control", value)],
                CacheInfo::default()
            )
            .await,
            "{value} should opt the response in"
        );
    }

    // The same response without Authorization is still cacheable.
    assert!(
        cacheable(
            &[],
            &[("Cache-Control", "max-age=600")],
            CacheInfo::default()
        )
        .await
    );
}

#[tokio::test]
async fn test_response_cache_filter_rejects_disallowed_vary() {
    // `CacheInfo` is not `Clone`, so build a fresh one per call.
    fn allowing_accept_encoding() -> CacheInfo {
        CacheInfo {
            vary_headers: Some(Arc::new(vec!["accept-encoding".to_string()])),
            ..Default::default()
        }
    }

    // Allowed name: cached.
    assert!(
        cacheable(
            &[],
            &[
                ("Cache-Control", "max-age=600"),
                ("Vary", "Accept-Encoding"),
            ],
            allowing_accept_encoding()
        )
        .await
    );
    // A name outside the allow list used to be dropped from the variance
    // key, so a `Vary: Cookie` page was stored once and served to every
    // visitor. It is now refused: no key can represent it.
    assert!(
        !cacheable(
            &[],
            &[("Cache-Control", "max-age=600"), ("Vary", "Cookie"),],
            allowing_accept_encoding()
        )
        .await
    );
    // One allowed and one not is enough to refuse.
    assert!(
        !cacheable(
            &[],
            &[
                ("Cache-Control", "max-age=600"),
                ("Vary", "Accept-Encoding, Cookie"),
            ],
            allowing_accept_encoding()
        )
        .await
    );
    // No allow list configured: every name the origin lists is honoured.
    assert!(
        cacheable(
            &[],
            &[("Cache-Control", "max-age=600"), ("Vary", "Cookie"),],
            CacheInfo::default()
        )
        .await
    );
}

#[test]
fn test_cache_variance() {
    let request = |accept_encoding: Option<&str>, accept: Option<&str>| {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        if let Some(value) = accept_encoding {
            req.append_header("Accept-Encoding", value).unwrap();
        }
        if let Some(value) = accept {
            req.append_header("Accept", value).unwrap();
        }
        req
    };
    let response = |vary: &[&str]| {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        for value in vary {
            resp.append_header("Vary", *value).unwrap();
        }
        resp
    };

    let vary = response(&["Accept-Encoding"]);
    let mut repeated = request(Some("gzip"), None);
    repeated.append_header("Accept-Encoding", "zstd").unwrap();
    let mixed = cache_variance(&vary.headers, &repeated, None);
    assert_ne!(
        mixed,
        cache_variance(&vary.headers, &request(Some("gzip"), None), None)
    );
    assert_eq!(
        mixed,
        cache_variance(&vary.headers, &request(Some("gzip,zstd"), None), None)
    );

    // No Vary: nothing varies, the single-slot behaviour stays.
    assert_eq!(
        None,
        cache_variance(
            &response(&[]).headers,
            &request(Some("gzip"), None),
            None
        )
    );

    // The same headers give the same variance, different values differ,
    // and a missing header is a value of its own.
    let vary_resp = response(&["Accept-Encoding, Accept"]);
    let resp = &vary_resp.headers;
    let gzip = cache_variance(resp, &request(Some("gzip"), None), None);
    assert_eq!(true, gzip.is_some());
    assert_eq!(
        gzip,
        cache_variance(resp, &request(Some("gzip"), None), None)
    );
    assert_ne!(gzip, cache_variance(resp, &request(Some("br"), None), None));
    assert_ne!(gzip, cache_variance(resp, &request(None, None), None));
    assert_ne!(
        gzip,
        cache_variance(resp, &request(Some("gzip"), Some("text/html")), None)
    );

    // Header names are case-insensitive and may be split over several
    // Vary headers.
    assert_eq!(
        gzip,
        cache_variance(
            &response(&["accept-encoding", "ACCEPT"]).headers,
            &request(Some("gzip"), None),
            None
        )
    );

    // An allow list drops the headers it does not name: Accept no longer
    // splits the cache, an unlisted-only Vary varies nothing.
    let allowed = vec!["accept-encoding".to_string()];
    assert_eq!(
        cache_variance(resp, &request(Some("gzip"), None), Some(&allowed)),
        cache_variance(
            resp,
            &request(Some("gzip"), Some("text/html")),
            Some(&allowed)
        )
    );
    assert_eq!(
        None,
        cache_variance(
            &response(&["Cookie"]).headers,
            &request(Some("gzip"), None),
            Some(&allowed)
        )
    );
}
