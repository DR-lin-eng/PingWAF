use super::*;
use pretty_assertions::assert_eq;

/// The three Server header policies, independent of the process-wide
/// provider (which the data plane registers once).
#[test]
fn server_header_policy_applies_each_mode() {
    let build = || {
        let mut header = ResponseHeader::build(200, None).unwrap();
        header.insert_header("server", "origin-value").unwrap();
        header
    };

    let mut header = build();
    apply_server_header_policy(&mut header, &None);
    assert_eq!(DEFAULT_SERVER_HEADER, header.headers.get("server").unwrap());

    let mut header = build();
    apply_server_header_policy(&mut header, &Some(Some("edge-1".to_string())));
    assert_eq!("edge-1", header.headers.get("server").unwrap());

    let mut header = build();
    apply_server_header_policy(&mut header, &Some(None));
    assert!(header.headers.get("server").is_none());

    // An invalid value never reaches the wire: the header is removed
    // rather than shipped malformed.
    let mut header = build();
    apply_server_header_policy(
        &mut header,
        &Some(Some("bad\r\nvalue".to_string())),
    );
    assert!(header.headers.get("server").is_none());
}

/// An HTTP/2 client may split its cookie jar across several `Cookie`
/// fields. By the time a request reaches an HTTP/1.1 origin it must be a
/// single field, otherwise servers that read only one field (Apache/PHP)
/// silently lose the rest of the jar (issue #163).
#[tokio::test]
async fn test_upstream_request_filter_merges_cookie_fields() {
    let server = new_server();
    let (mut session, _client) =
        new_duplex_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    let mut upstream = RequestHeader::build("GET", b"/", None).unwrap();
    upstream
        .append_header("Cookie", "wordpress_test_cookie=WP%20Cookie%20check")
        .unwrap();
    upstream
        .append_header("Cookie", "wordpress_logged_in_x=abc; wp-settings-1=1")
        .unwrap();
    upstream
        .append_header("Cookie", "__pingwaf_clearance=signed-token")
        .unwrap();
    let mut ctx = Ctx::default();

    server
        .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
        .await
        .unwrap();

    let values: Vec<_> = upstream
        .headers
        .get_all("cookie")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(
        vec![
            "wordpress_test_cookie=WP%20Cookie%20check; \
                 wordpress_logged_in_x=abc; wp-settings-1=1; \
                 __pingwaf_clearance=signed-token"
        ],
        values
    );
}

/// The ingress pass normalizes before WAF/cache/log consumers run; the
/// upstream pass is a defensive repeat for headers added by plugins or
/// `proxy_add_headers`.
#[tokio::test]
async fn test_early_request_filter_merges_cookie_fields_before_plugins() {
    let server = new_server();
    let (mut session, _client) = new_duplex_session(
        "GET / HTTP/1.1\r\nHost: example.com\r\n\
             Cookie: app_id=12345\r\n\
             Cookie: session_id=98765; __pingwaf_clearance=tok\r\n\r\n",
    )
    .await;
    let mut ctx = Ctx::default();

    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();

    let values: Vec<_> = session
        .req_header()
        .headers
        .get_all("cookie")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(
        vec!["app_id=12345; session_id=98765; __pingwaf_clearance=tok"],
        values
    );
}

/// A custom `proxy_add_headers` rule that appends a Cookie field must
/// still leave exactly one Cookie field on the upstream request.
#[tokio::test]
async fn test_upstream_request_filter_merges_added_cookie_header() {
    let toml = TEST_TOML.replace(
        "proxy_add_headers = [\"name:value\"]",
        "proxy_add_headers = [\"Cookie:extra=1\"]",
    );
    let server = new_server_from(&toml, None);
    let (mut session, _client) =
        new_duplex_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    let mut upstream = RequestHeader::build("GET", b"/", None).unwrap();
    upstream.append_header("Cookie", "a=1").unwrap();
    upstream.append_header("Cookie", "b=2").unwrap();
    let mut ctx = Ctx::default();
    ctx.upstream.location_instance = server
        .location_provider
        .get("lo")
        .map(|location| location as Arc<dyn LocationInstance>);

    server
        .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
        .await
        .unwrap();

    let values: Vec<_> = upstream
        .headers
        .get_all("cookie")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(vec!["a=1; b=2; extra=1"], values);
}
