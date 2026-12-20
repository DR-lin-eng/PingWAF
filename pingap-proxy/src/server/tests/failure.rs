use super::*;
use pretty_assertions::assert_eq;

#[test]
fn test_classify_proxy_error() {
    use pingora::ErrorType::*;
    let down = pingora::Error::new_down;
    let up = pingora::Error::new_up;
    assert_eq!(
        (404, false),
        classify_proxy_error(&new_internal_error(404, "no route"))
    );
    assert_eq!((502, false), classify_proxy_error(&up(ConnectRefused)));
    // An upstream that went away mid-transfer is still ours to report.
    assert_eq!((502, false), classify_proxy_error(&up(ReadError)));
    assert_eq!((499, true), classify_proxy_error(&down(ConnectionClosed)));
    assert_eq!((499, true), classify_proxy_error(&down(ReadError)));
    assert_eq!((499, true), classify_proxy_error(&down(WriteError)));
    assert_eq!((499, true), classify_proxy_error(&down(WriteTimedout)));
    assert_eq!((408, false), classify_proxy_error(&down(ReadTimedout)));
    assert_eq!((400, false), classify_proxy_error(&down(InvalidHTTPHeader)));
    assert_eq!((500, false), classify_proxy_error(&down(UnknownError)));
    assert_eq!(
        (500, false),
        classify_proxy_error(&pingora::Error::new_in(InternalError))
    );
}

#[test]
fn test_error_response_header() {
    // Prebuilt or generated, the header is the same one.
    for code in [404, 418] {
        let prebuilt = error_response_header(code);
        let generated = error_resp::gen_error_response(code);
        assert_eq!(generated.status, prebuilt.status);
        assert_eq!(generated.headers, prebuilt.headers);
    }
}

/// The connection is dead or stuck: nothing is written (the mock has no
/// write expectation and panics on one), and the access log gets a 499.
#[tokio::test]
async fn test_dead_client_gets_no_error_page() {
    use pingora::ErrorType::*;
    let server = new_server();
    for error_type in [ConnectionClosed, ReadError, WriteError, WriteTimedout] {
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = server
            .fail_to_proxy(
                &mut session,
                &pingora::Error::new_down(error_type),
                &mut ctx,
            )
            .await;
        assert_eq!(499, result.error_code);
        assert_eq!(false, result.can_reuse_downstream);
        assert_eq!(Some(StatusCode::from_u16(499).unwrap()), ctx.state.status);
        assert_eq!(true, session.response_written().is_none());
    }
}

/// A downstream read timeout is the client's slowness: 408, with the
/// page from the template.
#[tokio::test]
async fn test_read_timeout_gets_408_page() {
    let server = new_server();
    let (mut session, client) = new_duplex_session(
        "GET /vicanso/pingap HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    let mut ctx = Ctx::default();
    let result = server
        .fail_to_proxy(
            &mut session,
            &pingora::Error::new_down(pingora::ErrorType::ReadTimedout),
            &mut ctx,
        )
        .await;
    assert_eq!(408, result.error_code);
    assert_eq!(Some(StatusCode::REQUEST_TIMEOUT), ctx.state.status);
    drop(session);
    let response = read_response(client).await;
    assert_eq!(
        true,
        response.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "{response}"
    );
    assert_eq!(
        true,
        response.contains("X-Pingap-EType: ReadTimedout\r\n"),
        "{response}"
    );
    assert_eq!(
        true,
        response.contains("Content-Type: text/html; charset=utf-8\r\n"),
        "{response}"
    );
}

/// Once a final header is out the rest of the response is not ours to
/// replace: the status stays what the client saw, and no page is
/// appended to the body.
#[tokio::test]
async fn test_no_error_page_after_response_started() {
    let server = new_server();
    let (mut session, client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    let mut ctx = Ctx::default();
    let mut header = ResponseHeader::build(200, None).unwrap();
    header.insert_header("Content-Length", "100").unwrap();
    session
        .as_mut()
        .write_response_header(Box::new(header))
        .await
        .unwrap();
    ctx.state.status = Some(StatusCode::OK);
    let result = server
        .fail_to_proxy(
            &mut session,
            &pingora::Error::new_up(pingora::ErrorType::ReadError),
            &mut ctx,
        )
        .await;
    assert_eq!(502, result.error_code);
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    drop(session);
    let response = read_response(client).await;
    assert_eq!(
        true,
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "{response}"
    );
    assert_eq!(false, response.contains("ReadError"), "{response}");
}

#[test]
fn public_etype_whitelists_builtin_and_collapses_custom() {
    use pingora::ErrorType;
    // Built-in types are echoed verbatim.
    assert_eq!(public_etype(&ErrorType::ConnectError), "ConnectError");
    assert_eq!(public_etype(&ErrorType::ReadTimedout), "ReadTimedout");
    assert_eq!(public_etype(&ErrorType::HTTPStatus(502)), "HTTPStatus");
    // Custom types return arbitrary strings through as_str() — they
    // must not leak into the client-facing header.
    assert_eq!(
        public_etype(&ErrorType::new("InternalPluginName")),
        "internal"
    );
    assert_eq!(
        public_etype(&ErrorType::new_code("SecretUpstream", 599)),
        "internal"
    );
}

#[test]
fn public_error_message_never_echoes_internal_chain() {
    // The internal error chain can carry upstream addresses and cause
    // details; the public message must be a fixed, safe string.
    let sensitive = "upstream 10.0.0.7:8080 connect refused (cause: dns)";
    // Simulate what the render path sees: the mapping output derived
    // from the error type — never the error chain itself.
    let msg = public_error_message("ConnectError");
    assert!(!msg.contains("10.0.0.7"), "{msg}");
    assert!(!msg.contains(sensitive), "{msg}");
    assert_eq!(msg, "Upstream Unavailable");

    // Mapping coverage.
    assert_eq!(public_error_message("ConnectTimedout"), "Upstream Timeout");
    assert_eq!(
        public_error_message("ReadError"),
        "Upstream Connection Error"
    );
    assert_eq!(
        public_error_message("H2StreamError"),
        "Upstream Protocol Error"
    );
    // Unknown types fall back to the generic message.
    assert_eq!(
        public_error_message("SomethingNew"),
        "Internal Server Error"
    );
}
