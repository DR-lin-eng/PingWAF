use super::super::encoding::*;
use super::*;
use pretty_assertions::assert_eq;

/// Builds a request header with `headers` installed.
fn request_header_with(
    method: &str,
    headers: &[(&'static str, &'static str)],
) -> RequestHeader {
    let mut header = req_header_for(method, "/");
    for (name, value) in headers {
        header.insert_header(*name, *value).expect("valid header");
    }
    header
}

/// Injecting is the whole point of the feature, and every skipped case is
/// one where a compressed body would be wrong or unusable.
#[test]
fn accept_encoding_is_injected_only_when_the_client_named_none() {
    let inject = |method: &str, headers: &[(&'static str, &'static str)]| {
        let header = request_header_with(method, headers);
        should_inject_accept_encoding(&header.method, &header.headers)
    };

    // No header at all, or an empty one: the client asked for nothing.
    assert!(inject("GET", &[]));
    assert!(inject("POST", &[("accept-encoding", "")]));
    assert!(inject("GET", &[("accept-encoding", "  ")]));
    // A client that named any encoding is taken at its word.
    assert!(!inject("GET", &[("accept-encoding", "gzip")]));
    assert!(!inject("GET", &[("accept-encoding", "identity")]));
    assert!(!inject("GET", &[("accept-encoding", "br, gzip")]));
    // No body to encode, no body to decode it for.
    assert!(!inject("HEAD", &[]));
    assert!(!inject("CONNECT", &[]));
    // A byte range of a gzip stream is useless to a client that cannot
    // decode it, and a tunnel has no body encoding.
    assert!(!inject("GET", &[("range", "bytes=0-99")]));
    assert!(!inject("GET", &[("upgrade", "websocket")]));
    assert!(!inject("GET", &[("sec-websocket-key", "dGhlIHNhbXBsZQ==")]));
}

/// `q=0` excludes the token, the rest of the weights accept it.
#[test]
fn gzip_is_read_out_of_the_client_accept_encoding() {
    let accepts = |raw: &str| {
        accepts_gzip(Some(
            &http::HeaderValue::from_str(raw).expect("valid header value"),
        ))
    };
    assert!(accepts("gzip"));
    assert!(accepts("GZIP"));
    assert!(accepts("x-gzip"));
    assert!(accepts("br, gzip"));
    assert!(accepts("gzip;q=0.5"));
    assert!(!accepts("gzip;q=0"));
    assert!(!accepts("gzip; q=0.0"));
    assert!(!accepts("br"));
    assert!(!accepts("*"));
    assert!(!accepts(""));
    assert!(!accepts_gzip(None));
}

/// The config value decides whether anything is injected at all.
#[test]
fn upstream_accept_encoding_config_is_parsed_conservatively() {
    // Unset is the documented default.
    assert_eq!(
        Some("zstd, gzip;q=0.8"),
        parse_upstream_accept_encoding(None)
    );
    assert_eq!(Some("zstd"), parse_upstream_accept_encoding(Some("ZSTD")));
    assert_eq!(Some("gzip"), parse_upstream_accept_encoding(Some("gzip")));
    assert_eq!(Some("gzip"), parse_upstream_accept_encoding(Some("GZIP")));
    // The empty string is the off switch.
    assert_eq!(None, parse_upstream_accept_encoding(Some("")));
    // A value that never went through the config validation still cannot
    // make the proxy inject an encoding it cannot undo.
    assert_eq!(None, parse_upstream_accept_encoding(Some("br")));
    assert_eq!(None, parse_upstream_accept_encoding(Some("gzip, br")));
}

#[test]
fn only_proxy_negotiated_origin_codings_are_decoded() {
    let server = new_server();
    for coding in ["zstd", "ZSTD", "gzip", "x-gzip"] {
        for (injected, supported, expect_decode) in [
            (false, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            let mut header = ResponseHeader::build(200, None).unwrap();
            header.insert_header(CONTENT_ENCODING, coding).unwrap();
            let mut ctx = Ctx {
                upstream_accept_encoding_injected: injected,
                client_accepts_gzip: supported,
                client_accepts_zstd: supported,
                ..Ctx::new()
            };
            server
                .prepare_origin_encoding(
                    &mut ctx,
                    &mut header,
                    http::Version::HTTP_2,
                )
                .unwrap();
            assert_eq!(
                expect_decode,
                ctx.upstream_gzip_decoded || ctx.upstream_zstd_decoded
            );
            assert_eq!(
                !expect_decode,
                header.headers.contains_key(CONTENT_ENCODING)
            );
            assert!(!header.headers.contains_key(TRANSFER_ENCODING));
            assert_eq!(header.headers[VARY], "Accept-Encoding");
        }
    }
    for (code, encoding) in [
        (204, "gzip"),
        (304, "zstd"),
        (101, "zstd"),
        (206, "zstd"),
        (200, "gzip, br"),
        (200, "br"),
    ] {
        let mut h = ResponseHeader::build(code, None).unwrap();
        h.insert_header(CONTENT_ENCODING, encoding).unwrap();
        let mut ctx = Ctx {
            upstream_accept_encoding_injected: true,
            ..Ctx::new()
        };
        let result = server.prepare_origin_encoding(
            &mut ctx,
            &mut h,
            http::Version::HTTP_11,
        );
        assert_eq!(result.is_err(), matches!(code, 206 | 200));
        assert!(!ctx.upstream_gzip_decoded && !ctx.upstream_zstd_decoded);
    }
    for name in ["zstd", "gzip"] {
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header(CONTENT_ENCODING, name).unwrap();
        h.insert_header(CONTENT_LENGTH, (MAX_DECODE_BYTES + 1).to_string())
            .unwrap();
        let mut ctx = Ctx {
            upstream_accept_encoding_injected: true,
            ..Ctx::new()
        };
        assert!(
            server
                .prepare_origin_encoding(
                    &mut ctx,
                    &mut h,
                    http::Version::HTTP_11
                )
                .is_err()
        );
        assert!(h.headers.contains_key(CONTENT_ENCODING));
    }
}

/// After the rewrite the headers describe the plaintext: no encoding, no
/// stale length or digest, a weak validator, `chunked` and a `Vary` that
/// tells caches which body they stored.
#[test]
fn decode_headers_describe_the_plaintext() {
    let mut header = ResponseHeader::build(200, None).expect("builds");
    header.insert_header("Content-Encoding", "gzip").unwrap();
    header.insert_header("Content-Length", "123").unwrap();
    header.insert_header("ETag", "\"abc123\"").unwrap();
    header.insert_header("Content-MD5", "ZGVhZGJlZg==").unwrap();
    header.insert_header("Digest", "sha-256=x").unwrap();
    header.insert_header("Vary", "User-Agent").unwrap();
    decode_headers(&mut header, http::Version::HTTP_11).unwrap();

    assert!(header.headers.get(CONTENT_ENCODING).is_none());
    assert!(header.headers.get(CONTENT_LENGTH).is_none());
    assert!(header.headers.get("Content-MD5").is_none());
    assert!(header.headers.get("Digest").is_none());
    assert_eq!(
        header
            .headers
            .get(ETAG)
            .and_then(|value| value.to_str().ok()),
        Some("W/\"abc123\""),
        "the entity tag is weakened"
    );
    assert_eq!(
        header
            .headers
            .get(TRANSFER_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("chunked")
    );
    assert_eq!(
        header
            .headers
            .get_all(VARY)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["User-Agent", "Accept-Encoding"],
        "the origin's Vary is kept and extended"
    );

    // An already weak tag is left alone, and an existing
    // `Accept-Encoding` in `Vary` is not duplicated.
    let mut header = ResponseHeader::build(200, None).expect("builds");
    header.insert_header("ETag", "W/\"abc\"").unwrap();
    header.insert_header("Vary", "Accept-Encoding").unwrap();
    decode_headers(&mut header, http::Version::HTTP_11).unwrap();
    assert_eq!(
        header
            .headers
            .get(ETAG)
            .and_then(|value| value.to_str().ok()),
        Some("W/\"abc\"")
    );
    assert_eq!(
        header
            .headers
            .get(VARY)
            .and_then(|value| value.to_str().ok()),
        Some("Accept-Encoding")
    );

    // A response without `Vary` gains one.
    let mut header = ResponseHeader::build(200, None).expect("builds");
    decode_headers(&mut header, http::Version::HTTP_11).unwrap();
    assert_eq!(
        header
            .headers
            .get(VARY)
            .and_then(|value| value.to_str().ok()),
        Some("Accept-Encoding")
    );
}

/// The header rewrite and the body handler are installed together, and
/// only for the response that needs them.
#[test]
fn fallback_decoder_is_registered_for_a_client_that_cannot_decode() {
    let server = new_server();
    let mut header = ResponseHeader::build(200, None).expect("builds");
    header.insert_header("Content-Encoding", "gzip").unwrap();

    let mut ctx = Ctx {
        upstream_accept_encoding_injected: true,
        ..Ctx::new()
    };
    server
        .prepare_origin_encoding(&mut ctx, &mut header, http::Version::HTTP_11)
        .unwrap();
    assert!(ctx.upstream_gzip_decoded);
    assert!(
        ctx.get_modify_body_handler(GZIP_DECODE_HANDLER).is_some(),
        "the body handler has to be registered, the headers alone are not \
             enough"
    );
    assert!(header.headers.get(CONTENT_ENCODING).is_none());

    // A client that can decode gzip gets the origin bytes untouched and no
    // handler at all.
    let mut header = ResponseHeader::build(200, None).expect("builds");
    header.insert_header("Content-Encoding", "gzip").unwrap();
    header.insert_header("Content-Length", "42").unwrap();
    let mut ctx = Ctx {
        upstream_accept_encoding_injected: true,
        client_accepts_gzip: true,
        ..Ctx::new()
    };
    server
        .prepare_origin_encoding(&mut ctx, &mut header, http::Version::HTTP_11)
        .unwrap();
    assert!(!ctx.upstream_gzip_decoded);
    assert!(ctx.get_modify_body_handler(GZIP_DECODE_HANDLER).is_none());
    assert_eq!(
        header
            .headers
            .get(CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip"),
        "a decodable client keeps the zero-decompression path"
    );
}

/// Compresses `data` with gzip, what an origin would send.
fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    );
    encoder.write_all(data).expect("the fixture compresses");
    encoder.finish().expect("the fixture compresses")
}

/// A `Session` the body handler ignores; the trait only takes one for
/// plugins that read the request.
fn body_session() -> Session {
    Session::new_h1(Box::new(Builder::new().build()))
}

/// Runs the handler over `chunks`, the last one at end of stream, and
/// returns what reached the client. A handler `Err` aborts the run, which
/// is what pingora does to the live response.
fn decode_body(
    decoder: &mut GzipBodyDecoder,
    chunks: &[(bytes::Bytes, bool)],
) -> Vec<bytes::Bytes> {
    let session = body_session();
    let mut emitted = Vec::new();
    for (chunk, end_of_stream) in chunks {
        let mut body = Some(chunk.clone());
        decoder
            .handle(&session, &mut body, *end_of_stream)
            .expect("the body is handled");
        if let Some(data) = body {
            emitted.push(data);
        }
    }
    emitted
}

/// The origin's gzip body reaches the client as the plaintext it wraps,
/// whether it arrives in one piece or in several.
#[test]
fn gzip_body_is_decoded_into_plaintext() {
    let raw = gzip(b"pingwaf gzip fallback");
    let mut decoder = GzipBodyDecoder::new();
    let emitted = decode_body(
        &mut decoder,
        &[(bytes::Bytes::copy_from_slice(&raw), true)],
    );
    assert_eq!(
        vec![bytes::Bytes::from_static(b"pingwaf gzip fallback")],
        emitted
    );

    // Chunked: nothing is emitted before the stream ends, and the decoded
    // plaintext still arrives whole.
    let raw = gzip(&vec![b'a'; 300 * 1024]);
    let mut decoder = GzipBodyDecoder::new();
    let chunks: Vec<(bytes::Bytes, bool)> = raw
        .chunks(64 * 1024)
        .enumerate()
        .map(|(index, chunk)| {
            let end = index + 1 == raw.chunks(64 * 1024).count();
            (bytes::Bytes::copy_from_slice(chunk), end)
        })
        .collect();
    let emitted = decode_body(&mut decoder, &chunks);
    assert_eq!(1, emitted.len(), "one body goes out at the end");
    assert_eq!(300 * 1024, emitted[0].len());
    assert!(emitted[0].iter().all(|byte| *byte == b'a'));
}

/// A body that claims gzip but does not decode terminates the response:
/// the compressed bytes never go out as a body the headers describe as
/// plaintext.
#[test]
fn gzip_decode_failure_terminates_the_response() {
    let raw = vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0xff];
    let mut decoder = GzipBodyDecoder::new();
    let session = body_session();
    let mut body = Some(bytes::Bytes::copy_from_slice(&raw));
    let result = decoder.handle(&session, &mut body, true);
    assert!(result.is_err(), "the failure must abort, not emit");
    assert!(body.is_none(), "the corrupted bytes are dropped, not sent");
}

/// A gzip body that would expand past the cap terminates the response
/// instead of forwarding the compressed bytes: the cap is what stops a
/// few kilobytes of gzip from becoming a memory lever.
#[test]
fn gzip_body_over_the_decode_cap_terminates_the_response() {
    let raw = gzip(&vec![0u8; MAX_DECODE_BYTES + 1024]);
    assert!(
        raw.len() < MAX_DECODE_BYTES,
        "the fixture must fit the buffer cap to isolate the decoded one"
    );
    let mut decoder = GzipBodyDecoder::new();
    let session = body_session();
    let mut body = Some(bytes::Bytes::copy_from_slice(&raw));
    let result = decoder.handle(&session, &mut body, true);
    assert!(result.is_err(), "the cap must abort, not emit");
    assert!(body.is_none(), "the compressed bytes are dropped");
}

/// A chunked body with no `Content-Length` to check up front terminates
/// the response the moment its buffered bytes cross the cap: half a
/// compressed stream is never pushed onto the wire.
#[test]
fn chunked_gzip_body_terminates_at_the_cap() {
    let mut decoder = GzipBodyDecoder::new();
    let session = body_session();
    let chunk = bytes::Bytes::from(vec![b'z'; 5 * 1024 * 1024]);

    // First chunk fits, nothing is emitted while streaming.
    let mut body = Some(chunk.clone());
    assert!(decoder.handle(&session, &mut body, false).is_ok());
    assert!(body.is_none(), "buffered, not emitted");

    // The second chunk crosses the cap: the response aborts.
    let mut body = Some(chunk);
    let result = decoder.handle(&session, &mut body, false);
    assert!(result.is_err(), "the cap must abort, not emit");
    assert!(body.is_none(), "the buffered bytes are dropped");
}
