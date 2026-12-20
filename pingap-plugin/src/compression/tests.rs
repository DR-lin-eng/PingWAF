use super::*;
use http::header::{CACHE_CONTROL, VARY};
use pingap_config::PluginConf;
use pingap_core::{Ctx, PluginStep, RequestPluginResult};
use pingora::modules::http::HttpModules;
use pingora::modules::http::compression::{
    ResponseCompression, ResponseCompressionBuilder,
};
use pingora::proxy::Session;
use pretty_assertions::assert_eq;
use tokio_test::io::Builder;

#[test]
fn test_compression_params() {
    let params = Compression::try_from(
        &toml::from_str::<PluginConf>(
            r###"
step = "early_request"
gzip_level = 9
br_level = 8
zstd_level = 6
"###,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!("early_request", params.plugin_step.to_string());
    assert_eq!(9, params.gzip_level);
    assert_eq!(8, params.br_level);
    assert_eq!(6, params.zstd_level);
}

#[tokio::test]
async fn downstream_compression_negotiates_and_preserves_origin_responses() {
    use std::io::Read;

    let config = toml::from_str::<PluginConf>("gzip_level = 6").unwrap();
    let plugin = Compression::new(&config).unwrap();
    let body = bytes::Bytes::from_static(b"Example response from the origin. ");
    let mut modules = HttpModules::new();
    modules.add_module(ResponseCompressionBuilder::enable(0));

    for (accept_encoding, status, origin_encoding, cache_control, expected) in [
        ("gzip", 200, None, None, Some("gzip")),
        ("identity", 200, None, None, None),
        ("gzip;q=0", 200, None, None, None),
        ("gzip", 200, Some("br"), None, Some("br")),
        ("gzip", 206, None, None, None),
        ("gzip", 200, None, Some("public, no-transform"), None),
    ] {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: {accept_encoding}\r\n\r\n"
        );
        let io = Builder::new().read(request.as_bytes()).build();
        let mut session = Session::new_h1_with_modules(Box::new(io), &modules);
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();

        let request = session.req_header().clone();
        session
            .downstream_modules_ctx
            .get_mut::<ResponseCompression>()
            .unwrap()
            .request_filter(&request);

        let mut response = ResponseHeader::build(status, None).unwrap();
        response.insert_header(CONTENT_TYPE, "text/plain").unwrap();
        response
            .insert_header(CONTENT_LENGTH, body.len().to_string())
            .unwrap();
        if let Some(value) = origin_encoding {
            response.insert_header(CONTENT_ENCODING, value).unwrap();
        }
        if let Some(value) = cache_control {
            response.insert_header(CACHE_CONTROL, value).unwrap();
        }
        plugin
            .handle_response(&mut session, &mut ctx, &mut response)
            .await
            .unwrap();
        let compression = session
            .downstream_modules_ctx
            .get_mut::<ResponseCompression>()
            .unwrap();
        compression.response_header_filter(&mut response, false);

        let encoding = response
            .headers
            .get(CONTENT_ENCODING)
            .map(|value| value.to_str().unwrap());
        assert_eq!(
            expected, encoding,
            "Accept-Encoding: {accept_encoding}, status: {status}"
        );
        if status == 200 && origin_encoding.is_none() && cache_control.is_none()
        {
            assert_eq!(response.headers.get(VARY).unwrap(), "Accept-Encoding");
        }
        if encoding == Some("gzip") {
            let compressed =
                compression.response_body_filter(Some(&body), true).unwrap();
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(compressed.as_ref())
                .read_to_end(&mut decoded)
                .unwrap();
            assert_eq!(body.as_ref(), decoded.as_slice());
        } else {
            assert!(compression.get_info().is_none());
        }
    }
}

/// Runs the plugin and Pingora's downstream module for one response.
///
/// `extra` lets a case carry the headers a cache hit is delivered with
/// (`Age`, `X-Cache`, the stored `Cache-Control`): the proxy calls the same
/// response filter on a hit, so this is the boundary the site switch relies
/// on.
async fn compressed_response(
    plugin: &Compression,
    accept_encoding: &str,
    content_type: &str,
    extra: &[(&'static str, &'static str)],
) -> ResponseHeader {
    let mut modules = HttpModules::new();
    modules.add_module(ResponseCompressionBuilder::enable(0));
    let request = format!(
        "GET / HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: {accept_encoding}\r\n\r\n"
    );
    let io = Builder::new().read(request.as_bytes()).build();
    let mut session = Session::new_h1_with_modules(Box::new(io), &modules);
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    plugin
        .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
        .await
        .unwrap();
    let request = session.req_header().clone();
    session
        .downstream_modules_ctx
        .get_mut::<ResponseCompression>()
        .unwrap()
        .request_filter(&request);

    let mut response = ResponseHeader::build(200, None).unwrap();
    response.insert_header(CONTENT_TYPE, content_type).unwrap();
    response.insert_header(CONTENT_LENGTH, "64").unwrap();
    for (name, value) in extra {
        response.insert_header(*name, *value).unwrap();
    }
    plugin
        .handle_response(&mut session, &mut ctx, &mut response)
        .await
        .unwrap();
    session
        .downstream_modules_ctx
        .get_mut::<ResponseCompression>()
        .unwrap()
        .response_header_filter(&mut response, false);
    response
}

/// A cached response is delivered through the same response filter as a
/// miss: the switch must still compress it and advertise the variance.
#[tokio::test]
async fn cached_responses_are_still_compressed() {
    let config = toml::from_str::<PluginConf>("gzip_level = 6").unwrap();
    let plugin = Compression::new(&config).unwrap();
    let response = compressed_response(
        &plugin,
        "gzip",
        "text/html",
        &[
            ("age", "12"),
            ("x-cache", "HIT"),
            ("cache-control", "public, max-age=60"),
        ],
    )
    .await;
    assert_eq!(
        Some("gzip"),
        response
            .headers
            .get(CONTENT_ENCODING)
            .map(|value| value.to_str().unwrap())
    );
    assert_eq!(
        Some("Accept-Encoding"),
        response
            .headers
            .get(VARY)
            .map(|value| value.to_str().unwrap())
    );
}

/// A compressor buffers an event stream until its window fills, so the
/// plugin must leave `text/event-stream` identity-encoded.
#[tokio::test]
async fn event_streams_are_left_uncompressed() {
    let config = toml::from_str::<PluginConf>("gzip_level = 6").unwrap();
    let plugin = Compression::new(&config).unwrap();
    let response = compressed_response(
        &plugin,
        "gzip",
        "text/event-stream",
        &[("cache-control", "no-cache")],
    )
    .await;
    assert!(!response.headers.contains_key(CONTENT_ENCODING));
    assert!(!response.headers.contains_key(VARY));
}

#[tokio::test]
async fn test_compression() {
    let compression = Compression::new(
        &toml::from_str::<PluginConf>(
            r###"
step = "early_request"
gzip_level = 9
br_level = 8
zstd_level = 7
"###,
        )
        .unwrap(),
    )
    .unwrap();

    // gzip
    let headers = ["Accept-Encoding: gzip"].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut modules = HttpModules::new();
    modules.add_module(ResponseCompressionBuilder::enable(0));
    let mut session = Session::new_h1_with_modules(Box::new(mock_io), &modules);
    session.read_request().await.unwrap();
    let result = compression
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert_eq!(true, result == RequestPluginResult::Continue);
    assert_eq!(
        true,
        session
            .downstream_modules_ctx
            .get::<ResponseCompression>()
            .unwrap()
            .is_enabled()
    );

    // brotli
    let headers = ["Accept-Encoding: br"].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut modules = HttpModules::new();
    modules.add_module(ResponseCompressionBuilder::enable(0));
    let mut session = Session::new_h1_with_modules(Box::new(mock_io), &modules);
    session.read_request().await.unwrap();
    let result = compression
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert_eq!(true, result == RequestPluginResult::Continue);
    assert_eq!(
        true,
        session
            .downstream_modules_ctx
            .get::<ResponseCompression>()
            .unwrap()
            .is_enabled()
    );

    // zstd
    let headers = ["Accept-Encoding: zstd"].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut modules = HttpModules::new();
    modules.add_module(ResponseCompressionBuilder::enable(0));
    let mut session = Session::new_h1_with_modules(Box::new(mock_io), &modules);
    session.read_request().await.unwrap();
    let result = compression
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert_eq!(true, result == RequestPluginResult::Continue);
    assert_eq!(
        true,
        session
            .downstream_modules_ctx
            .get::<ResponseCompression>()
            .unwrap()
            .is_enabled()
    );

    // not support compression
    let headers = ["Accept-Encoding: none"].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut modules = HttpModules::new();
    modules.add_module(ResponseCompressionBuilder::enable(0));
    let mut session = Session::new_h1_with_modules(Box::new(mock_io), &modules);
    session.read_request().await.unwrap();
    let result = compression
        .handle_request(
            PluginStep::EarlyRequest,
            &mut session,
            &mut Ctx::default(),
        )
        .await
        .unwrap();
    assert_eq!(true, result == RequestPluginResult::Skipped);
    assert_eq!(
        false,
        session
            .downstream_modules_ctx
            .get::<ResponseCompression>()
            .unwrap()
            .is_enabled()
    );
}

/// Regression: the accept-encoding check used to be a substring test, so a
/// value that merely contains an algorithm name enabled it.
#[tokio::test]
async fn test_compression_matches_encoding_tokens() {
    let compression = Compression::new(
        &toml::from_str::<PluginConf>(
            r###"
gzip_level = 9
br_level = 8
zstd_level = 7
"###,
        )
        .unwrap(),
    )
    .unwrap();

    async fn levels(
        compression: &Compression,
        accept_encoding: &str,
    ) -> (u32, u32, u32) {
        let input_header = format!(
            "GET / HTTP/1.1\r\nAccept-Encoding: {accept_encoding}\r\n\r\n"
        );
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        match compression.choose(&session) {
            Some((Coding::Zstd, level)) => (level, 0, 0),
            Some((Coding::Brotli, level)) => (0, level, 0),
            Some((Coding::Gzip, level)) => (0, 0, level),
            None => (0, 0, 0),
        }
    }

    let c = &compression;
    assert_eq!((0, 0, 9), levels(c, "gzip").await);
    assert_eq!((7, 0, 0), levels(c, "zstd, br, gzip").await);
    assert_eq!((7, 0, 0), levels(c, "gzip, br, zstd").await);
    assert_eq!((0, 8, 0), levels(c, "gzip, br, zstd;q=0").await);
    assert_eq!((0, 0, 9), levels(c, "zstd;q=0.4, gzip").await);
    // `x-gzip` is a different token and must not enable gzip.
    assert_eq!((0, 0, 0), levels(c, "x-gzip").await);
    assert_eq!((0, 0, 0), levels(c, "gzipx").await);
    // An explicit q=0 means the client does not accept it.
    assert_eq!((0, 0, 0), levels(c, "gzip;q=0").await);
    assert_eq!((0, 8, 0), levels(c, "gzip;q=0, br").await);
    // A weight other than zero is still acceptable.
    assert_eq!((0, 0, 9), levels(c, "gzip;q=0.5").await);
}

mod priority;
