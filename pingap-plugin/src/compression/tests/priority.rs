use super::*;
use bytes::Bytes;
use pretty_assertions::assert_eq;
use std::io::Read;

fn plugin(extra: &str) -> Compression {
    Compression::new(
        &toml::from_str::<PluginConf>(&format!(
            "gzip_level = 6\nbr_level = 5\nzstd_level = 3\n{extra}"
        ))
        .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn negotiated_choice_precedes_the_first_token_on_hits_and_misses() {
    let plugin = plugin("");
    for (offer, expected) in [
        ("gzip, deflate, br, zstd", "zstd"),
        ("gzip\r\nAccept-Encoding: Zstd", "zstd"),
        ("br;q=1, zstd;q=0, gzip", "br"),
        ("br;q=0.1, zstd;q=0.6, gzip", "gzip"),
        ("zstd;q=0,*", "br"),
    ] {
        let response =
            compressed_response(&plugin, offer, "text/plain", &[("Age", "4")])
                .await;
        assert_eq!(response.headers[CONTENT_ENCODING], expected, "{offer}");
        assert_eq!(response.headers.get_all(VARY).iter().count(), 1);
    }
}

#[tokio::test]
async fn upstream_cache_variant_and_encoded_bytes_agree() {
    let plugin = plugin("mode = \"upstream\"");
    for (offer, expected) in [
        ("br,gzip,zstd", "zstd"),
        ("zstd;q=0,gzip,br", "br"),
        ("gzip", "gzip"),
    ] {
        let raw = format!(
            "GET / HTTP/1.1\r\nHost: fixture.test\r\nAccept-Encoding: {offer}\r\n\r\n"
        );
        let mut s = Session::new_h1(Box::new(
            Builder::new().read(raw.as_bytes()).build(),
        ));
        s.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        plugin
            .handle_request(PluginStep::EarlyRequest, &mut s, &mut ctx)
            .await
            .unwrap();
        assert_eq!(s.req_header().headers[ACCEPT_ENCODING], offer);
        let keys = ctx.cache.as_ref().unwrap().keys.as_ref().unwrap();
        assert_eq!(keys.as_slice(), &[expected.to_string()]);
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header(CONTENT_TYPE, "application/json")
            .unwrap();
        resp.insert_header(CONTENT_LENGTH, "26").unwrap();
        plugin
            .handle_upstream_response(&mut s, &mut ctx, &mut resp)
            .unwrap();
        assert_eq!(resp.headers[CONTENT_ENCODING], expected);
        assert_eq!(resp.headers[VARY], "Accept-Encoding");
        assert!(!resp.headers.contains_key(CONTENT_LENGTH));
        let mut all = Vec::new();
        for (part, end) in
            [(b"first".as_slice(), false), (b"last", false), (b"", true)]
        {
            let mut body = Some(Bytes::copy_from_slice(part));
            plugin
                .handle_upstream_response_body(&mut s, &mut ctx, &mut body, end)
                .unwrap();
            all.extend_from_slice(body.as_deref().unwrap_or_default());
        }
        let plain = match expected {
            "zstd" => zstd::stream::decode_all(all.as_slice()).unwrap(),
            "br" => {
                let mut out = Vec::new();
                brotli::Decompressor::new(all.as_slice(), 4096)
                    .read_to_end(&mut out)
                    .unwrap();
                out
            },
            _ => {
                let mut out = Vec::new();
                flate2::read::GzDecoder::new(all.as_slice())
                    .read_to_end(&mut out)
                    .unwrap();
                out
            },
        };
        assert_eq!(plain, b"firstlast".to_vec());
    }
}

#[tokio::test]
async fn upstream_compressor_respects_stream_and_no_transform_boundaries() {
    let plugin = plugin("mode = \"upstream\"");
    let mut session=Session::new_h1(Box::new(Builder::new()
        .read(b"GET / HTTP/1.1\r\nHost: fixture.test\r\nAccept-Encoding: zstd\r\n\r\n").build()));
    session.read_request().await.unwrap();
    for (code, name, value) in [
        (200, "content-type", "text/event-stream; charset=UTF-8"),
        (200, "cache-control", "private, no-transform"),
        (200, "content-encoding", "gzip"),
        (206, "content-range", "bytes 0-10/20"),
    ] {
        let mut resp = ResponseHeader::build(code, None).unwrap();
        resp.insert_header(CONTENT_TYPE, "application/json")
            .unwrap();
        resp.insert_header(name, value).unwrap();
        let mut ctx = Ctx::default();
        assert_eq!(
            ResponsePluginResult::Unchanged,
            plugin
                .handle_upstream_response(&mut session, &mut ctx, &mut resp)
                .unwrap()
        );
        assert!(ctx.get_modify_body_handler(PLUGIN_ID).is_none());
    }
}
