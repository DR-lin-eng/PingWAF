use super::*;
use crate::content_encoding::ContentEncoding;
use pingwaf_proto::control_plane as proto;

fn plan(observe: bool, include_success: bool) -> Ctx {
    let mut ctx = Ctx::default();
    ctx.features
        .get_or_insert_with(Default::default)
        .plugin_state
        .get_or_insert_with(Default::default)
        .insert(
            PLAN,
            Box::new(ResponsePlan {
                facts: Facts {
                    site_id: "test".into(),
                    request_id: "response-inspection".into(),
                    client_ip: "203.0.113.9".into(),
                    method: "GET".into(),
                    scheme: "https".into(),
                    protocol: "HTTP/2".into(),
                    host: "example.test".into(),
                    path: "/".into(),
                },
                scan: None,
                errors: Some(shield::Settings {
                    observe,
                    include_success,
                }),
            }),
        );
    ctx
}

fn response(status: u16, mime: &'static str) -> ResponseHeader {
    let mut h = ResponseHeader::build(status, None).unwrap();
    h.insert_header("content-type", mime).unwrap();
    h
}

#[tokio::test]
async fn eligible_errors_are_uncacheable_and_h2_never_adds_transfer_encoding() {
    let _guard = crate::waf::tests::lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let mut ctx = plan(false, false);
    let mut h = response(500, "text/html; charset=utf-8");
    h.insert_header("Content-Disposition", "inline").unwrap();
    h.insert_header("Cache-Control", "public, max-age=600")
        .unwrap();
    protect_cache(&ctx, &mut h).unwrap();
    assert_eq!(h.headers["cache-control"], "no-store");
    let mut early = response(103, "text/html");
    assert!(!prepare_headers(&mut ctx, &mut early, Version::HTTP_2).unwrap());
    assert!(prepare_headers(&mut ctx, &mut h, Version::HTTP_2).unwrap());
    assert!(!h.headers.contains_key("transfer-encoding"));
    let mut raw = Some(Bytes::from_static(b"hello"));
    filter_chunk(&mut ctx, &mut raw, true).unwrap();
    assert_eq!(raw.unwrap(), "hello");
}

#[test]
fn streaming_downloads_and_unselected_successes_are_never_staged() {
    for (status, mime, include) in [
        (404, "image/svg+xml", false),
        (200, "text/event-stream", true),
        (200, "application/grpc", true),
        (200, "text/html", false),
        (206, "text/plain", true),
        (304, "text/plain", true),
        (500, "application/octet-stream", true),
    ] {
        let mut ctx = plan(false, include);
        let mut h = response(status, mime);
        assert!(!prepare_headers(&mut ctx, &mut h, Version::HTTP_11).unwrap());
        assert!(!h.headers.contains_key("transfer-encoding"));
    }
    let mut h = response(500, "text/plain");
    h.insert_header("content-disposition", "Attachment; filename=download")
        .unwrap();
    assert!(
        !prepare_headers(&mut plan(false, true), &mut h, Version::HTTP_11)
            .unwrap()
    );
}

#[tokio::test]
async fn corrupted_and_multi_value_encodings_do_not_release_a_diagnostic() {
    let _guard = crate::waf::tests::lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    let mut h = response(500, "text/plain");
    h.insert_header("content-encoding", "gzip").unwrap();
    let mut ctx = plan(false, true);
    assert!(prepare_headers(&mut ctx, &mut h, Version::HTTP_11).unwrap());
    let mut b = Some(Bytes::from_static(
        b"bad gzip data - PHP Fatal error: details",
    ));
    filter_chunk(&mut ctx, &mut b, true).unwrap();
    let plain = ContentEncoding::Gzip.decompress(&b.unwrap(), 256).unwrap();
    assert_eq!(plain, b"The request could not be completed.");
    h.append_header("content-encoding", "br").unwrap();
    assert!(
        prepare_headers(&mut plan(false, false), &mut h, Version::HTTP_11)
            .is_err()
    );
    assert!(
        prepare_headers(&mut plan(true, false), &mut h, Version::HTTP_11)
            .is_ok()
    );
}

#[tokio::test]
async fn no_transform_sends_a_clean_body_byte_for_byte_and_rejects_a_match() {
    let _guard = crate::waf::tests::lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    for text in ["not available", "SQLSTATE[42000]: private"] {
        let mut ctx = plan(false, false);
        let mut h = response(500, "text/html");
        h.insert_header("cache-control", "private, no-transform")
            .unwrap();
        h.insert_header("content-length", text.len().to_string())
            .unwrap();
        protect_cache(&ctx, &mut h).unwrap();
        prepare_headers(&mut ctx, &mut h, Version::HTTP_11).unwrap();
        assert!(
            h.headers["cache-control"]
                .to_str()
                .unwrap()
                .contains("no-transform")
        );
        assert!(h.headers.contains_key("content-length"));
        let mut b = Some(Bytes::from_static(text.as_bytes()));
        let result = filter_chunk(&mut ctx, &mut b, true);
        if text == "not available" {
            assert!(result.is_ok());
            assert_eq!(b.unwrap(), text);
        } else {
            assert!(result.is_err());
            assert!(b.is_none());
        }
    }
}

#[tokio::test]
async fn chunk_overflow_discards_the_rest_only_for_error_responses() {
    let _guard = crate::waf::tests::lock_agent().await;
    PingWafAgent::set_agent_instance(None);
    for status in [200, 500] {
        let mut ctx = plan(false, true);
        let mut h = response(status, "text/plain");
        prepare_headers(&mut ctx, &mut h, Version::HTTP_11).unwrap();
        let mut prefix = Some(Bytes::from_static(b"first"));
        filter_chunk(&mut ctx, &mut prefix, false).unwrap();
        assert!(prefix.is_none());
        let mut big = Some(Bytes::from(vec![b'a'; 256 * 1024]));
        filter_chunk(&mut ctx, &mut big, false).unwrap();
        let mut last = Some(Bytes::from_static(b"trailing"));
        filter_chunk(&mut ctx, &mut last, true).unwrap();
        if status == 500 {
            assert_eq!(big.unwrap(), "The request could not be completed.");
            assert!(last.is_none());
        } else {
            let bytes = big.unwrap();
            assert!(bytes.starts_with(b"first"));
            assert_eq!(bytes.len(), 256 * 1024 + 5);
            assert_eq!(last.unwrap(), "trailing");
        }
    }
}

#[test]
fn directory_scan_exempts_only_configured_types_and_path_segments() {
    let mut policy = Policy {
        config: HttpDefense {
            directory: Some(proto::DirectoryScan {
                mode: "block".into(),
                ignore_static: true,
                exclude_prefixes: vec!["/public".into()],
                ..Default::default()
            }),
            ..Default::default()
        },
        observe: false,
    };
    for path in [
        "/abc.png",
        "/styles/site.CSS",
        "/public",
        "/public/a",
        "/public%2Fhello",
    ] {
        assert!(policy.scan_path("GET", path).is_none(), "{path}");
    }
    assert!(policy.scan_path("POST", "/a").is_none());
    assert!(policy.scan_path("HEAD", "/publicity").is_some());
    assert!(policy.scan_path("GET", "/public/../private").is_some());
    assert_eq!(
        policy.scan_path("GET", "/%61"),
        policy.scan_path("GET", "/a")
    );
    policy.config.directory.as_mut().unwrap().ignore_static = false;
    assert!(policy.scan_path("GET", "/abc.png").is_some());
}
