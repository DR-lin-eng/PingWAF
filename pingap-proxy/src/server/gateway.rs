//! Keep model API exchanges streaming regardless of MIME type or status.
//! Only change the copy sent upstream. The WAF sees the client's headers.

use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, SEC_WEBSOCKET_KEY, UPGRADE,
};
use pingap_core::Ctx;
use pingap_core::encoding::{
    Preferences, no_transform, transform_headers, vary_accept_encoding,
};
use pingora::http::{RequestHeader, ResponseHeader};

mod stream;
pub(super) use stream::encode_chunk;

/// Request identity coding when permitted. Some origins hold gzip output
/// until the next compression window. The proxy's fallback gzip decoder also
/// needs a complete body and must never be installed on these exchanges.
pub(super) fn prepare_request(
    request: &mut RequestHeader,
) -> pingora::Result<()> {
    if !request.headers.contains_key(UPGRADE)
        && !request.headers.contains_key(SEC_WEBSOCKET_KEY)
        && Preferences::from_headers(&request.headers).allows_identity()
    {
        request.insert_header(ACCEPT_ENCODING, "identity")?;
    }
    Ok(())
}

/// An upstream may already be compressed. Preserve that representation,
/// partial responses and upgrades. The encoder is independent of the
/// ordinary site compressor, which can hold small events until EOF.
pub(super) fn prepare_response(
    ctx: &mut Ctx,
    version: http::Version,
    response: &mut ResponseHeader,
) -> pingora::Result<()> {
    use http::header::{
        CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    };
    if response.status.is_informational() {
        return Ok(());
    }

    let eligible = !matches!(response.status.as_u16(), 204..=206 | 304)
        && !response.headers.contains_key(CONTENT_ENCODING)
        && !response.headers.contains_key(CONTENT_RANGE)
        && !response
            .headers
            .get(CONTENT_LENGTH)
            .is_some_and(|v| v == "0")
        && !no_transform(&response.headers)
        && response
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|mime| {
                let mime = mime.trim().to_ascii_lowercase();
                mime.starts_with("text/")
                    || mime.ends_with("+json")
                    || matches!(
                        mime.as_str(),
                        "application/json"
                            | "application/json-seq"
                            | "application/x-ndjson"
                            | "application/ndjson"
                            | "application/jsonl"
                    )
            });
    if eligible && ctx.state.llm_zstd {
        stream::install(ctx)?;
        transform_headers(response, version)?;
        response.insert_header(CONTENT_ENCODING, "zstd")?;
    } else if eligible {
        vary_accept_encoding(response)?;
    }
    // Set no-transform after evaluating the origin's actual directives.
    response.insert_header(CACHE_CONTROL, "no-store, no-transform")?;
    response.insert_header("x-accel-buffering", "no")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respect_explicit_encoding_restrictions_and_upgrades() {
        for (input, expected) in [
            ("gzip, br", "identity"),
            ("gzip, *;q=0", "gzip, *;q=0"),
            ("gzip, identity;q=0.0", "gzip, identity;q=0.0"),
            ("identity;q=0.1, *;q=0", "identity"),
        ] {
            let mut req =
                RequestHeader::build("POST", b"/v1/responses", None).unwrap();
            req.insert_header(ACCEPT_ENCODING, input).unwrap();
            prepare_request(&mut req).unwrap();
            assert_eq!(req.headers[ACCEPT_ENCODING], expected);
        }
        let mut req =
            RequestHeader::build("GET", b"/v1/realtime", None).unwrap();
        req.insert_header(UPGRADE, "websocket").unwrap();
        prepare_request(&mut req).unwrap();
        assert!(!req.headers.contains_key(ACCEPT_ENCODING));
        let mut response = ResponseHeader::build(101, None).unwrap();
        prepare_response(
            &mut Ctx::default(),
            http::Version::HTTP_11,
            &mut response,
        )
        .unwrap();
        assert!(!response.headers.contains_key("x-accel-buffering"));
    }

    #[test]
    fn no_buffering_is_enforced_even_for_untyped_errors() {
        let mut response = ResponseHeader::build(500, None).unwrap();
        response.insert_header("x-accel-buffering", "yes").unwrap();
        response.insert_header(CACHE_CONTROL, "public").unwrap();
        prepare_response(
            &mut Ctx::default(),
            http::Version::HTTP_11,
            &mut response,
        )
        .unwrap();
        assert_eq!(response.headers["x-accel-buffering"], "no");
        assert_eq!(response.headers[CACHE_CONTROL], "no-store, no-transform");
    }
}
