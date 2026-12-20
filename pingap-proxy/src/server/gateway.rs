//! Keep model API exchanges streaming regardless of MIME type or status.
//! Only change the copy sent upstream. The WAF sees the client's headers.

use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, SEC_WEBSOCKET_KEY, UPGRADE,
};
use pingora::http::{RequestHeader, ResponseHeader};

/// Request identity coding when permitted. Some origins hold gzip output
/// until the next compression window. The proxy's fallback gzip decoder also
/// needs a complete body and must never be installed on these exchanges.
pub(super) fn prepare_request(
    request: &mut RequestHeader,
) -> pingora::Result<()> {
    if !request.headers.contains_key(UPGRADE)
        && !request.headers.contains_key(SEC_WEBSOCKET_KEY)
        && accepts_identity(&request.headers)
    {
        request.insert_header(ACCEPT_ENCODING, "identity")?;
    }
    Ok(())
}

fn accepts_identity(headers: &http::HeaderMap) -> bool {
    let mut wildcard = true;
    let mut identity = None;
    for header in headers.get_all(ACCEPT_ENCODING) {
        let Ok(value) = header.to_str() else {
            return false;
        };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or_default().trim();
            if coding != "*" && !coding.eq_ignore_ascii_case("identity") {
                continue;
            }
            let allowed = parts.all(|param| {
                param.split_once('=').is_some_and(|(key, value)| {
                    key.trim().eq_ignore_ascii_case("q")
                        && value
                            .trim()
                            .parse::<f32>()
                            .is_ok_and(|q| q > 0.0 && q <= 1.0)
                })
            });
            if coding == "*" {
                wildcard &= allowed;
            } else {
                identity = Some(identity.unwrap_or(true) && allowed);
            }
        }
    }
    identity.unwrap_or(wildcard)
}

pub(super) fn prepare_response(
    response: &mut ResponseHeader,
) -> pingora::Result<()> {
    if !response.status.is_informational() {
        response.insert_header(CACHE_CONTROL, "no-store, no-transform")?;
        response.insert_header("x-accel-buffering", "no")?;
    }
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
        prepare_response(&mut response).unwrap();
        assert!(!response.headers.contains_key("x-accel-buffering"));
    }

    #[test]
    fn no_buffering_is_enforced_even_for_untyped_errors() {
        let mut response = ResponseHeader::build(500, None).unwrap();
        response.insert_header("x-accel-buffering", "yes").unwrap();
        response.insert_header(CACHE_CONTROL, "public").unwrap();
        prepare_response(&mut response).unwrap();
        assert_eq!(response.headers["x-accel-buffering"], "no");
        assert_eq!(response.headers[CACHE_CONTROL], "no-store, no-transform");
    }
}
