//! Response policy for LLM routes. Only convert locally generated refusals.
//! Preserve authentication and retry headers, and never reflect rule text,
//! credentials or an original URL into the API response.

use super::*;
use http::{StatusCode, header};

/// Early proxy errors such as a declared request size above the site's
/// cap happen before the WAF gets a chance to classify a request.
pub fn is_llm_gateway_request(host: &str, method: &str, path: &str) -> bool {
    pingwaf_waf::llm::Route::classify(method, path).is_some()
        && PingWafAgent::instance()
            .and_then(|agent| agent.get_rules_for_domain(host))
            .is_some_and(|site| {
                site.waf_config
                    .as_ref()
                    .is_some_and(|cfg| cfg.llm_gateway_enabled)
            })
}

pub(crate) fn blocked(request_id: &str) -> HttpResponse {
    let response = HttpResponse::builder(StatusCode::FORBIDDEN)
        .no_store()
        .finish();
    stamp_mitigated(api_error(response, request_id), false)
}

pub(super) fn api_error(
    mut response: HttpResponse,
    request_id: &str,
) -> HttpResponse {
    let headers = response.headers.get_or_insert_with(Vec::new);
    if headers.iter().any(|(name, value)| {
        name == header::CONTENT_TYPE && value == "application/json"
    }) {
        return response;
    }
    response.body =
        HttpResponse::api_error_body(response.status.as_u16(), request_id);
    headers.retain(|(name, _)| {
        !matches!(
            name.as_str(),
            "content-type"
                | "content-length"
                | "content-encoding"
                | "refresh"
                | "set-cookie"
        )
    });
    headers.push((
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    ));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_errors_keep_auth_but_never_render_details() {
        let r = api_error(basic_auth_page("test", "realm", "secret"), "test");
        assert_eq!(r.status, 401);
        assert!(
            r.headers
                .unwrap()
                .iter()
                .any(|(k, _)| k == header::WWW_AUTHENTICATE)
        );
        let data =
            serde_json::from_slice::<serde_json::Value>(&r.body).unwrap();
        assert_eq!(
            data,
            serde_json::json!({"error":"authentication_required","request_id":"test"})
        );
        let blocked = blocked("test");
        assert_eq!(blocked.status, 403);
        assert!(
            blocked
                .headers
                .unwrap()
                .iter()
                .any(|(k, v)| k == "x-pingwaf-mitigated" && v == "block")
        );
    }
}
