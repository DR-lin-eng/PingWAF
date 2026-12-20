//! HTTP delivery for CC decisions. A non-browser client cannot solve a
//! document challenge, and replaying a write as a GET would lose the body.

use super::*;

/// Classify independently of the policy. Fetch metadata may veto an HTML
/// Accept header, never grant clearance or exempt a request from a limit.
pub(crate) fn is_document<'a>(
    method: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> bool {
    if method != "GET" {
        return false;
    }
    let mut html = false;
    let mut navigate = false;
    let mut accept = false;
    for (key, value) in headers {
        if key.eq_ignore_ascii_case("accept") {
            accept = true;
            html |= value.split(',').any(accepts_html);
        } else if key.eq_ignore_ascii_case("sec-fetch-mode") {
            if !value.eq_ignore_ascii_case("navigate") {
                return false;
            }
            navigate = true;
        } else if (key.eq_ignore_ascii_case("sec-fetch-dest")
            && !["document", "iframe"]
                .iter()
                .any(|v| value.eq_ignore_ascii_case(v)))
            || key.eq_ignore_ascii_case("authorization")
            || key.eq_ignore_ascii_case("upgrade")
            || key.eq_ignore_ascii_case("x-requested-with")
            || key.eq_ignore_ascii_case("range")
            || key.eq_ignore_ascii_case("transfer-encoding")
            || (key.eq_ignore_ascii_case("content-length")
                && value.trim() != "0")
        {
            return false;
        }
    }
    html || (!accept && navigate)
}

fn accepts_html(range: &str) -> bool {
    let mut parts = range.split(';');
    let mime = parts.next().unwrap_or_default().trim();
    if !mime.eq_ignore_ascii_case("text/html")
        && !mime.eq_ignore_ascii_case("application/xhtml+xml")
    {
        return false;
    }
    parts.all(|part| {
        let Some((name, value)) = part.split_once('=') else {
            return true;
        };
        !name.trim().eq_ignore_ascii_case("q")
            || value
                .trim()
                .parse::<f32>()
                .is_ok_and(|q| q > 0.0 && q <= 1.0)
    })
}

pub(crate) fn json_limit(
    request_id: &str,
    retry_after: u64,
    code: &'static str,
) -> HttpResponse {
    let retry_after = retry_after.max(1);
    let body = serde_json::json!({"error":code,"retry_after":retry_after,"request_id":request_id});
    HttpResponse::builder(StatusCode::TOO_MANY_REQUESTS)
        .body(body.to_string())
        .header((
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        ))
        .header((header::RETRY_AFTER, HeaderValue::from(retry_after)))
        .header(edge_server_header())
        .header(mitigated_header(Mitigation::Block))
        .no_store()
        .finish()
}

/// Only a queued GET document retries automatically. There is no redirect
/// URL to reflect or client script to execute, including on a custom site.
pub(crate) fn waiting_response(
    document: bool,
    request_id: &str,
    retry_after: u64,
    full: bool,
) -> HttpResponse {
    if !document {
        return json_limit(
            request_id,
            retry_after,
            if full { "queue_full" } else { "waiting_room" },
        );
    }
    let (title, message) = if full {
        (
            "Waiting room full",
            format!(
                "All places are taken. Please try again in {retry_after} seconds."
            ),
        )
    } else {
        (
            "You're in line",
            format!(
                "This site is busy. Keep this page open to hold your place. We'll check again in {retry_after} seconds."
            ),
        )
    };
    let body = pages::brand_page(
        "Waiting room",
        r#"<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>"#,
        "Waiting room",
        title,
        &message,
        &pages::detail_row("Request ID", request_id),
    );
    let mut response=HttpResponse::builder(StatusCode::TOO_MANY_REQUESTS)
        .body(body)
        .header(HTTP_HEADER_CONTENT_HTML.clone())
        .header((header::RETRY_AFTER,HeaderValue::from(retry_after)))
        .header((header::REFERRER_POLICY,HeaderValue::from_static("no-referrer")))
        .header((header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")))
        .header(edge_server_header())
        .header(mitigated_header(Mitigation::Block))
        .no_store();
    if !full {
        response = response.header((
            header::HeaderName::from_static("refresh"),
            HeaderValue::from(retry_after),
        ));
    }
    response.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_navigations_can_retry_automatically() {
        for (name, value) in [
            ("Sec-Fetch-Dest", "empty"),
            ("sec-fetch-mode", "cors"),
            ("Authorization", "Bearer test"),
            ("x-requested-with", "XMLHttpRequest"),
            ("upgrade", "websocket"),
            ("range", "bytes=0-100"),
            ("content-length", "2"),
        ] {
            assert!(!is_document(
                "GET",
                [("accept", "text/html"), (name, value)]
            ));
        }
        for accept in [
            "text/html;q=0",
            "application/json",
            "*/*",
            "not-text/html",
            "text/html; q=0.000",
        ] {
            assert!(!is_document("GET", [("Accept", accept)]));
        }
        assert!(is_document("GET", [("accept", "TEXT/HTML;q=0.5, */*")]));
        assert!(is_document("GET", [("sec-fetch-mode", "navigate")]));
        assert!(!is_document("POST", [("Accept", "text/html")]));
        assert!(!is_document("GET", []));
    }
    #[test]
    fn no_queue_script_or_untrusted_redirects() {
        for (html, full) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let r = waiting_response(html, "<img>", 4, full);
            let headers = r.new_response_header().unwrap();
            assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(headers.headers["retry-after"], "4");
            assert!(
                headers.headers["cache-control"]
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert_eq!(headers.headers.contains_key("refresh"), html && !full);
            assert_eq!(headers.headers["x-pingwaf-mitigated"], "block");
            if html {
                let s = String::from_utf8_lossy(&r.body);
                assert!(!s.contains("<script") && !s.contains("<img>"));
            } else {
                let body: serde_json::Value =
                    serde_json::from_slice(&r.body).unwrap();
                assert_eq!(
                    body["error"],
                    if full { "queue_full" } else { "waiting_room" }
                );
            }
        }
    }
}
