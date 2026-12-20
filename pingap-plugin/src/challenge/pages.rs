//! Shared edge-generated error and access-control pages.

use super::*;

/// The `Server` header every edge-generated response carries: visitors (and
/// site owners) can tell at a glance the response came through PingWAF, the
/// way `server: cloudflare` works.
pub(crate) fn edge_server_header() -> (header::HeaderName, HeaderValue) {
    (header::SERVER, HeaderValue::from_static("pingwaf"))
}

/// What kind of edge action produced the response, mirroring Cloudflare's
/// `cf-mitigated`: a visitor (or the site owner debugging a report) sees from
/// the header alone whether security intervened.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Mitigation {
    /// A WAF verdict or defense-mode IP block.
    Block,
    /// A challenge was issued and must be solved.
    Challenge,
}

impl Mitigation {
    fn value(self) -> &'static str {
        match self {
            Mitigation::Block => "block",
            Mitigation::Challenge => "challenge",
        }
    }
}

pub(super) fn mitigated_header(
    mitigation: Mitigation,
) -> (header::HeaderName, HeaderValue) {
    (
        header::HeaderName::from_static("x-pingwaf-mitigated"),
        HeaderValue::from_static(mitigation.value()),
    )
}

/// Minimal HTML escaping for values embedded in brand pages. Reasons come
/// from rule descriptions today, but any future user-influenced text keeps
/// the page inert this way.
fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Wraps short-circuit page content in the same visual family as the
/// error_page plugin's built-in templates (shared `PW_STYLE` partial).
///
/// `details` rows are pre-built `<div class="row">…</div>` markup — callers
/// escape their values via [`escape_html`].
pub(super) fn brand_page(
    title: &str,
    icon: &str,
    code_label: &str,
    heading: &str,
    message_html: &str,
    details: &str,
) -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · PingWAF</title>
{pw_style}
</head>
<body>
<div class="card">
  <div class="icon"><svg viewBox="0 0 24 24">{icon}</svg></div>
  <div class="code">{code_label}</div>
  <h1>{heading}</h1>
  <p class="msg">{message_html}</p>
  <div class="details">{details}</div>
  <p class="brand">Protected by <a href="https://www.pingwaf.com" target="_blank" rel="noopener"><b>PingWAF</b></a></p>
</div>
</body>
</html>"##,
        title = escape_html(title),
        icon = icon,
        code_label = escape_html(code_label),
        heading = escape_html(heading),
        message_html = message_html,
        details = details,
        pw_style = crate::error_page::PW_STYLE,
    )
}

/// One `Request ID`/value pair for a brand page's details block.
pub(super) fn detail_row(label: &str, value: &str) -> String {
    format!(
        r#"<div class="row"><span class="k">{label}</span><span class="v">{}</span></div>"#,
        escape_html(value)
    )
}

/// The shared block-page body: makes unmistakably clear that *PingWAF
/// Security* issued the block — the exact distinction that used to be lost
/// when origin errors borrowed a WAF-styled page.
fn block_body(request_id: &str, reason: &str) -> String {
    let details = format!(
        "{}{}{}",
        detail_row("Request ID", request_id),
        detail_row("Reason", reason),
        detail_row(
            "Time",
            &chrono::Utc::now()
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
    );
    brand_page(
        "Request Blocked",
        r#"<path d="M12 3l7 3v5.5c0 4.4-2.9 7.6-7 9-4.1-1.4-7-4.6-7-9V6z"/><path d="M9.6 9.6l4.8 4.8M14.4 9.6l-4.8 4.8"/>"#,
        "Error 403",
        "Request Blocked",
        "Your request was blocked by <b>PingWAF Security</b> before it reached \
the website. If you believe this is a mistake, contact the site \
administrator with the Request ID below.",
        &details,
    )
}

/// A 403 HTML block page.
pub(crate) fn block_page(request_id: &str, reason: &str) -> HttpResponse {
    HttpResponse::builder(StatusCode::FORBIDDEN)
        .body(block_body(request_id, reason))
        .header(HTTP_HEADER_CONTENT_HTML.clone())
        .header(edge_server_header())
        .header(mitigated_header(Mitigation::Block))
        .no_store()
        .finish()
}

/// A 401 HTML page asking the client to authenticate, sent by the site-wide
/// basic auth gate and by access rules that require credentials.
pub(crate) fn basic_auth_page(
    request_id: &str,
    realm: &str,
    reason: &str,
) -> HttpResponse {
    let challenge = format!(r#"Basic realm="{realm}""#);
    let details = format!(
        "{}{}",
        detail_row("Request ID", request_id),
        detail_row("Reason", reason),
    );
    let body = brand_page(
        "Authentication Required",
        r#"<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/>"#,
        "Error 401",
        "Authentication Required",
        "This resource requires basic authentication. Sign in with the \
credentials the site owner gave you to continue.",
        &details,
    );
    HttpResponse::builder(StatusCode::UNAUTHORIZED)
        .body(body)
        .header(HTTP_HEADER_CONTENT_HTML.clone())
        .header((
            header::WWW_AUTHENTICATE,
            HeaderValue::from_str(&challenge).unwrap_or(
                HeaderValue::from_static("Basic realm=\"Restricted\""),
            ),
        ))
        .header(edge_server_header())
        .no_store()
        .finish()
}

/// A 503 maintenance page for a paused site. Sending a response instead of
/// dropping the site from the data-plane config keeps the certificate and the
/// log pipeline live, so the dashboard still shows the traffic.
pub(crate) fn paused_page(request_id: &str) -> HttpResponse {
    const RETRY_AFTER_SECS: &str = "3600";
    let details = detail_row("Request ID", request_id);
    let body = brand_page(
        "Site Paused",
        r#"<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>"#,
        "Error 503",
        "Site Temporarily Paused",
        "The site owner has paused this website. It should be back shortly — \
please try again later.",
        &details,
    );
    HttpResponse::builder(StatusCode::SERVICE_UNAVAILABLE)
        .body(body)
        .header(HTTP_HEADER_CONTENT_HTML.clone())
        .header((
            header::RETRY_AFTER,
            HeaderValue::from_static(RETRY_AFTER_SECS),
        ))
        .header(edge_server_header())
        .no_store()
        .finish()
}

/// A 503 page served by edges configured to fail closed: the control plane
/// is unreachable and the site has no synced rules, so the request is refused
/// instead of proxied unprotected.
pub(crate) fn fail_closed_page(request_id: &str) -> HttpResponse {
    const RETRY_AFTER_SECS: &str = "30";
    let details = detail_row("Request ID", request_id);
    let body = brand_page(
        "Temporarily Unavailable",
        r#"<path d="M12 3l7 3v5.5c0 4.4-2.9 7.6-7 9-4.1-1.4-7-4.6-7-9V6z"/><path d="M12 8v4M12 15h.01"/>"#,
        "Error 503",
        "Temporarily Unavailable",
        "This site is protected by PingWAF in fail-closed mode. The edge node \
cannot reach its control plane right now, so requests are refused instead \
of proxied unprotected. Please retry in a moment.",
        &details,
    );
    HttpResponse::builder(StatusCode::SERVICE_UNAVAILABLE)
        .body(body)
        .header(HTTP_HEADER_CONTENT_HTML.clone())
        .header((
            header::RETRY_AFTER,
            HeaderValue::from_static(RETRY_AFTER_SECS),
        ))
        .header(edge_server_header())
        .no_store()
        .finish()
}

/// A 429 HTML page for requests stopped by a rate limit rule, telling the
/// client when it may retry.
pub(crate) fn rate_limit_page(
    request_id: &str,
    reason: &str,
    retry_after_secs: u64,
) -> HttpResponse {
    let retry_hint = if retry_after_secs > 0 {
        format!("Please try again in about <b>{retry_after_secs}</b> seconds.")
    } else {
        "Please slow down and try again shortly.".to_string()
    };
    let mut details = format!(
        "{}{}",
        detail_row("Request ID", request_id),
        detail_row("Reason", reason),
    );
    if retry_after_secs > 0 {
        details.push_str(&detail_row(
            "Retry after",
            &format!("{retry_after_secs}s"),
        ));
    }
    let body = brand_page(
        "Rate Limit Exceeded",
        r#"<circle cx="12" cy="13" r="8"/><path d="M12 13V9M9 2h6"/>"#,
        "Error 429",
        "Rate Limit Exceeded",
        &format!(
            "You have sent too many requests in a short period of time. \
{retry_hint}"
        ),
        &details,
    );
    let mut response = HttpResponse::builder(StatusCode::TOO_MANY_REQUESTS)
        .body(body)
        .header(HTTP_HEADER_CONTENT_HTML.clone())
        .header(edge_server_header())
        .header(mitigated_header(Mitigation::Block))
        .no_store();
    if retry_after_secs > 0 {
        response = response.header((
            header::RETRY_AFTER,
            HeaderValue::from_str(&retry_after_secs.to_string())
                .unwrap_or(HeaderValue::from_static("60")),
        ));
    }
    response.finish()
}
