//! Some proxies send the visitor IP on document navigations only. Carry
//! the checked proof back to that exact GET, never to an upstream.

use super::*;
use bstr::ByteSlice;
use pingora::http::RequestHeader;
use std::time::{Duration, Instant};
use uuid::Uuid;

const COOKIE: &str = "__Host-pingwaf-confirm";
const CLEAR: &str = "__Host-pingwaf-confirm=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";

pub(super) fn offer(
    req: &RequestHeader,
    id: &str,
    pending: &PendingChallenge,
    claim: &confirm::Confirmation,
    remaining: Duration,
) -> Option<HttpResponse> {
    // Older scripts only understand a JSON clearance, not a navigation.
    let mut capabilities = req.headers.get_all("x-pingwaf-document").iter();
    if capabilities.next()?.as_bytes() != b"1"
        || capabilities.next().is_some()
        || remaining.as_secs() == 0
        || !pending.cloudflare_bot
        || id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || verify::safe_redirect_target(&pending.original_url)
            != pending.original_url
    {
        return None;
    }
    let ticket = Uuid::new_v4();
    let cookie = HeaderValue::from_str(&format!(
        "{COOKIE}={}.{}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        ticket.simple(),
        id,
        remaining.as_secs()
    ))
    .ok()?;
    // No new pending slot or extension of the confirmation deadline.
    claim.document_ticket.set(ticket).ok()?;
    let body = serde_json::json!({
        "action": "confirm_document",
        "request_id": id,
    });
    Some(
        HttpResponse::builder(StatusCode::ACCEPTED)
            .header((header::SET_COOKIE, cookie))
            .header((
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ))
            .header(edge_server_header())
            .header(mitigated_header(Mitigation::Challenge))
            .body(body.to_string())
            .no_store()
            .finish(),
    )
}

fn navigation(req: &RequestHeader) -> bool {
    is_document(
        req.method.as_str(),
        req.headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap_or_default())),
    )
}

pub(super) fn matches_document(
    session: &Session,
    pending: &PendingChallenge,
) -> bool {
    let req = session.req_header();
    req.uri
        .path_and_query()
        .is_some_and(|pq| pq.as_str() == pending.original_url)
        && navigation(req)
}

/// The cookie is host-wide for __Host- semantics. Remove it before the
/// ordinary WAF, logging, cache and forwarding paths, even on subresources.
/// Leave every other cookie intact, including non-UTF8 values and duplicates.
fn take_ticket(req: &mut RequestHeader) -> pingora::Result<Option<String>> {
    let fields = req.headers.get_all(header::COOKIE);
    if !fields.iter().any(|v| v.as_bytes().contains_str(COOKIE)) {
        return Ok(None);
    }
    let mut ticket = None;
    let mut kept = Vec::new();
    let mut count = 0;
    for field in fields.iter() {
        for pair in field.as_bytes().split(|b| *b == b';') {
            let pair = pair.trim_ascii();
            if let Some((key, value)) = pair
                .iter()
                .position(|b| *b == b'=')
                .map(|idx| (&pair[..idx], &pair[idx + 1..]))
                && key.trim_ascii() == COOKIE.as_bytes()
            {
                count += 1;
                if count == 1 && value.len() <= 33 + confirm::MAX_ID_LEN {
                    ticket = std::str::from_utf8(value).ok().map(str::to_owned);
                }
            } else if !pair.is_empty() {
                if !kept.is_empty() {
                    kept.extend_from_slice(b"; ");
                }
                kept.extend_from_slice(pair);
            }
        }
    }
    if count == 0 {
        return Ok(None);
    }
    if kept.is_empty() {
        req.remove_header(&header::COOKIE);
    } else {
        req.insert_header(header::COOKIE, kept)?;
    }
    Ok(ticket.filter(|_| count == 1))
}

pub(crate) fn confirm_document(
    session: &mut Session,
    ctx: &mut Ctx,
) -> pingora::Result<Option<HttpResponse>> {
    let Some(token) = take_ticket(session.req_header_mut())? else {
        return Ok(None);
    };
    if confirm::is_confirmation(session)
        || session.req_header().method != http::Method::GET
    {
        return Ok(None);
    }
    // Unrelated, stale and malformed cookies never exempt an ordinary
    // request from policy. Only a bound confirmation is handled locally.
    let Some(mut response) =
        confirm::redeem(session, ctx, Instant::now(), &token, true)
    else {
        return Ok(None);
    };
    response
        .headers
        .get_or_insert_with(Vec::new)
        .push((header::SET_COOKIE, HeaderValue::from_static(CLEAR)));
    Ok(Some(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_reserved_cookie_is_stripped_even_across_fields() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header(
            "Cookie",
            "session=a=b; __Host-pingwaf-confirm-other=42",
        )
        .unwrap();
        req.append_header("Cookie", format!("{COOKIE}=value"))
            .unwrap();
        req.append_header("Cookie", b"lang=en; session=\xff".as_slice())
            .unwrap();
        assert_eq!(take_ticket(&mut req).unwrap().as_deref(), Some("value"));
        assert_eq!(req.headers[header::COOKIE].as_bytes(),
            b"session=a=b; __Host-pingwaf-confirm-other=42; lang=en; session=\xff");
        assert!(take_ticket(&mut req).unwrap().is_none());
    }

    #[test]
    fn ambiguous_and_oversize_tickets_are_removed_without_redemption() {
        for value in [
            format!("{COOKIE}=one; {COOKIE}=two"),
            format!("{COOKIE}={}", "x".repeat(34 + confirm::MAX_ID_LEN)),
        ] {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            req.append_header("Cookie", value).unwrap();
            assert!(take_ticket(&mut req).unwrap().is_none());
            assert!(!req.headers.contains_key(header::COOKIE));
        }
    }
}
