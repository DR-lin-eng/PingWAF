use super::*;

fn pending_for_context() -> PendingChallenge {
    PendingChallenge {
        nonce: "nonce".to_string(),
        site_id: "example.com".to_string(),
        original_url: "/".to_string(),
        difficulty: 20,
        client_ip: "203.0.113.10".to_string(),
        user_agent: "TestBrowser/1.0".to_string(),
        created_at: now_secs(),
        bytes: 0,
    }
}

fn fingerprint_json(user_agent: &str) -> String {
    serde_json::json!({
        "user_agent": user_agent,
        "screen_width": 1920,
        "screen_height": 1080,
        "timezone_offset": 0,
        "language": "en",
        "platform": "MacIntel",
        "canvas_hash": "abc",
        "webgl_vendor": "",
        "webgl_renderer": "",
        "plugins_count": 0,
        "touch_support": false,
        "hardware_concurrency": 8,
        "device_memory": 8.0
    })
    .to_string()
}

#[test]
fn challenge_submission_is_bound_to_request_context() {
    let pending = pending_for_context();
    let ok = fingerprint_json("TestBrowser/1.0");
    assert!(
        ChallengePlugin::pending_matches_request(
            &pending,
            "203.0.113.10",
            "TestBrowser/1.0",
            &ok
        )
        .is_ok()
    );

    assert!(
        ChallengePlugin::pending_matches_request(
            &pending,
            "198.51.100.7",
            "TestBrowser/1.0",
            &ok
        )
        .is_err()
    );
    assert!(
        ChallengePlugin::pending_matches_request(
            &pending,
            "203.0.113.10",
            "OtherBrowser/1.0",
            &ok
        )
        .is_err()
    );
    assert!(
        ChallengePlugin::pending_matches_request(
            &pending,
            "203.0.113.10",
            "TestBrowser/1.0",
            &fingerprint_json("OtherBrowser/1.0")
        )
        .is_err()
    );
}

#[test]
fn pending_challenge_rejects_oversized_original_urls() {
    let request_id = format!("pending-url-{}", uuid::Uuid::new_v4().simple());
    let long_url =
        format!("/{}", "a".repeat(PENDING_CHALLENGE_MAX_URL_BYTES + 16));
    let _ = store_pending(
        &request_id,
        "site-test",
        &long_url,
        "203.0.113.10",
        "test-agent",
        20,
    );
    let pending = peek_pending(&request_id).expect("pending entry");
    assert_eq!("/", pending.original_url);
    assert!(pending.bytes > 0);
    if let Some((_, removed)) = PENDING_CHALLENGES.remove(&request_id) {
        account_pending_removed(&removed);
    }
}

/// The footer brand on every shared page links to the official site, and
/// the new tab cannot reach back through `window.opener`.
#[test]
fn brand_pages_link_to_the_official_site() {
    let pages: Vec<(&str, String)> = vec![
        (
            "block",
            String::from_utf8_lossy(&block_page("r", "x").body).to_string(),
        ),
        (
            "paused",
            String::from_utf8_lossy(&paused_page("r").body).to_string(),
        ),
        (
            "rate-limit",
            String::from_utf8_lossy(&rate_limit_page("r", "x", 30).body)
                .to_string(),
        ),
        (
            "basic-auth",
            String::from_utf8_lossy(&basic_auth_page("r", "x", "y").body)
                .to_string(),
        ),
        (
            "fail-closed",
            String::from_utf8_lossy(&fail_closed_page("r").body).to_string(),
        ),
    ];
    for (label, body) in pages {
        assert!(
            body.contains(r#"href="https://www.pingwaf.com""#),
            "{label}: {body}"
        );
        assert!(body.contains(r#"rel="noopener""#), "{label}: {body}");
        assert!(body.contains("Protected by"), "{label}: {body}");
    }
}

#[test]
fn block_page_is_branded_and_stamped() {
    let resp = block_page("req-abc", "SQLi rule matched");
    assert_eq!(StatusCode::FORBIDDEN, resp.status);
    let body = String::from_utf8_lossy(&resp.body).to_string();
    // The page must make clear *who* blocked the request, and carry the
    // identifiers a site owner needs to look the event up.
    assert!(body.contains("Request Blocked"), "body: {body}");
    assert!(body.contains("PingWAF Security"), "body: {body}");
    assert!(body.contains("req-abc"), "body: {body}");
    assert!(body.contains("SQLi rule matched"), "body: {body}");
    assert_eq!(Some("pingwaf"), header_value(&resp, "server").as_deref());
    assert_eq!(
        Some("block"),
        header_value(&resp, "x-pingwaf-mitigated").as_deref()
    );
}

#[test]
fn block_page_escapes_reason_html() {
    let resp = block_page("req-1", r#"<script>alert("x")</script>"#);
    let body = String::from_utf8_lossy(&resp.body).to_string();
    assert!(!body.contains("<script>"), "body: {body}");
    assert!(body.contains("&lt;script&gt;"), "body: {body}");
}

#[test]
fn challenge_response_carries_mitigation_headers() {
    let resp = build_challenge_response(
        "req-ch",
        "/original",
        "site-1",
        "203.0.113.10",
        "test-agent",
        0,
        ChallengeKind::Js,
    );
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, resp.status);
    assert_eq!(Some("pingwaf"), header_value(&resp, "server").as_deref());
    assert_eq!(
        Some("challenge"),
        header_value(&resp, "x-pingwaf-mitigated").as_deref()
    );
}

#[test]
fn status_pages_are_branded_edge_responses() {
    let paused = paused_page("req-p");
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, paused.status);
    let body = String::from_utf8_lossy(&paused.body).to_string();
    assert!(body.contains("Temporarily Paused"), "body: {body}");
    assert_eq!(Some("pingwaf"), header_value(&paused, "server").as_deref());
    // A paused site is a site-owner action, not a security mitigation:
    // no mitigated header, or dashboards would read it as a block.
    assert_eq!(None, header_value(&paused, "x-pingwaf-mitigated"));

    let rate = rate_limit_page("req-r", "over threshold", 30);
    assert_eq!(StatusCode::TOO_MANY_REQUESTS, rate.status);
    let body = String::from_utf8_lossy(&rate.body).to_string();
    assert!(body.contains("Rate Limit Exceeded"), "body: {body}");
    assert_eq!(
        Some("block"),
        header_value(&rate, "x-pingwaf-mitigated").as_deref()
    );

    let auth = basic_auth_page("req-a", "restricted", "login required");
    assert_eq!(StatusCode::UNAUTHORIZED, auth.status);
    assert_eq!(Some("pingwaf"), header_value(&auth, "server").as_deref());

    let closed = fail_closed_page("req-f");
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, closed.status);
    assert_eq!(Some("pingwaf"), header_value(&closed, "server").as_deref());
}

#[test]
fn brand_page_does_not_emit_nested_style_tags() {
    // Regression: `PW_STYLE` is itself a complete `<style>...</style>`
    // partial — wrapping it in another `<style>` produced
    // `<style><style>...</style></style>`, which fails strict HTML
    // validation even though browsers tolerate it.
    for (label, body) in [
        (
            "paused",
            String::from_utf8_lossy(&paused_page("req-p").body).to_string(),
        ),
        (
            "rate-limit",
            String::from_utf8_lossy(
                &rate_limit_page("req-r", "over threshold", 30).body,
            )
            .to_string(),
        ),
        (
            "auth",
            String::from_utf8_lossy(
                &basic_auth_page("req-a", "restricted", "login required").body,
            )
            .to_string(),
        ),
        (
            "fail-closed",
            String::from_utf8_lossy(&fail_closed_page("req-f").body)
                .to_string(),
        ),
    ] {
        assert_eq!(
            1,
            body.matches("<style>").count(),
            "{label}: expected exactly one <style> tag, body head: {}",
            &body[..body.len().min(400)]
        );
        assert_eq!(
            1,
            body.matches("</style>").count(),
            "{label}: expected exactly one </style> tag"
        );
    }
}

fn challenge_template_fixture() -> String {
    r#"<!DOCTYPE html>
<html><head><title>{{ brand_name }}</title></head><body>
<div id="countdown"></div>
<h1 id="title"></h1>
<p id="subtitle"></p>
<div id="status"></div>
<div id="spinnerWrap"></div>
<div id="progressBar"><div id="progressFill"></div></div>
<p>{{ brand_name }} / {{ request_id }}</p>
{{ challenge_scripts | safe }}
</body></html>"#
        .to_string()
}

#[test]
fn challenge_tera_is_compiled_once_per_template() {
    let template = challenge_template_fixture();
    let first = challenge_tera(&template).expect("compiled");
    let second = challenge_tera(&template).expect("cached");
    assert!(Arc::ptr_eq(&first, &second));
}

#[test]
fn challenge_template_injects_the_compiled_scripts() {
    let params = ChallengePageParams {
        brand_name: "Brand".to_string(),
        request_id: "ray-1".to_string(),
        ..Default::default()
    };
    let html =
        render_challenge_template(&challenge_template_fixture(), &params)
            .expect("valid template");
    assert!(html.contains("Brand"));
    assert!(html.contains("ray-1"));
    assert!(html.contains("<script"));
    assert!(html.contains("computeProofOfWork"));
}

#[test]
fn challenge_template_without_safe_filter_falls_back() {
    let params = ChallengePageParams::default();
    let template = challenge_template_fixture()
        .replace("{{ challenge_scripts | safe }}", "{{ challenge_scripts }}");
    assert!(render_challenge_template(&template, &params).is_none());
}

#[test]
fn challenge_template_missing_dom_id_falls_back() {
    let params = ChallengePageParams::default();
    let template = challenge_template_fixture()
        .replace("id=\"status\"", "id=\"not-status\"");
    assert!(render_challenge_template(&template, &params).is_none());
}

#[test]
fn challenge_template_with_script_tag_falls_back() {
    let params = ChallengePageParams::default();
    let template = challenge_template_fixture().replace(
        "{{ challenge_scripts | safe }}",
        "<script>alert(1)</script>{{ challenge_scripts | safe }}",
    );
    assert!(render_challenge_template(&template, &params).is_none());
}
