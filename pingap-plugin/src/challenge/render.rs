//! Custom and built-in challenge templates.

use super::*;

/// The control plane's challenge page template, when the site carries one.
///
/// The template is global (`error_pages` scope `challenge`, status 503), but
/// it is delivered in every site bundle; the challenge page is rendered only
/// when the request's site has it enabled.
fn challenge_page_template(site_id: &str) -> Option<String> {
    let agent = PingWafAgent::instance()?;
    let rules = agent.get_rules_for_domain(site_id)?;
    rules
        .error_pages
        .iter()
        .find(|page| {
            page.enabled
                && page.scope == "challenge"
                && page.status_code == 503
                && page.content_type == "text/html"
        })
        .map(|page| page.body_template.clone())
}

fn has_dom_id(html: &str, id: &str) -> bool {
    html.contains(&format!("id=\"{id}\""))
        || html.contains(&format!("id='{id}'"))
}

/// The control-plane template is global and changes rarely; compiling Tera on
/// every challenge would put a template parse on the hot path. Keep the last
/// compiled template, keyed by its source, and rebuild only when it changes.
type ChallengeTeraCache = Mutex<Option<(String, Arc<Tera>)>>;
static CHALLENGE_TERA: OnceLock<ChallengeTeraCache> = OnceLock::new();

pub(super) fn challenge_tera(template: &str) -> Option<Arc<Tera>> {
    let cache = CHALLENGE_TERA.get_or_init(|| Mutex::new(None));
    let mut guard = cache.lock().ok()?;
    if let Some((cached, tera)) = guard.as_ref()
        && cached == template
    {
        return Some(Arc::clone(tera));
    }
    let mut tera = Tera::default();
    tera.add_raw_template("challenge.html", template).ok()?;
    let tera = Arc::new(tera);
    *guard = Some((template.to_string(), Arc::clone(&tera)));
    Some(tera)
}

/// Renders a control-plane challenge template through the same Tera engine the
/// custom error pages use. The challenge script is injected as
/// `challenge_scripts`; a template that omits `| safe` (Tera escapes it),
/// contains its own `<script>`, or loses a required DOM id is rejected and the
/// built-in page is used instead.
pub(super) fn render_challenge_template(
    template: &str,
    params: &ChallengePageParams,
) -> Option<String> {
    if template.to_ascii_lowercase().contains("<script") {
        warn!("challenge template contains <script>; using the built-in page");
        return None;
    }
    let scripts = challenge_scripts(params);
    let tera = challenge_tera(template)?;
    let mut context = Context::new();
    context.insert("brand_name", &params.brand_name);
    context.insert("request_id", &params.request_id);
    context.insert("difficulty", &params.difficulty);
    context.insert("verify_endpoint", &params.verify_endpoint);
    context.insert("original_url", &params.original_url);
    context.insert("challenge_scripts", &scripts);
    let html = match tera.render("challenge.html", &context) {
        Ok(html) => html,
        Err(err) => {
            warn!(error = %err, "challenge template render failed; using the built-in page");
            return None;
        },
    };
    // `challenge_scripts` is HTML; Tera escapes it unless the template uses
    // `| safe`. A page without the compiled script can never pass the check.
    if !html.contains("<script") || !html.contains("computeProofOfWork") {
        warn!(
            "challenge template did not inject the compiled script; use the documented challenge_scripts | safe filter; using the built-in page"
        );
        return None;
    }
    for id in REQUIRED_DOM_IDS {
        if !has_dom_id(&html, id) {
            warn!(
                id,
                "challenge template is missing a required DOM id; using the built-in page"
            );
            return None;
        }
    }
    Some(html)
}

/// Build a 503 challenge response, registering the pending challenge so the
/// verify endpoint can later resolve the nonce.
pub(crate) fn build_challenge_response(
    request_id: &str,
    original_url: &str,
    site_id: &str,
    client_ip: &str,
    user_agent: &str,
    difficulty: u32,
    kind: ChallengeKind,
) -> HttpResponse {
    let Some(nonce) = store_pending(
        request_id,
        site_id,
        original_url,
        client_ip,
        user_agent,
        difficulty,
        kind,
    ) else {
        return rate_limit_page(request_id, "verification queue busy", 5);
    };
    let params = ChallengePageParams {
        request_id: request_id.to_string(),
        challenge_nonce: nonce,
        difficulty,
        verify_endpoint: VERIFY_ENDPOINT.to_string(),
        original_url: original_url.to_string(),
        brand_name: "PingWAF".to_string(),
    };
    let body = challenge_page_template(site_id)
        .and_then(|template| render_challenge_template(&template, &params))
        .unwrap_or_else(|| match kind {
            ChallengeKind::Js
            | ChallengeKind::ProxiedBot
            | ChallengeKind::CloudflareBot => {
                generate_js_challenge_html(&params)
            },
            ChallengeKind::Managed => generate_managed_challenge_html(&params),
            ChallengeKind::Interactive => {
                generate_interactive_challenge_html(&params)
            },
        });
    HttpResponse::builder(StatusCode::SERVICE_UNAVAILABLE)
        .body(body)
        .header(HTTP_HEADER_CONTENT_HTML.clone())
        .header(edge_server_header())
        .header(mitigated_header(Mitigation::Challenge))
        .no_store()
        .finish()
}
