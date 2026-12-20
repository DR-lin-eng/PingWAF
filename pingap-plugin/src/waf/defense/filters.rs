//! Site-level HTTP method, media type and header filters.

use super::*;
use http::HeaderMap;
use std::collections::hash_map::RandomState;

static PATH_HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);

pub(in crate::waf) struct Policy {
    pub(super) config: HttpDefense,
    pub(super) observe: bool,
}

impl Policy {
    pub(in crate::waf) fn build(site: &CacheSiteRules) -> Option<Self> {
        let (defense, observe) = site.http_defense()?;
        defense.validate().ok()?;
        Some(Self {
            config: defense.clone(),
            observe,
        })
    }

    pub(super) fn scan_path(&self, method: &str, path: &str) -> Option<u64> {
        let d = self.config.directory.as_ref()?;
        if d.mode == "off" || !matches!(method, "GET" | "HEAD") {
            return None;
        }
        let path = pingwaf_waf::normalize::canonical_scope_path(path)?;
        if (d.ignore_static && static_resource(&path))
            || d.exclude_prefixes.iter().any(|p| {
                path.as_ref() == p
                    || path.strip_prefix(p).is_some_and(|s| s.starts_with('/'))
            })
        {
            return None;
        }
        Some(PATH_HASH.hash_one(path.as_ref()))
    }

    /// Evaluate against all original fields before credential removal. A
    /// header may occur more than once and need not be a valid UTF-8 string.
    pub(in crate::waf) fn filter(
        &self,
        site_id: &str,
        request_id: &str,
        data: &RequestData,
        headers: &HeaderMap,
    ) -> Option<HttpResponse> {
        let request = self.request_hit(&data.method, headers);
        let header =
            std::iter::once_with(|| self.header_hit(headers)).flatten();
        for hit in request.into_iter().chain(header) {
            let enforce = !self.observe && hit.block;
            let mut detail = hit.detail;
            if enforce && let Some(agent) = PingWafAgent::instance() {
                // Exactly one final denial, even if both controls matched.
                if let Some(ban) = agent.rule_cache.record_waf_block(
                    site_id,
                    &data.client_ip,
                    hit.id,
                ) {
                    detail.push_str(" auto_ban_created=true ");
                    detail.push_str(&ban);
                }
                agent.record_request(true);
            }
            Facts::from_request(site_id, request_id, data).event(
                hit.id,
                hit.name,
                detail,
                enforce,
                if enforce { 403 } else { 0 },
            );
            if enforce {
                if traffic::is_document(data) {
                    return Some(block_page(
                        request_id,
                        "Request rejected by site policy",
                    ));
                }
                let payload = serde_json::json!({
                    "error": "request_blocked",
                    "request_id": request_id,
                });
                let response =
                    HttpResponse::builder(http::StatusCode::FORBIDDEN)
                        .header((
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        ))
                        .body(payload.to_string())
                        .no_store()
                        .finish();
                return Some(stamp_mitigated(response, false));
            }
        }
        None
    }

    fn request_hit(&self, method: &str, headers: &HeaderMap) -> Option<Hit> {
        let r = self.config.requests.as_ref().filter(|r| r.mode != "off")?;
        let block = r.mode == "block";
        let allowed = if r.method_policy == "allow" {
            r.methods.iter().any(|m| m == method)
        } else {
            !r.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        };
        if !allowed {
            return Some(Hit {
                block,
                id: "http-method",
                name: "HTTP method filter",
                detail: "method rejected by site policy".into(),
            });
        }
        if r.content_types.is_empty()
            || !matches!(method, "POST" | "PUT" | "PATCH")
        {
            return None;
        }
        let mut all = headers.get_all(http::header::CONTENT_TYPE).iter();
        let permitted = all
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| {
                r.content_types
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(v.trim()))
            });
        if permitted && all.next().is_none() {
            return None;
        }
        Some(Hit {
            block,
            id: "http-content-type",
            name: "HTTP media type filter",
            detail: "missing, ambiguous or disallowed Content-Type".into(),
        })
    }

    fn header_hit(&self, headers: &HeaderMap) -> Option<Hit> {
        let h = self.config.headers.as_ref().filter(|h| h.mode != "off")?;
        h.rules
            .iter()
            .enumerate()
            .find(|(_, r)| header_matches(r, headers))
            .map(|(i, r)| Hit {
                block: h.mode == "block",
                id: "http-header",
                name: "HTTP request header filter",
                detail: format!(
                    "rule={} header={} condition={}",
                    i + 1,
                    r.name,
                    r.operator
                ),
            })
    }

    pub(in crate::waf) fn response_plan(
        &self,
        site_id: &str,
        request_id: &str,
        data: &RequestData,
        ctx: &mut Ctx,
        skip_scan: bool,
    ) {
        track_response(self, site_id, request_id, data, ctx, skip_scan);
    }
}

struct Hit {
    id: &'static str,
    name: &'static str,
    detail: String,
    block: bool,
}

fn header_matches(
    rule: &pingwaf_agent::cache::HttpHeaderRule,
    headers: &HeaderMap,
) -> bool {
    let name = rule.name.as_str();
    let needle = rule.value.as_bytes();
    match rule.operator.as_str() {
        "present" => headers.contains_key(name),
        "missing" => !headers.contains_key(name),
        op if !needle.is_empty() => headers.get_all(name).iter().any(|v| {
            let bytes = v.as_bytes();
            match op {
                "equals" => bytes.eq_ignore_ascii_case(needle),
                "prefix" => bytes
                    .get(..needle.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(needle)),
                "contains" => bytes
                    .windows(needle.len())
                    .any(|part| part.eq_ignore_ascii_case(needle)),
                _ => false,
            }
        }),
        _ => false,
    }
}

/// Use the canonical path, never a client-provided Accept or fetch header.
/// Treat a file-like suffix only at the end of the last segment as static.
fn static_resource(path: &str) -> bool {
    let Some((_, suffix)) = path.rsplit_once('.') else {
        return false;
    };
    if suffix.len() > 6 {
        return false;
    }
    matches!(
        suffix.to_ascii_lowercase().as_str(),
        "jpg"
            | "jpeg"
            | "gif"
            | "png"
            | "webp"
            | "ico"
            | "svg"
            | "avif"
            | "bmp"
            | "apng"
            | "tif"
            | "tiff"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "css"
            | "js"
            | "mjs"
            | "map"
            | "mp3"
            | "mp4"
            | "webm"
            | "ogg"
            | "wav"
            | "m4a"
            | "webmanifest"
    )
}
