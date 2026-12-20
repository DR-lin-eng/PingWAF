//! Filter eligible downstream responses, including cache hits. Do not send
//! any of an enforced error body until a decision has been made. Observation
//! takes a bounded copy and leaves the original stream and headers alone.

use super::*;
use crate::content_encoding::{ContentEncoding, classify_content_encoding};
use http::header;
use pingap_core::new_internal_error;
use pingwaf_waf::error_disclosure;

const MAX_RAW: usize = 256 * 1024;
const MAX_PLAIN: usize = 512 * 1024;
static BUDGET: BodyBudget = BodyBudget::new(32 * 1024 * 1024);

pub(super) struct Settings {
    pub(super) observe: bool,
    pub(super) include_success: bool,
}

struct Inspection {
    facts: Facts,
    status: u16,
    observe: bool,
    no_transform: bool,
    json: bool,
    encoding: ContentEncoding,
    raw: Vec<u8>,
    _charge: BodyCharge,
}

fn mime(response: &ResponseHeader) -> Option<&str> {
    response
        .headers
        .get(header::CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()
        .map(str::trim)
}

fn eligible(settings: &Settings, response: &ResponseHeader) -> bool {
    let status = response.status.as_u16();
    if !((400..600).contains(&status)
        || (settings.include_success
            && (200..300).contains(&status)
            && !matches!(status, 204..=206)))
        || (status < 400
            && response.headers.contains_key(header::CONTENT_RANGE))
        || response
            .headers
            .get_all(header::CONTENT_DISPOSITION)
            .iter()
            .any(|v| {
                v.to_str().is_ok_and(|s| {
                    s.split(';').next().is_some_and(|d| {
                        d.trim().eq_ignore_ascii_case("attachment")
                    })
                })
            })
        || response
            .headers
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v == "0")
    {
        return false;
    }
    let Some(value) = mime(response) else {
        return status >= 400;
    };
    let ty = value.to_ascii_lowercase();
    matches!(
        ty.as_str(),
        "text/plain"
            | "text/html"
            | "text/xml"
            | "application/xml"
            | "application/json"
            | "application/xhtml+xml"
            | "application/x-httpd-php"
    ) || (ty.starts_with("application/")
        && (ty.ends_with("+json") || ty.ends_with("+xml")))
}

fn no_transform(response: &ResponseHeader) -> bool {
    response
        .headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("no-transform"))
}

fn prevent_storage(response: &mut ResponseHeader) -> pingora::Result<()> {
    let value = if no_transform(response) {
        "no-store, no-transform"
    } else {
        "no-store"
    };
    response.insert_header(header::CACHE_CONTROL, value)
}

/// Mark protected responses before cache admission. Repeat at the client
/// boundary because an edge can serve a hit created before this rule existed.
pub(in crate::waf) fn protect_cache(
    ctx: &Ctx,
    response: &mut ResponseHeader,
) -> pingora::Result<()> {
    if let Some(settings) = ctx
        .features
        .as_ref()
        .and_then(|f| f.plugin_state.as_ref())
        .and_then(|states| states.get(PLAN))
        .and_then(|s| s.downcast_ref::<ResponsePlan>())
        .and_then(|plan| plan.errors.as_ref())
        && !settings.observe
        && eligible(settings, response)
    {
        prevent_storage(response)?;
    }
    Ok(())
}

pub(in crate::waf) fn prepare_headers(
    ctx: &mut Ctx,
    response: &mut ResponseHeader,
    version: Version,
) -> pingora::Result<bool> {
    if response.status.is_informational() {
        return Ok(false);
    }
    let Some(states) =
        ctx.features.as_mut().and_then(|f| f.plugin_state.as_mut())
    else {
        return Ok(false);
    };
    let Some(plan) = states
        .remove(PLAN)
        .and_then(|s| s.downcast::<ResponsePlan>().ok())
    else {
        return Ok(false);
    };
    let Some(settings) = plan.errors.filter(|s| eligible(s, response)) else {
        return Ok(false);
    };
    let status = response.status.as_u16();
    let observe = settings.observe;
    let no_transform = no_transform(response);
    let encoding = classify_content_encoding(&response.headers);
    let length = announced_body_size(response);
    let mut charge = BodyCharge::new(&BUDGET);
    // Allocate lazily. A false declared length must not make Vec grow
    // to twice the raw cap when the next chunk arrives.
    let size = if length == 0 {
        0
    } else {
        length.min(8192) as usize
    };
    let skip = if encoding.is_none() {
        Some("unsupported_encoding")
    } else if length > MAX_RAW as u64 {
        Some("wire_limit")
    } else if !charge.try_add(MAX_RAW) {
        Some("buffer_capacity")
    } else {
        None
    };
    if let Some(reason) = skip {
        let reject = !observe && status >= 400;
        plan.facts.event(
            "error-shield-limit",
            "Response inspection limit",
            reason.into(),
            reject,
            if reject { 502 } else { status },
        );
        if reject {
            return Err(new_internal_error(502, "Error response unavailable"));
        }
        return Ok(true);
    }
    if !observe {
        prevent_storage(response)?;
        if !no_transform {
            for name in [
                "content-length",
                "content-md5",
                "digest",
                "content-digest",
                "repr-digest",
                "etag",
                "last-modified",
                "accept-ranges",
            ] {
                response.remove_header(name);
            }
            if version == Version::HTTP_11 {
                response.insert_header(header::TRANSFER_ENCODING, "chunked")?;
            } else {
                response.remove_header(&header::TRANSFER_ENCODING);
            }
        }
    }
    let json = mime(response)
        .is_some_and(|ty| ty.to_ascii_lowercase().ends_with("json"));
    states.insert(
        STAGE,
        Box::new(Inspection {
            facts: plan.facts,
            status,
            observe,
            no_transform,
            json,
            encoding: encoding.unwrap_or_default(),
            raw: Vec::with_capacity(size),
            _charge: charge,
        }),
    );
    Ok(true)
}

impl Inspection {
    /// An uninspectable 4xx/5xx is withheld. Optional inspection of successful
    /// responses is limited to small documents, so a large successful page
    /// can continue without a malformed or truncated body.
    fn finish(
        &mut self,
        too_large: bool,
        body: &mut Option<Bytes>,
    ) -> pingora::Result<()> {
        let mut limited = too_large;
        let found = if too_large {
            Some("wire_limit")
        } else if self.encoding == ContentEncoding::Plain {
            error_disclosure::detect(&self.raw)
        } else {
            match self.encoding.decompress(&self.raw, MAX_PLAIN) {
                Some(plain) => error_disclosure::detect(&plain),
                None => {
                    limited = true;
                    Some("decode_limit_or_error")
                },
            }
        };
        let reject = found.is_some()
            && !self.observe
            && (!limited || self.status >= 400);
        if let Some(kind) = found {
            let (rule, name) = if limited {
                ("error-shield-limit", "Response inspection limit")
            } else {
                ("error-disclosure", "Sensitive error response")
            };
            self.facts.event(
                rule,
                name,
                format!("class={kind} upstream_status={}", self.status),
                reject,
                self.status,
            );
        }
        if self.observe {
            return Ok(());
        }
        if !reject {
            if too_large && let Some(tail) = body.take() {
                self.raw.extend_from_slice(&tail);
            }
            *body = Some(Bytes::from(std::mem::take(&mut self.raw)));
            return Ok(());
        }
        *body = None;
        // RFC 9110 prohibits rewriting a no-transform representation.
        // Refuse transmission instead. Never send the diagnostic as fallback.
        if self.no_transform {
            return Err(new_internal_error(502, "Error response withheld"));
        }
        let replacement: &[u8] = if self.json {
            br#"{"error":"request_failed"}"#
        } else {
            b"The request could not be completed."
        };
        *body = Some(self.encoding.recompress(replacement).map_err(|_| {
            new_internal_error(502, "Error response unavailable")
        })?);
        Ok(())
    }
}

struct Discard;

pub(in crate::waf) fn filter_chunk(
    ctx: &mut Ctx,
    body: &mut Option<Bytes>,
    end: bool,
) -> pingora::Result<bool> {
    let Some(states) =
        ctx.features.as_mut().and_then(|f| f.plugin_state.as_mut())
    else {
        return Ok(false);
    };
    let Some(state) = states.get_mut(STAGE) else {
        return Ok(false);
    };
    if state.is::<Discard>() {
        *body = None;
        if end {
            states.remove(STAGE);
        }
        return Ok(true);
    }
    let Some(stage) = state.downcast_mut::<Inspection>() else {
        return Ok(false);
    };
    let changed = !stage.observe;
    let over = body
        .as_ref()
        .is_some_and(|b| b.len() > MAX_RAW - stage.raw.len());
    if !over {
        if let Some(chunk) = body.as_ref() {
            let needed = stage.raw.len() + chunk.len();
            if needed > stage.raw.capacity() {
                stage.raw.reserve_exact(
                    needed.next_power_of_two() - stage.raw.len(),
                );
            }
            stage.raw.extend_from_slice(chunk);
        }
        if changed {
            *body = None;
        }
        if !end {
            return Ok(changed);
        }
    }
    let drop_rest = over && !end && changed && stage.status >= 400;
    stage.finish(over, body)?;
    if drop_rest {
        states.insert(STAGE, Box::new(Discard));
    } else {
        states.remove(STAGE);
    }
    Ok(changed)
}
