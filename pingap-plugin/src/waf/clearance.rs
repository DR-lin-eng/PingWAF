//! Validate host-bound clearance cookies across split Cookie fields.

use super::*;

/// The request's User-Agent, used to bind a challenge to the client that
/// requested it.
pub(super) fn request_user_agent(headers: &[(String, String)]) -> &str {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default()
}

/// Extracts the clearance cookie value, if the client carries one.
///
/// Every `Cookie` field is searched, in wire order: an HTTP/2 client may split
/// the jar over several fields, and the clearance one can land in any of them.
pub(super) fn clearance_cookie(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case(CLEARANCE_COOKIE_NAME)
                .then(|| value.trim().to_string())
        })
}

/// Clearance cookie manager of the challenge system, cached against the agent
/// cache dir it was resolved from so a rebuilt or replaced agent re-resolves
/// its secret instead of reusing a stale one. Holding the constructed manager
/// spares the hot path an HMAC key setup per validated request.
static CLEARANCE_MANAGER: RwLock<Option<(PathBuf, CookieManager)>> =
    RwLock::new(None);

/// Whether `value` (when present) is a valid clearance cookie issued for
/// `site_id`. A client that solved a site's challenge once is exempt from
/// that site's challenge-type actions; the cookie's embedded site id must
/// match so a clearance earned on one site cannot be replayed against
/// another. Standalone (no agent) has no shared secret to verify against
/// and stays exempt-free.
pub(super) fn clearance_valid(value: Option<String>, site_key: &str) -> bool {
    let Some(value) = value else {
        return false;
    };
    // The cache-dir secret is shared with the challenge plugin; standalone
    // deployments have no agent but still sign with the process-wide fallback,
    // so they can validate too. Returning false here used to make every
    // challenge on a standalone deployment loop forever.
    let secret_path = PingWafAgent::instance().map(|agent| {
        Path::new(&agent.config.cache_dir).join("challenge_cookie_secret")
    });
    if let Some(path) = secret_path.as_ref() {
        let cached =
            CLEARANCE_MANAGER.read().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_path, manager)) = cached.as_ref()
            && cached_path == path
        {
            return manager
                .validate_clearance(&value)
                .is_ok_and(|payload| payload.site_id == site_key);
        }
    }
    let secret = resolve_cookie_secret("");
    let manager = CookieManager::new(secret.as_bytes(), 3600);
    let valid = manager
        .validate_clearance(&value)
        .is_ok_and(|payload| payload.site_id == site_key);
    if let Some(path) = secret_path {
        *CLEARANCE_MANAGER.write().unwrap_or_else(|e| e.into_inner()) =
            Some((path, manager));
    }
    valid
}
