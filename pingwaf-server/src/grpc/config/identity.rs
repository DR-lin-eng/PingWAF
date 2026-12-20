//! Basic auth, visitor access and OIDC policy delivery.

use super::*;

/// Converts the site's basic auth row into the protocol representation.
///
/// The agent receives `Authorization` payloads the way a client would send
/// them — `Basic <base64(user:password)>` — so the password never has to be
/// encoded on the request path. A row that cannot be decoded ships disabled
/// rather than failing the whole bundle: an unreadable credential list must
/// not lock the site out.
pub(super) fn basic_auth_to_proto(
    row: Option<&site_basic_auth::Model>,
) -> Option<BasicAuthConfig> {
    let row = row?;
    let credentials = match site_basic_auth_api::stored_credentials(row) {
        Ok(credentials) => credentials,
        Err(error) => {
            tracing::warn!(
                site_id = %row.site_id,
                error = %error,
                "basic auth credentials are unreadable; shipping the gate disabled"
            );
            Vec::new()
        },
    };
    let credentials: Vec<BasicAuthCredential> = credentials
        .iter()
        .map(|credential| BasicAuthCredential {
            username: credential.username.clone(),
            authorization: BASE64_STANDARD.encode(format!(
                "{}:{}",
                credential.username, credential.password
            )),
        })
        .collect();
    Some(BasicAuthConfig {
        enabled: row.enabled && !credentials.is_empty(),
        realm: row.realm.clone(),
        credentials,
        delay_seconds: row.delay_seconds.max(0) as u32,
        hide_credentials: row.hide_credentials,
        path: row.path.clone(),
        match_type: path_match_type(&row.match_type),
    })
}

/// Reads the site's OIDC settings into their protocol shape.
///
/// A site without a row ships `None` rather than a disabled `OidcConfig`: the
/// bundle is fingerprinted over its own encoding, so emitting a defaulted
/// message for every site would change the hash of every site that has never
/// touched OIDC and push a full re-sync on upgrade. `enabled` is passed through
/// as stored — the API refuses to enable a gate with missing credentials, so
/// there is no second opinion to give here.
///
/// A row whose JSON columns cannot be decoded ships disabled with a warning,
/// matching `basic_auth_to_proto`: unreadable settings must not fail the whole
/// bundle and lock the site out.
pub(super) fn oidc_to_proto(
    row: Option<&site_oidc::Model>,
    provider: Option<&oidc_provider::Model>,
) -> Option<OidcConfig> {
    let row = row?;
    let disabled = || {
        Some(OidcConfig {
            enabled: false,
            ..OidcConfig::default()
        })
    };
    // Which ways in the site offers. An unknown value is a row a newer build
    // wrote; refusing to guess is the safe reading, and it ships disabled.
    let auth_mode = match site_oidc_model::AuthMode::parse(&row.auth_mode) {
        Some(mode) => mode,
        None => {
            tracing::warn!(
                site_id = %row.site_id,
                auth_mode = %row.auth_mode,
                "oidc auth_mode is unknown; shipping the gate disabled"
            );
            return disabled();
        },
    };
    // The provider is only required by the modes that use it. A `local` site
    // signs visitors in against an account on this deployment, so a missing
    // provider is not an incomplete configuration there — and requiring one
    // would make the mode unusable.
    //
    // A missing provider that the mode *does* need means the site cannot
    // authenticate anyone at all (the row predates the choice, or the foreign
    // key was `SET NULL` by a delete), so the gate ships disabled rather than
    // half-built.
    if auth_mode.allows_oidc() && provider.is_none() {
        if row.enabled {
            tracing::warn!(
                site_id = %row.site_id,
                "oidc provider is missing; shipping the gate disabled"
            );
        }
        return disabled();
    }
    // The fields the provider contributes, empty when there is no provider —
    // the plugin only reads them on the flows that have one.
    let (scopes, provider_usable, issuer, client_id, client_secret) =
        match provider {
            Some(provider) => {
                let scopes = match site_oidc_api::decode_scopes(
                    &provider.scopes,
                ) {
                    Ok(scopes) => scopes,
                    Err(error) => {
                        tracing::warn!(
                            site_id = %row.site_id,
                            provider_id = %provider.id,
                            error = %error,
                            "oidc scopes are unreadable; shipping the gate disabled"
                        );
                        return disabled();
                    },
                };
                let usable = provider.enabled
                    && !provider.issuer.trim().is_empty()
                    && !provider.client_id.trim().is_empty();
                (
                    scopes,
                    usable,
                    provider.issuer.clone(),
                    provider.client_id.clone(),
                    provider.client_secret.clone(),
                )
            },
            None => (
                Vec::new(),
                true,
                String::new(),
                String::new(),
                String::new(),
            ),
        };
    let claims_to_headers = match site_oidc_api::decode_claims(
        &row.claims_to_headers,
    ) {
        Ok(claims) => claims,
        Err(error) => {
            tracing::warn!(
                site_id = %row.site_id,
                error = %error,
                "oidc claims_to_headers are unreadable; shipping the gate disabled"
            );
            return disabled();
        },
    };
    let access_rules = match site_oidc_api::decode_access_rules(
        &row.access_rules,
    ) {
        Ok(rules) => rules,
        Err(error) => {
            tracing::warn!(
                site_id = %row.site_id,
                error = %error,
                "oidc access_rules are unreadable; shipping the gate disabled"
            );
            return disabled();
        },
    };
    // The API refuses to enable a gate without its required fields, but a row
    // can also be written straight into the database (or predate a validation
    // rule). An enabled gate that the plugin cannot build would leave the site
    // with no authentication at all, which is worse than the outage it avoids,
    // so the same fields are checked here and a broken row ships disabled —
    // exactly what `basic_auth_to_proto` does with an undecodable credential
    // list.
    let cookie_secret_ok = row.cookie_secret.chars().count()
        >= site_oidc_api::MIN_COOKIE_SECRET_LEN;
    // The session key is needed by both flows (each seals its own session with
    // it), so it is required regardless of the mode.
    let usable = cookie_secret_ok && provider_usable;
    // An enforcing mode with no rules denies everyone; the API refuses to
    // store it, so reaching here means the row was written directly. Shipping
    // it would lock the site out with no way back through the dashboard.
    let mode = site_oidc_model::AccessMode::parse(&row.access_mode);
    let mode_is_usable = match mode {
        Some(site_oidc_model::AccessMode::AllowAll) => true,
        Some(_) => !access_rules.is_empty(),
        // An unknown mode is a value a newer build wrote. Enforcing nothing is
        // the safe reading: the alternative would be to guess at a permission.
        None => {
            tracing::warn!(
                site_id = %row.site_id,
                access_mode = %row.access_mode,
                "oidc access_mode is unknown; shipping the gate disabled"
            );
            false
        },
    };
    if row.enabled && !(usable && mode_is_usable) {
        tracing::warn!(
            site_id = %row.site_id,
            "oidc settings are incomplete; shipping the gate disabled"
        );
    }
    Some(OidcConfig {
        enabled: row.enabled && usable && mode_is_usable,
        issuer,
        client_id,
        client_secret,
        cookie_secret: row.cookie_secret.clone(),
        redirect_path: row.redirect_path.clone(),
        logout_path: row.logout_path.clone(),
        redirect_url: row.redirect_url.clone(),
        scopes,
        cookie_name: row.cookie_name.clone(),
        // The plugin rejects a session TTL under a minute and would then fail to
        // build, taking the whole gate down; a zero or negative stored value (only
        // reachable by writing the row directly) falls back to the default instead.
        session_ttl_seconds: if row.session_ttl_seconds
            < site_oidc_api::MIN_SESSION_TTL_SECONDS
        {
            site_oidc_api::DEFAULT_SESSION_TTL_SECONDS as u32
        } else {
            row.session_ttl_seconds as u32
        },
        claims_to_headers: claims_to_headers
            .into_iter()
            .map(|claim| OidcHeaderClaim {
                claim: claim.claim,
                header: claim.header,
            })
            .collect(),
        access_mode: row.access_mode.clone(),
        access_rules: access_rules
            .into_iter()
            .map(|rule| OidcAccessRule {
                claim: rule.claim,
                operator: rule.operator,
                value: rule.value,
            })
            .collect(),
        auth_mode: row.auth_mode.clone(),
        path: row.path.clone(),
        match_type: path_match_type(&row.match_type),
    })
}
