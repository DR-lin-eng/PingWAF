//! Translate site OIDC settings into one visitor authentication plugin.

use pingap_config::PluginConf;
use pingwaf_agent::cache::OidcConfig;
use std::collections::HashMap;

/// Builds the per-site `oidc` plugin that gates the site behind an OpenID
/// Connect provider.
///
/// Every key is written out, including the empty ones, so the generated
/// configuration can be reconciled with the stored row key by key. The plugin
/// reads them with the same helpers the upstream plugin does, which is why the
/// types matter:
///
/// * `scopes` and `claims_to_headers` must be TOML **arrays of strings**
///   (`get_str_slice_conf` reads nothing else) — a joined string would silently
///   empty the scopes and the login would then be refused by the provider.
/// * `session_ttl` must be a **string** `"{n}s"`: `get_duration_conf` parses it
///   with `humantime`, which rejects a bare number and would fall back to the
///   12-hour default.
/// * `claims_to_headers` entries are `claim:Header-Name`, the format the plugin
///   splits on. A header name cannot contain `:` (the API rejects it), so the
///   split is unambiguous.
///
/// A site that has no OIDC, or has it switched off, gets no instance at all.
pub(super) fn site_oidc_plugin(
    site_id: &str,
    oidc: Option<&OidcConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let Some(oidc) = oidc.filter(|oidc| oidc.enabled) else {
        return Vec::new();
    };

    // Which ways in this site offers. The control plane parses and validates
    // it; an unreadable value here means a row written directly, and the safe
    // reading is the pre-local-accounts one.
    let auth_mode = oidc.auth_mode.trim();
    let allows_local = matches!(auth_mode, "local" | "both");
    let allows_oidc = !matches!(auth_mode, "local");

    let mut names = Vec::new();
    // A `local` site signs visitors in at its own login page; the provider's
    // plugin would only sit unused in the chain, and building it would demand
    // credentials the site does not have.
    if allows_local {
        let mut visitor = PluginConf::new();
        visitor.insert(
            "category".to_string(),
            toml::Value::String("visitor_auth".to_string()),
        );
        // The same secret the OIDC session uses: one secret per site to
        // rotate, with a domain separator keeping the two keys distinct.
        visitor.insert(
            "cookie_secret".to_string(),
            toml::Value::String(oidc.cookie_secret.clone()),
        );
        // On a `both` site this plugin is first in the chain, so the provider's
        // paths have to be handed over explicitly — a gated callback is a login
        // that can never complete, and an unrecognised OIDC session sends a
        // signed-in visitor back to the local form on every request.
        if allows_oidc {
            let delegated = vec![
                toml::Value::String(oidc.redirect_path.clone()),
                toml::Value::String(oidc.logout_path.clone()),
            ];
            visitor.insert(
                "delegated_paths".to_string(),
                toml::Value::Array(delegated),
            );
            visitor.insert(
                "oidc_cookie_name".to_string(),
                toml::Value::String(oidc.cookie_name.clone()),
            );
            // `both` puts this gate first: outside the OIDC scope it must
            // step aside exactly like the OIDC plugin does.
            if !oidc.path.is_empty() {
                visitor.insert(
                    "scope_path".to_string(),
                    toml::Value::String(oidc.path.clone()),
                );
                visitor.insert(
                    "scope_match_type".to_string(),
                    toml::Value::String(oidc.match_type.clone()),
                );
            }
        }
        let name = format!("{site_id}_visitor_auth");
        plugins.insert(name.clone(), visitor);
        names.push(name);
    }
    if !allows_oidc {
        return names;
    }

    let mut conf = PluginConf::new();
    conf.insert(
        "category".to_string(),
        toml::Value::String("oidc".to_string()),
    );
    conf.insert(
        "issuer".to_string(),
        toml::Value::String(oidc.issuer.clone()),
    );
    conf.insert(
        "client_id".to_string(),
        toml::Value::String(oidc.client_id.clone()),
    );
    conf.insert(
        "client_secret".to_string(),
        toml::Value::String(oidc.client_secret.clone()),
    );
    conf.insert(
        "cookie_secret".to_string(),
        toml::Value::String(oidc.cookie_secret.clone()),
    );
    conf.insert(
        "redirect_path".to_string(),
        toml::Value::String(oidc.redirect_path.clone()),
    );
    conf.insert(
        "logout_path".to_string(),
        toml::Value::String(oidc.logout_path.clone()),
    );
    // Empty = the whole site. The plugin skips login on paths outside it,
    // after handling its own callback/logout paths.
    conf.insert("path".to_string(), toml::Value::String(oidc.path.clone()));
    conf.insert(
        "match_type".to_string(),
        toml::Value::String(oidc.match_type.clone()),
    );
    conf.insert(
        "redirect_url".to_string(),
        toml::Value::String(oidc.redirect_url.clone()),
    );
    conf.insert(
        "scopes".to_string(),
        toml::Value::Array(
            oidc.scopes
                .iter()
                .map(|scope| toml::Value::String(scope.clone()))
                .collect(),
        ),
    );
    conf.insert(
        "cookie_name".to_string(),
        toml::Value::String(oidc.cookie_name.clone()),
    );
    conf.insert(
        "session_ttl".to_string(),
        toml::Value::String(format!("{}s", oidc.session_ttl_seconds)),
    );
    conf.insert(
        "claims_to_headers".to_string(),
        toml::Value::Array(
            oidc.claims_to_headers
                .iter()
                .map(|claim| {
                    toml::Value::String(format!(
                        "{}:{}",
                        claim.claim, claim.header
                    ))
                })
                .collect(),
        ),
    );
    // Access rules are what decide whether a signed-in visitor may enter.
    // They are passed as `claim:operator:value` triples — the plugin splits
    // on ':' and the API already refuses a claim containing one, so the
    // split is unambiguous. `exists` carries no value and is written as a
    // bare `claim:exists`.
    conf.insert(
        "access_mode".to_string(),
        toml::Value::String(oidc.access_mode.clone()),
    );
    // Which ways in the site offers. Passed through verbatim: an empty value
    // (a config written before the field existed) is read by the plugin as
    // `oidc`, which is the behaviour those sites already had.
    conf.insert(
        "auth_mode".to_string(),
        toml::Value::String(oidc.auth_mode.clone()),
    );
    conf.insert(
        "access_rules".to_string(),
        toml::Value::Array(
            oidc.access_rules
                .iter()
                .map(|rule| {
                    toml::Value::String(if rule.value.is_empty() {
                        format!("{}:{}", rule.claim, rule.operator)
                    } else {
                        format!(
                            "{}:{}:{}",
                            rule.claim, rule.operator, rule.value
                        )
                    })
                })
                .collect(),
        ),
    );

    // One instance per site: the session cookie is sealed with the site's
    // secret and the claims go to that site's upstream only.
    let name = format!("{site_id}_oidc");
    plugins.insert(name.clone(), conf);
    names.push(name);
    names
}
