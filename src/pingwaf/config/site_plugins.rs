//! Site-level transport, AI files, substitution and image settings.

use pingap_config::PluginConf;
use pingwaf_agent::cache::{ResponseReplaceConfig, SslConfig};
use std::collections::HashMap;
use tracing::warn;

use crate::pingwaf::LOG_TARGET;

/// Builds the per-site plugins that enforce TLS postures outside the WAF
/// plugin, and returns their names in the order they should run.
///
/// Both postures are per-site settings, so each site gets its own plugin
/// instance; the instance name carries the site id to keep them apart.
pub(super) fn site_posture_plugins(
    site_id: &str,
    ssl: Option<&SslConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let mut names = Vec::new();
    let Some(ssl) = ssl.filter(|ssl| ssl.enabled) else {
        return names;
    };

    // `max-age=0` would tell browsers to stop honouring HSTS, which is the
    // opposite of what the switch means — treat it as "not configured".
    if ssl.hsts_enabled && ssl.hsts_max_age > 0 {
        let name = format!("{site_id}_hsts");
        let mut conf = PluginConf::new();
        conf.insert(
            "category".to_string(),
            toml::Value::String("response_headers".to_string()),
        );
        conf.insert(
            "add_headers".to_string(),
            toml::Value::Array(vec![toml::Value::String(format!(
                "Strict-Transport-Security: max-age={}",
                ssl.hsts_max_age
            ))]),
        );
        plugins.insert(name.clone(), conf);
        names.push(name);
    }

    // The redirect plugin compares the request's TLS state against the
    // desired one, so sharing a location between :80 and :443 is safe — only
    // the plaintext listener redirects.
    if ssl.always_use_https {
        let name = format!("{site_id}_https");
        let mut conf = PluginConf::new();
        conf.insert(
            "category".to_string(),
            toml::Value::String("redirect".to_string()),
        );
        conf.insert("http_to_https".to_string(), toml::Value::Boolean(true));
        conf.insert("status".to_string(), toml::Value::Integer(301));
        plugins.insert(name.clone(), conf);
        names.push(name);
    }

    names
}

/// Builds the `mock` plugins that serve the site's generated robots.txt and
/// llms.txt, and returns their names.
///
/// The bodies are rendered by the control plane at configuration-build time;
/// this only wires them into an exact-path `mock` instance, which answers the
/// matching request before the origin is contacted. Empty bodies mean "do not
/// serve the file" and register nothing.
pub(super) fn site_ai_file_plugins(
    site_id: &str,
    ai: Option<&pingwaf_agent::cache::AiCrawlConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let Some(ai) = ai else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for (suffix, path, body) in [
        ("robots", "/robots.txt", ai.robots_body.as_str()),
        ("llms", "/llms.txt", ai.llms_body.as_str()),
    ] {
        if body.trim().is_empty() {
            continue;
        }
        let name = format!("{site_id}_ai_{suffix}");
        let mut conf = PluginConf::new();
        conf.insert(
            "category".to_string(),
            toml::Value::String("mock".to_string()),
        );
        conf.insert("path".to_string(), toml::Value::String(path.to_string()));
        conf.insert("data".to_string(), toml::Value::String(body.to_string()));
        conf.insert("status".to_string(), toml::Value::Integer(200));
        conf.insert(
            "headers".to_string(),
            toml::Value::Array(vec![
                toml::Value::String(
                    "Content-Type: text/plain; charset=utf-8".to_string(),
                ),
                toml::Value::String(format!(
                    "Cache-Control: public, max-age={}",
                    ai.cache_max_age
                )),
            ]),
        );
        plugins.insert(name.clone(), conf);
        names.push(name);
    }
    names
}

/// Builds the site's `sub_filter` plugin — the data-plane half of the control
/// plane's `sites.response_replace` policy — and returns its name.
///
/// Deliberately not folded into [`site_posture_plugins`]: that function returns
/// early for a site without TLS, which would silently drop the replacement for
/// every plain-HTTP site.
///
/// The config keys are the ones `pingap-plugin/src/sub_filter.rs` reads:
/// `path` (regex the request path must match), `status_codes` (a
/// comma-separated list) and `filters` (rule strings, each
/// `sub_filter '<pattern>' '<replacement>' [flags]`). The `g` flag is always
/// stated so a body replacement applies to every occurrence — without it the
/// plugin replaces only the first one.
///
/// Known limitation: the plugin buffers and rewrites the body bytes without
/// decompressing them, so a response the origin sent with
/// `content-encoding: gzip` (or br/zstd) is inspected in its compressed form —
/// the pattern does not match, nothing is replaced, and the body is still
/// re-sent chunked because the plugin already dropped `Content-Length`. The
/// control plane cannot compensate for that from here.
pub(super) fn site_response_replace_plugin(
    site_id: &str,
    policy: Option<&ResponseReplaceConfig>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Vec<String> {
    let Some(policy) = policy.filter(|policy| !policy.rules.is_empty()) else {
        return Vec::new();
    };

    let filters: Vec<toml::Value> = policy
        .rules
        .iter()
        .map(|rule| {
            // `subs_filter` compiles the pattern as a regex, `sub_filter`
            // matches it literally — the two directives the plugin knows.
            let directive = if rule.is_regex {
                "subs_filter"
            } else {
                "sub_filter"
            };
            toml::Value::String(format!(
                "{directive} '{}' '{}' g",
                rule.pattern, rule.replacement
            ))
        })
        .collect();

    let mut conf = PluginConf::new();
    conf.insert(
        "category".to_string(),
        toml::Value::String("sub_filter".to_string()),
    );
    // An empty `path` in the plugin means "every path"; stating it anyway would
    // be misleading in the generated config, so it is left out.
    if !policy.path.trim().is_empty() {
        conf.insert(
            "path".to_string(),
            toml::Value::String(policy.path.trim().to_string()),
        );
    }
    // Same for the status filter: absent = all status codes.
    //
    // Sorted and deduplicated here as well as on the write path
    // (`api::sites::normalise_response_replace`): a policy stored before that
    // normalisation existed would otherwise render as `200,200,201` in the
    // generated config, and the agent keys its plugin instances on a hash of
    // this string, so the same policy would look like two different plugins.
    if !policy.status_codes.is_empty() {
        let mut codes = policy.status_codes.clone();
        codes.sort_unstable();
        codes.dedup();
        conf.insert(
            "status_codes".to_string(),
            toml::Value::String(
                codes
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        );
    }
    conf.insert("filters".to_string(), toml::Value::Array(filters));

    // One instance per site: the rules are the site's, so a shared instance
    // would apply one site's text to another's responses.
    let name = format!("{site_id}_sub_filter");
    plugins.insert(name.clone(), conf);
    vec![name]
}

/// The `image_optim` plugin for one site, when the site enabled it.
///
/// The plugin is part of `pingap-imageoptim`, which is compiled in only with
/// the `imageoptim` feature. A binary without it must not pretend to optimize:
/// the site policy is still accepted by the control plane (one binary can be
/// newer than another), and this build says so once per site instead of
/// silently doing nothing.
#[cfg(feature = "imageoptim")]
pub(super) fn site_image_optim_plugin(
    site_id: &str,
    policy: Option<&pingwaf_agent::cache::ImageOptimization>,
    plugins: &mut HashMap<String, PluginConf>,
) -> Option<String> {
    let policy = policy.filter(|policy| policy.enabled)?;
    if policy.formats.is_empty() {
        warn!(target: LOG_TARGET,
            site = %site_id,
            "image optimization is enabled without an output format; responses are left untouched"
        );
        return None;
    }
    let name = format!("{site_id}_image_optim");
    let mut conf = PluginConf::new();
    conf.insert(
        "category".to_string(),
        toml::Value::String("image_optim".to_string()),
    );
    // The plugin only converts to a format the request's Accept header lists;
    // the order here is the preference order it walks.
    conf.insert(
        "output_types".to_string(),
        toml::Value::String(policy.formats.join(",")),
    );
    conf.insert(
        "png_quality".to_string(),
        toml::Value::Integer(policy.png_quality as i64),
    );
    conf.insert(
        "jpeg_quality".to_string(),
        toml::Value::Integer(policy.jpeg_quality as i64),
    );
    conf.insert(
        "avif_quality".to_string(),
        toml::Value::Integer(policy.avif_quality as i64),
    );
    conf.insert(
        "webp_quality".to_string(),
        toml::Value::Integer(policy.webp_quality as i64),
    );
    conf.insert(
        "avif_speed".to_string(),
        toml::Value::Integer(policy.avif_speed as i64),
    );
    plugins.insert(name.clone(), conf);
    Some(name)
}

#[cfg(not(feature = "imageoptim"))]
pub(super) fn site_image_optim_plugin(
    site_id: &str,
    policy: Option<&pingwaf_agent::cache::ImageOptimization>,
    _plugins: &mut HashMap<String, PluginConf>,
) -> Option<String> {
    if policy.is_some_and(|policy| policy.enabled) {
        warn!(target: LOG_TARGET,
            site = %site_id,
            "image optimization is enabled for this site, but this binary was built without the `imageoptim` feature; responses are left untouched"
        );
    }
    None
}
