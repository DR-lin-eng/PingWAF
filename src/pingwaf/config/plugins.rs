//! Build the shared plugin registry and the ordered request chain for a site.

use pingap_config::PluginConf;
use pingwaf_agent::cache::CachedRules;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use super::oidc::site_oidc_plugin;
use super::site_plugins::{
    site_ai_file_plugins, site_image_optim_plugin, site_posture_plugins,
    site_response_replace_plugin,
};
use pingwaf_agent::cache::SiteRules;

/// Name under which the WAF plugin is registered and referenced from
/// every generated location.
const WAF_PLUGIN_NAME: &str = "pingwaf:waf";

/// Name under which the edge cache plugin is registered. One process-wide
/// instance serves every site: the plugin resolves each host's cache rules
/// from the agent's rule cache, so wiring it into the locations is all the
/// data plane needs to actually cache.
pub(super) const CACHE_PLUGIN_NAME: &str = "pingwaf:cache";

/// Name under which the CC/challenge plugin is registered. Like the WAF and
/// cache plugins it resolves per-site settings from the agent's rule cache;
/// it also serves the challenge verify endpoint, which every site needs
/// whenever a WAF, IP or geo rule answers with a challenge.
const CHALLENGE_PLUGIN_NAME: &str = "pingwaf:challenge";

/// Name under which the rewrite plugin is registered. It rewrites request
/// and response headers/paths/bodies per the site's rewrite rules, resolved
/// from the agent's rule cache at request time.
pub(super) const REWRITE_PLUGIN_NAME: &str = "pingwaf:rewrite";

/// Name under which the custom error page plugin is registered. It replaces
/// upstream error responses with the site's configured pages (falling back to
/// the built-in PingWAF pages); plugin-generated responses such as WAF blocks
/// answer early and never reach its response phase.
const ERROR_PAGE_PLUGIN_NAME: &str = "pingwaf:error_page";

/// Hard ceiling for the withheld-body stage. Mirrors
/// DEFERRED_BODY_MAX_STAGE_SECS in pingap-plugin/src/waf.rs: the plugin
/// clamps to this ceiling itself, so a configuration stating a larger value
/// would only hide the effective one.
const WAF_BODY_STAGE_MAX_SECS: u64 = 30;

/// Default withheld-body stage timeout, matching the plugin default so a
/// generated configuration and an operator-written one agree.
const WAF_BODY_STAGE_DEFAULT_SECS: u64 = 30;

/// Resolves the `body_stage_timeout_secs` value written into the generated
/// WAF plugin conf: `min(site downstream read timeout, 30s)`, with unset
/// meaning 30s. That is the rule the plugin applies when the key is absent
/// (pingap-plugin/src/waf.rs, the reader of `body_stage_timeout_secs`).
///
/// This is the fallback for body inspection. A site's explicit WAF
/// staging limit takes precedence. Gateway routes skip staging entirely.
///
/// The value is whole seconds and the lower bound is 1s, not 0: the plugin
/// reads 0 as "do not withhold the body at all", which is not the intended
/// meaning of a sub-second site timeout (audit R-06). A `Duration` below one
/// second therefore states 1s — the shortest stage the plugin can honour —
/// rather than silently switching body buffering off, and a zero timeout falls
/// into the same floor instead of disabling the WAF's body inspection.
pub(super) fn waf_body_stage_timeout_secs(
    site_read_timeout: Option<Duration>,
) -> i64 {
    site_read_timeout
        .unwrap_or(Duration::from_secs(WAF_BODY_STAGE_DEFAULT_SECS))
        .as_secs()
        .clamp(1, WAF_BODY_STAGE_MAX_SECS) as i64
}

/// Whether a site carries any cache policy at all: an enabled explicit rule,
/// or an enabled extension-based category. The category alone must enable the
/// plugin — it compiles into rules of its own, and the old check ignored it, so
/// a site configured only through the classification presets never cached.
fn site_has_cache_policy(site: &pingwaf_agent::cache::SiteRules) -> bool {
    if site.cache_rules.iter().any(|rule| rule.enabled) {
        return true;
    }
    site.cache_settings
        .as_ref()
        .and_then(|settings| settings.type_policy.as_ref())
        .is_some_and(|policy| {
            policy.iter().any(|category| {
                category.enabled && !category.extensions.is_empty()
            })
        })
}

pub(super) struct Plugins {
    pub registry: HashMap<String, PluginConf>,
    common: Vec<String>,
    cache: Option<String>,
}

impl Plugins {
    pub(super) fn new(cached: &CachedRules, cache_dir: &Path) -> Self {
        // The cache plugin carries no per-site settings of its own — rules,
        // namespaces and quotas all flow from the agent's rule cache at request
        // time. It only earns a slot in the config when some site actually has
        // cache rules; for the rest it would be dead weight.
        let has_cache_rules = cached
            .sites
            .values()
            .any(|site| site_has_cache_policy(site));
        // The WAF plugin is referenced from every location: this is what makes
        // the data plane enforce rules and emit access/security events.
        let mut plugins: HashMap<String, PluginConf> = HashMap::new();
        let mut waf_conf = PluginConf::new();
        waf_conf.insert(
            "category".to_string(),
            toml::Value::String("waf".to_string()),
        );
        // The withheld-body stage deadline sits on the request path, so the
        // generated configuration states it instead of leaving the value
        // implicit. 30s is the effective value today: the plugin mirrors the
        // site downstream_read_timeout but hard-caps it at 30s, and the control
        // plane exposes no site-level downstream timeout yet (the generated
        // listeners use pingap defaults). Exposing one later only has to feed
        // waf_body_stage_timeout_secs below.
        // The plugin-level base engine answers for a site whose per-site WAF
        // config is absent; the documented fallback for that case is monitor, and
        // leaving the mode unset made `parse_mode("")` fail closed (block). The
        // control plane's aggregate rule-mode derivation can still pick block for
        // a site with block rules, and an explicit block still blocks.
        waf_conf.insert(
            "mode".to_string(),
            toml::Value::String("monitor".to_string()),
        );
        waf_conf.insert(
            "body_stage_timeout_secs".to_string(),
            toml::Value::Integer(waf_body_stage_timeout_secs(None)),
        );
        plugins.insert(WAF_PLUGIN_NAME.to_string(), waf_conf);
        plugins.insert(
            CHALLENGE_PLUGIN_NAME.to_string(),
            toml::from_str::<PluginConf>(r###"category = "challenge""###)
                .unwrap_or_default(),
        );
        plugins.insert(
            REWRITE_PLUGIN_NAME.to_string(),
            toml::from_str::<PluginConf>(r###"category = "rewrite""###)
                .unwrap_or_default(),
        );
        plugins.insert(
            ERROR_PAGE_PLUGIN_NAME.to_string(),
            toml::from_str::<PluginConf>(r###"category = "error_page""###)
                .unwrap_or_default(),
        );
        // The cache master switch gates everything: with it off the data plane
        // never sees a cache plugin, regardless of the rules any site carries.
        let global_cache = cached.global_cache.clone().unwrap_or_default();
        let cache_enabled = has_cache_rules && global_cache.master_enabled();
        if cache_enabled {
            let mut cache_conf = PluginConf::new();
            cache_conf.insert(
                "category".to_string(),
                toml::Value::String("cache".to_string()),
            );
            // The disk budget rides on the directory URL (`FileCacheParams`
            // parses `?max_size=`): pingora's `ensure_disk_space` then evicts by
            // LRU across every namespace sharing the backend. `0` = unlimited.
            let directory = match global_cache.max_space_mb() {
                0 => cache_dir.to_string_lossy().to_string(),
                space_mb => {
                    format!(
                        "{}?max_size={space_mb}mb",
                        cache_dir.to_string_lossy()
                    )
                },
            };
            cache_conf.insert(
                "directory".to_string(),
                toml::Value::String(directory),
            );
            // pingora's default 1MB ceiling silently refuses to cache anything
            // larger (the response header stage rejects it before the body ever
            // fills). Magento-style merged JS/CSS bundles run several MB and are
            // exactly the assets caching exists for, so the ceiling is raised
            // here. `ByteSize` parses decimal units — the 16 MiB default is
            // 16_000_000 bytes, comfortably above a ~10MB bundle. Actual disk
            // usage stays bounded by each site's `disk_quota_mb` and the LRU
            // eviction manager.
            cache_conf.insert(
                "max_file_size".to_string(),
                toml::Value::String(format!(
                    "{}mb",
                    global_cache.max_file_size_mb()
                )),
            );
            // A rule without an explicit edge TTL falls back to this floor;
            // `0` (the default) keeps the old behaviour of no fallback at all.
            let default_ttl = global_cache.default_edge_ttl_seconds();
            if default_ttl > 0 {
                cache_conf.insert(
                    "max_ttl".to_string(),
                    toml::Value::String(format!("{default_ttl}s")),
                );
            }
            plugins.insert(CACHE_PLUGIN_NAME.to_string(), cache_conf);
        }
        let location_plugins: Vec<String> = vec![
            WAF_PLUGIN_NAME.to_string(),
            CHALLENGE_PLUGIN_NAME.to_string(),
            REWRITE_PLUGIN_NAME.to_string(),
            ERROR_PAGE_PLUGIN_NAME.to_string(),
        ];
        // The cache is kept out of `location_plugins` so the per-site OIDC plugin
        // can be spliced in ahead of it: an authenticated gate behind the cache
        // could be bypassed by a cache hit. `WAF_PLUGIN_NAME` / `CHALLENGE` /
        // `REWRITE` / `ERROR_PAGE` stay in the vector because their order relative
        // to OIDC is fixed (see the assembly below).
        let cache_plugin = cache_enabled.then(|| CACHE_PLUGIN_NAME.to_string());

        Self {
            registry: plugins,
            common: location_plugins,
            cache: cache_plugin,
        }
    }

    pub(super) fn for_site(
        &mut self,
        site_id: &str,
        site: &SiteRules,
    ) -> Vec<String> {
        // The generated AI files run first: a `robots.txt` request must be
        // answered before the WAF inspects (and possibly logs or blocks) it.
        let mut site_plugins = site_ai_file_plugins(
            site_id,
            site.ai_crawl.as_ref(),
            &mut self.registry,
        );
        site_plugins.extend(self.common.clone());
        // OIDC sits after the rewrite (so its callback path is matched against
        // the address the browser asked for, which `original_uri` preserves)
        // and ahead of the cache (so a cache hit can never skip the gate).
        site_plugins.extend(site_oidc_plugin(
            site_id,
            site.oidc.as_ref(),
            &mut self.registry,
        ));
        if let Some(cache_plugin) = &self.cache {
            site_plugins.push(cache_plugin.clone());
        }
        // Image optimization runs after the cache. The plugin works at the
        // upstream stage, so what the cache stores is the variant the client
        // received; the plugin extends the cache key with the accepted image
        // formats in `handle_request`, so each variant has its own entry.
        site_plugins.extend(site_image_optim_plugin(
            site_id,
            site.cache_settings
                .as_ref()
                .and_then(|settings| settings.image_optimization.as_ref()),
            &mut self.registry,
        ));
        site_plugins.extend(site_posture_plugins(
            site_id,
            site.ssl_config.as_ref(),
            &mut self.registry,
        ));
        // Response body replacement: a separate instance per site, registered
        // only when the site actually configures a policy.
        site_plugins.extend(site_response_replace_plugin(
            site_id,
            site.response_replace.as_ref(),
            &mut self.registry,
        ));

        // Downstream compression negotiates the content encoding after
        // cache lookup, including for responses served from the cache.
        if site
            .cache_settings
            .as_ref()
            .is_some_and(|settings| settings.response_compression_enabled)
        {
            site_plugins.push("pingap:compression".to_string());
        }

        site_plugins
    }
}
