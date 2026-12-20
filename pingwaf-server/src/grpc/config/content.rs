//! Cache, image optimization, rewrites and error pages.

use super::*;

/// Turns a stored cache rule into its protocol representation.
///
/// `site_quota_mb` is the disk budget the agent enforces for the site; it is
/// carried on every rule because the budget is site-wide, and the agent applies
/// what it reads per hostname.
pub(super) fn cache_rule_to_proto(
    row: &cache_rules::Model,
    site_quota_mb: i32,
) -> CacheRule {
    CacheRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        match_expression: row.match_expression.clone(),
        edge_ttl_seconds: row.edge_ttl_seconds.max(0) as u32,
        browser_ttl_seconds: row.browser_ttl_seconds.max(0) as u32,
        disk_quota_mb: site_quota_mb.max(0) as u32,
        cache_eligible: row.cache_eligible,
        cache_key_headers: Vec::new(),
        respect_origin_headers: row.respect_origin,
        stale_while_revalidate_seconds: 0,
        enabled: row.enabled,
    }
}

/// Maps the site's cache-limit columns onto the proto message; `None` when
/// the site overrides nothing (no cap, no type map), which keeps old bundles
/// byte-identical.
pub(super) fn site_cache_settings_to_proto(
    site: &site::Model,
) -> Option<SiteCacheSettings> {
    let type_limits: Option<std::collections::HashMap<String, u32>> = site
        .cache_type_limits_mb
        .as_ref()
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .map(|limits: std::collections::HashMap<String, i32>| {
            limits
                .into_iter()
                .map(|(key, value)| (key, value.max(0) as u32))
                .collect()
        });
    let type_policy: Option<CacheTypePolicy> = site
        .cache_type_policy
        .as_ref()
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .map(cache_type_policy_to_proto);
    // The image policy rides on the same bundle message: it is a per-site
    // cache-adjacent setting, and an old agent ignores the new field.
    let image_optimization =
        image_optimization_to_proto(site.image_optimization.as_ref());
    if site.cache_max_file_size_mb.is_none()
        && type_limits.is_none()
        && type_policy.is_none()
        && image_optimization.is_none()
        && !site.response_compression_enabled
    {
        return None;
    }
    Some(SiteCacheSettings {
        max_file_size_mb: site
            .cache_max_file_size_mb
            .map(|value| value.max(0) as u32),
        type_max_file_size_mb: type_limits.unwrap_or_default(),
        type_policy,
        image_optimization,
        response_compression_enabled: site.response_compression_enabled,
    })
}

/// Maps the stored image-optimization JSON onto its proto message.
///
/// An unparsable document (hand-edited row, an old writer) is dropped rather
/// than failing the whole bundle: the site then keeps its originals.
pub(super) fn image_optimization_to_proto(
    value: Option<&serde_json::Value>,
) -> Option<pingwaf_proto::control_plane::ImageOptimization> {
    let value = value?;
    let policy: crate::api::cache::ImageOptimization =
        serde_json::from_value(value.clone()).ok()?;
    Some(pingwaf_proto::control_plane::ImageOptimization {
        enabled: policy.enabled,
        formats: policy.formats,
        png_quality: policy.png_quality,
        jpeg_quality: policy.jpeg_quality,
        avif_quality: policy.avif_quality,
        webp_quality: policy.webp_quality,
        avif_speed: policy.avif_speed,
    })
}

/// Converts the stored policy JSON into its proto form. `None` categories
/// (a partial policy written by an older writer) are skipped — the data
/// plane then leaves that family unmanaged.
pub(super) fn cache_type_policy_to_proto(
    policy: crate::api::cache::CacheTypePolicy,
) -> CacheTypePolicy {
    let category =
        |c: crate::api::cache::CacheTypeCategory| CacheTypeCategory {
            enabled: Some(c.enabled),
            edge_ttl_seconds: Some(c.edge_ttl_seconds),
            browser_ttl_seconds: Some(c.browser_ttl_seconds),
            extensions: c
                .extensions
                .into_iter()
                .map(|extension| extension.to_lowercase())
                .collect(),
        };
    CacheTypePolicy {
        web_assets: Some(category(policy.web_assets)),
        image: Some(category(policy.image)),
        media: Some(category(policy.media)),
        other: Some(category(policy.other)),
        html: Some(category(policy.html)),
    }
}

/// Converts a stored rewrite rule into its protocol representation.
pub(super) fn rewrite_rule_to_proto(row: &rewrite_rules::Model) -> RewriteRule {
    RewriteRule {
        id: row.id.to_string(),
        name: row.name.clone(),
        match_expression: row.condition_expr.clone(),
        direction: if row.direction == "response" { 1 } else { 0 },
        operations: parse_operations(&row.operations),
        enabled: row.enabled,
        priority: row.priority.max(0) as u32,
    }
}

/// Parses the stored operations JSON array into proto operations. The console
/// stores `{type, name, value}` objects whose semantics depend on the type
/// (pattern/replacement for `regex_replace_path` and `replace_body`); they
/// pass through verbatim so the data plane sees exactly what was configured.
pub(super) fn parse_operations(
    ops: &serde_json::Value,
) -> Vec<RewriteOperation> {
    let Some(items) = ops.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let r#type = obj
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if r#type.is_empty() {
                return None;
            }
            Some(RewriteOperation {
                r#type,
                name: obj
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                value: obj
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                // `replace_body` extras, stored by the console as plain
                // booleans; absent on older rows, which keeps the historical
                // literal match-all behaviour.
                is_regex: obj.get("is_regex").and_then(|v| v.as_bool()),
                greedy: obj.get("greedy").and_then(|v| v.as_bool()),
                status_code: obj
                    .get("status_code")
                    .and_then(|v| v.as_u64())
                    .map(|code| code as u32),
                preserve_query: obj
                    .get("preserve_query")
                    .and_then(|v| v.as_bool()),
            })
        })
        .collect()
}

/// Converts a stored error page into its protocol representation.
pub(super) fn error_page_to_proto(row: &error_pages::Model) -> CustomErrorPage {
    CustomErrorPage {
        id: row.id.to_string(),
        status_code: row.status_code.max(0) as u32,
        content_type: row.content_type.clone(),
        body_template: row.body_template.clone(),
        name: row.name.clone(),
        enabled: row.enabled,
        scope: row.scope.clone(),
    }
}
