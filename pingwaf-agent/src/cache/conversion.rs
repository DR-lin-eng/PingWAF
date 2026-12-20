//! Map gRPC policy bundles to the local, serializable representation.

use super::*;

impl RuleCache {
    /// Convert a proto RuleBundle into local SiteRules.
    ///
    /// `top_level_groups` carries the deduplicated `SiteConfig.ip_groups` of a
    /// compact bundle; a legacy bundle carries its own `ip_groups` and leaves
    /// the map empty.
    pub(super) fn convert_bundle(
        bundle: &proto::RuleBundle,
        top_level_groups: &HashMap<String, Vec<String>>,
    ) -> SiteRules {
        let resolved_groups = if bundle.ip_group_keys.is_empty() {
            bundle
                .ip_groups
                .iter()
                .map(|group| SiteIpGroup {
                    group_key: group.group_key.clone(),
                    ip_ranges: group.ip_ranges.clone(),
                })
                .collect()
        } else {
            bundle
                .ip_group_keys
                .iter()
                .map(|key| SiteIpGroup {
                    group_key: key.clone(),
                    ip_ranges: top_level_groups
                        .get(key)
                        .cloned()
                        .unwrap_or_default(),
                })
                .collect()
        };
        SiteRules {
            site_id: Arc::from(bundle.site_id.as_str()),
            domain: Arc::from(""), // Will be set from Site if available
            alternate_domains: Vec::new(),
            // Set from the owning `Site` in `update_from_site_config`.
            status: default_site_status(),
            downstream_timeout_secs: default_downstream_timeout_secs(),
            waf_config: bundle.waf.as_ref().map(Self::convert_waf_config),
            ip_groups: resolved_groups,
            rate_limit_rules: bundle
                .rate_limit_rules
                .iter()
                .map(Self::convert_rate_limit_rule)
                .collect(),
            ip_access_rules: bundle
                .ip_access_rules
                .iter()
                .map(|rule| {
                    Self::convert_ip_access_rule(rule, top_level_groups)
                })
                .collect(),
            geo_config: bundle.geo.as_ref().map(Self::convert_geo_config),
            cache_rules: bundle
                .cache_rules
                .iter()
                .map(Self::convert_cache_rule)
                .collect(),
            challenge_config: bundle
                .challenge
                .as_ref()
                .map(Self::convert_challenge_config),
            rewrite_rules: bundle
                .rewrite_rules
                .iter()
                .map(Self::convert_rewrite_rule)
                .collect(),
            error_pages: bundle
                .error_pages
                .iter()
                .map(Self::convert_error_page)
                .collect(),
            ssl_config: bundle.ssl.as_ref().map(Self::convert_ssl_config),
            upstreams: bundle
                .upstreams
                .iter()
                .map(Self::convert_upstream_config)
                .collect(),
            routes: bundle
                .routes
                .iter()
                .map(Self::convert_route_config)
                .collect(),
            bot_protection: bundle
                .bot_protection
                .as_ref()
                .map(Self::convert_bot_protection),
            basic_auth: bundle
                .basic_auth
                .as_ref()
                .map(Self::convert_basic_auth),
            observation_mode: bundle.observation_mode,
            proxy_trust: ProxyTrustConfig::default(),
            forwarded_headers: None,
            cache_settings: bundle
                .cache_settings
                .as_ref()
                .map(Self::convert_site_cache_settings),
            response_replace: bundle
                .response_replace
                .as_ref()
                .map(Self::convert_response_replace),
            ai_crawl: bundle.ai_crawl.as_ref().map(Self::convert_ai_crawl),
            oidc: bundle.oidc.as_ref().map(Self::convert_oidc),
            // Carried as a mirror: the WAF plugin matches against the exact
            // paths the operator configured, there is no local reshaping.
            path_exceptions: bundle
                .path_exceptions
                .iter()
                .map(Self::convert_path_exception)
                .collect(),
        }
    }

    fn convert_path_exception(e: &proto::PathException) -> PathExceptionConfig {
        let match_type = proto::PathMatchType::try_from(e.match_type)
            .map(|mt| match mt {
                proto::PathMatchType::PathMatchExact => "exact",
                proto::PathMatchType::PathMatchWildcard => "wildcard",
                proto::PathMatchType::PathMatchRegex => "regex",
                // Unknown enum values (a newer control plane) degrade to the
                // proto default; a regex source string under prefix semantics
                // almost never matches, so the exception stops applying
                // rather than widening.
                _ => "prefix",
            })
            .unwrap_or("prefix");
        PathExceptionConfig {
            id: e.id.clone(),
            path: e.path.clone(),
            match_type: match_type.to_string(),
            skip_layers: e.skip_layers.clone(),
            enabled: e.enabled,
            log_hits: e.log_hits,
            note: e.note.clone(),
        }
    }

    pub(super) fn convert_global_cache(
        g: &proto::GlobalCacheSettings,
    ) -> GlobalCacheSettings {
        GlobalCacheSettings {
            max_file_size_mb: g.max_file_size_mb,
            max_space_mb: g.max_space_mb,
            master_enabled: g.master_enabled,
            default_edge_ttl_seconds: g.default_edge_ttl_seconds,
        }
    }

    pub(super) fn convert_log_settings(ls: &proto::LogSettings) -> LogSettings {
        LogSettings {
            skip_static_access_logs: ls.skip_static_access_logs,
            static_suffixes: ls.static_suffixes.clone(),
        }
    }

    pub(super) fn convert_site_cache_settings(
        s: &proto::SiteCacheSettings,
    ) -> SiteCacheSettings {
        SiteCacheSettings {
            max_file_size_mb: s.max_file_size_mb,
            type_max_file_size_mb: s.type_max_file_size_mb.clone(),
            type_policy: s.type_policy.as_ref().map(Self::convert_type_policy),
            image_optimization: s
                .image_optimization
                .as_ref()
                .map(Self::convert_image_optimization),
            response_compression_enabled: s.response_compression_enabled,
        }
    }

    fn convert_image_optimization(
        p: &proto::ImageOptimization,
    ) -> ImageOptimization {
        ImageOptimization {
            enabled: p.enabled,
            formats: p.formats.clone(),
            png_quality: p.png_quality,
            jpeg_quality: p.jpeg_quality,
            avif_quality: p.avif_quality,
            webp_quality: p.webp_quality,
            avif_speed: p.avif_speed,
        }
    }

    fn convert_type_policy(p: &proto::CacheTypePolicy) -> CacheTypePolicy {
        let category = |c: &proto::CacheTypeCategory| CacheTypeCategory {
            enabled: c.enabled.unwrap_or(false),
            edge_ttl_seconds: c.edge_ttl_seconds.unwrap_or(0),
            browser_ttl_seconds: c.browser_ttl_seconds.unwrap_or(0),
            extensions: c.extensions.clone(),
        };
        CacheTypePolicy {
            web_assets: p.web_assets.as_ref().map(category),
            image: p.image.as_ref().map(category),
            media: p.media.as_ref().map(category),
            other: p.other.as_ref().map(category),
            html: p.html.as_ref().map(category),
        }
    }

    fn convert_waf_config(w: &proto::WafConfig) -> WafConfig {
        WafConfig {
            crs_mode: w.crs_mode.clone(),
            enabled: w.enabled,
            mode: WafMode::from(w.mode),
            paranoia_level: w.paranoia_level,
            sqli_detection: w.sqli_detection,
            xss_detection: w.xss_detection,
            rce_detection: w.rce_detection,
            lfi_detection: w.lfi_detection,
            ssrf_detection: w.ssrf_detection,
            bot_detection: w.bot_detection,
            custom_rules: w
                .custom_rules
                .iter()
                .map(|r| WafRule {
                    id: Arc::from(r.id.as_str()),
                    name: Arc::from(r.name.as_str()),
                    description: r.description.clone(),
                    expression: r.expression.clone(),
                    action: WafAction::from(r.action),
                    severity: r.severity,
                    tags: r.tags.clone(),
                    enabled: r.enabled,
                    mode: WafMode::from(r.mode),
                    priority: r.priority,
                })
                .collect(),
            managed_overrides: w
                .managed_overrides
                .iter()
                .map(|o| RuleOverride {
                    rule_id: o.rule_id.clone(),
                    tag: o.tag.clone(),
                    action: WafAction::from(o.action),
                    enabled: o.enabled,
                })
                .collect(),
            ml_enabled: w.ml_enabled,
            ml_model_path: w.ml_model_path.clone(),
            ml_threshold: w.ml_threshold,
            anomaly_threshold: w.anomaly_threshold,
            // 0 means "unset" on the wire; keep the data-plane default.
            body_stage_timeout_secs: if w.body_stage_timeout_secs == 0 {
                30
            } else {
                w.body_stage_timeout_secs
            },
            auto_ban: w.auto_ban,
            llm_gateway_enabled: w.llm_gateway_enabled,
            random_path_cc: w
                .random_path_cc
                .as_ref()
                .filter(|p| p.valid())
                .cloned(),
            http_defense: w
                .http_defense
                .as_ref()
                .filter(|d| d.validate().is_ok())
                .cloned(),
            rule_exceptions: w.rule_exceptions.clone(),
            advanced_mode: w.advanced_mode,
            monitor_categories: w.monitor_categories.clone(),
            monitor_stacks: w.monitor_stacks.clone(),
            monitor_managed_rules: w.monitor_managed_rules.clone(),
        }
    }

    fn convert_rate_limit_rule(r: &proto::RateLimitRule) -> RateLimitRule {
        RateLimitRule {
            counting_mode: r.counting_mode,
            response_status_codes: r.response_status_codes.clone(),
            id: r.id.clone(),
            name: r.name.clone(),
            expression: r.expression.clone(),
            exception_expression: r.exception_expression.clone(),
            characteristics: r
                .characteristics
                .iter()
                .map(|c| {
                    format!(
                        "{:?}",
                        proto::RateLimitCharacteristics::try_from(*c)
                            .unwrap_or(
                            proto::RateLimitCharacteristics::RateLimitCharIp
                        )
                    )
                })
                .collect(),
            characteristic_params: r.characteristic_params.clone(),
            period_seconds: r.period_seconds,
            threshold: r.threshold,
            action: WafAction::from(r.action),
            mitigation_timeout_seconds: r.mitigation_timeout_seconds,
            enabled: r.counting_mode == 0 && r.enabled,
            response_enabled: r.counting_mode == 1 && r.response_enabled,
            priority: r.priority,
        }
    }

    fn convert_ip_access_rule(
        r: &proto::IpAccessRule,
        top_level_groups: &HashMap<String, Vec<String>>,
    ) -> IpAccessRule {
        let ip_ranges = if r.ip_ranges.is_empty() && !r.group_key.is_empty() {
            top_level_groups
                .get(&r.group_key)
                .cloned()
                .unwrap_or_default()
        } else {
            r.ip_ranges.clone()
        };
        IpAccessRule {
            id: r.id.clone(),
            name: r.name.clone(),
            ip_ranges,
            action: IpAccessAction::from(r.action),
            note: r.note.clone(),
            enabled: r.enabled,
            path: r.path.clone(),
            match_type: path_match_type(r.match_type),
        }
    }

    fn convert_geo_config(g: &proto::GeoConfig) -> GeoConfig {
        GeoConfig {
            enabled: g.enabled,
            blocked_countries: g.blocked_countries.clone(),
            allowed_countries: g.allowed_countries.clone(),
            blocked_asns: g.blocked_asns.clone(),
            block_unknown: g.block_unknown,
            action: WafAction::from(g.action),
            path: g.path.clone(),
            match_type: path_match_type(g.match_type),
        }
    }

    fn convert_cache_rule(c: &proto::CacheRule) -> CacheRule {
        CacheRule {
            id: c.id.clone(),
            name: c.name.clone(),
            match_expression: c.match_expression.clone(),
            edge_ttl_seconds: c.edge_ttl_seconds,
            browser_ttl_seconds: c.browser_ttl_seconds,
            disk_quota_mb: c.disk_quota_mb,
            cache_eligible: c.cache_eligible,
            cache_key_headers: c.cache_key_headers.clone(),
            respect_origin_headers: c.respect_origin_headers,
            stale_while_revalidate_seconds: c.stale_while_revalidate_seconds,
            enabled: c.enabled,
        }
    }

    fn convert_challenge_config(c: &proto::ChallengeConfig) -> ChallengeConfig {
        ChallengeConfig {
            enabled: c.enabled,
            under_attack_mode: c.under_attack_mode,
            adaptive_cc: c.adaptive_cc,
            url_cc: c.url_cc.clone(),
            default_level: ChallengeLevel::from(c.default_level),
            clearance_duration_seconds: c.clearance_duration_seconds,
            exempt_paths: c.exempt_paths.clone(),
            request_threshold: c.request_threshold,
            browser_integrity_check: c.browser_integrity_check,
            tls_fingerprint_check: c.tls_fingerprint_check,
            // Proto3 scalars default to 0, which is also how an older control
            // plane that predates these fields encodes them. Treat 0 as
            // "unset" so such a control plane keeps the historical behaviour
            // (difficulty 20, no adaptive headroom below the default) instead
            // of shipping a site that issues difficulty-0 challenges.
            base_difficulty: or_default(
                c.base_difficulty,
                DEFAULT_CHALLENGE_BASE_DIFFICULTY,
            ),
            max_difficulty: or_default(
                c.max_difficulty,
                DEFAULT_CHALLENGE_MAX_DIFFICULTY,
            )
            .max(or_default(
                c.base_difficulty,
                DEFAULT_CHALLENGE_BASE_DIFFICULTY,
            )),
            issue_limit_per_minute: or_default(
                c.issue_limit_per_minute,
                DEFAULT_CHALLENGE_ISSUE_LIMIT_PER_MINUTE,
            ),
            verify_limit_per_minute: or_default(
                c.verify_limit_per_minute,
                DEFAULT_CHALLENGE_VERIFY_LIMIT_PER_MINUTE,
            ),
        }
    }

    pub(super) fn convert_bot_protection(
        b: &proto::BotProtectionConfig,
    ) -> BotProtectionConfig {
        BotProtectionConfig {
            enabled: b.detectors_enabled.unwrap_or(b.enabled),
            action: WafAction::from(b.action),
            known_bots_whitelist: b.known_bots_whitelist.clone(),
            verified_bot_ranges: b.verified_bot_ranges.clone(),
            methods: BotMethods {
                ua_analysis: b.ua_analysis,
                js_detection: b.js_detection,
                tls_fingerprint: b.tls_fingerprint,
                behavioral_analysis: b.behavioral_analysis,
            },
            automation_exceptions: b.automation_exceptions.clone(),
            blocked_tls_fingerprints: b.blocked_tls_fingerprints.clone(),
            dns_verification_enabled: b.dns_verification_enabled,
        }
    }

    fn convert_basic_auth(b: &proto::BasicAuthConfig) -> BasicAuthConfig {
        BasicAuthConfig {
            enabled: b.enabled,
            realm: b.realm.clone(),
            credentials: b
                .credentials
                .iter()
                .map(|credential| BasicAuthCredential {
                    username: credential.username.clone(),
                    authorization: credential.authorization.clone(),
                })
                .collect(),
            delay_seconds: b.delay_seconds,
            hide_credentials: b.hide_credentials,
            path: b.path.clone(),
            match_type: path_match_type(b.match_type),
        }
    }

    pub(super) fn convert_oidc(c: &proto::OidcConfig) -> OidcConfig {
        OidcConfig {
            enabled: c.enabled,
            issuer: c.issuer.clone(),
            client_id: c.client_id.clone(),
            client_secret: c.client_secret.clone(),
            cookie_secret: c.cookie_secret.clone(),
            redirect_path: c.redirect_path.clone(),
            logout_path: c.logout_path.clone(),
            redirect_url: c.redirect_url.clone(),
            scopes: c.scopes.clone(),
            cookie_name: c.cookie_name.clone(),
            session_ttl_seconds: c.session_ttl_seconds,
            claims_to_headers: c
                .claims_to_headers
                .iter()
                .map(|claim| OidcHeaderClaim {
                    claim: claim.claim.clone(),
                    header: claim.header.clone(),
                })
                .collect(),
            access_mode: c.access_mode.clone(),
            access_rules: c
                .access_rules
                .iter()
                .map(|rule| OidcAccessRule {
                    claim: rule.claim.clone(),
                    operator: rule.operator.clone(),
                    value: rule.value.clone(),
                })
                .collect(),
            auth_mode: c.auth_mode.clone(),
            path: c.path.clone(),
            match_type: path_match_type(c.match_type),
        }
    }

    fn convert_rewrite_rule(r: &proto::RewriteRule) -> RewriteRule {
        RewriteRule {
            id: r.id.clone(),
            name: r.name.clone(),
            match_expression: r.match_expression.clone(),
            direction: RewriteDirection::from(r.direction),
            operations: r
                .operations
                .iter()
                .map(|o| RewriteOperation {
                    op_type: o.r#type.clone(),
                    name: o.name.clone(),
                    value: o.value.clone(),
                    is_regex: o.is_regex,
                    greedy: o.greedy,
                    status_code: o.status_code.map(|code| code as u16),
                    preserve_query: o.preserve_query,
                })
                .collect(),
            enabled: r.enabled,
            priority: r.priority,
        }
    }

    fn convert_error_page(e: &proto::CustomErrorPage) -> CustomErrorPage {
        CustomErrorPage {
            id: e.id.clone(),
            status_code: e.status_code,
            content_type: e.content_type.clone(),
            body_template: e.body_template.clone(),
            name: e.name.clone(),
            enabled: e.enabled,
            // An empty (pre-scope server) or missing value means "site".
            scope: if e.scope.is_empty() {
                default_error_page_scope()
            } else {
                e.scope.clone()
            },
        }
    }

    fn convert_ai_crawl(c: &proto::AiCrawlConfig) -> AiCrawlConfig {
        AiCrawlConfig {
            enabled: c.enabled,
            default_action: c.default_action.clone(),
            robots_body: c.robots_body.clone(),
            llms_body: c.llms_body.clone(),
            cache_max_age: c.cache_max_age,
            policies: c
                .policies
                .iter()
                .map(|policy| AiBotPolicy {
                    id: policy.id.clone(),
                    ua_substrings: policy
                        .ua_substrings
                        .iter()
                        .map(|pattern| pattern.to_lowercase())
                        .collect(),
                    category: policy.category.clone(),
                    action: policy.action.clone(),
                })
                .collect(),
        }
    }

    fn convert_ssl_config(s: &proto::SslConfig) -> SslConfig {
        SslConfig {
            cert_pem: s.cert_pem.clone(),
            key_pem: s.key_pem.clone(),
            acme_enabled: s.acme_enabled,
            acme_email: s.acme_email.clone(),
            acme_challenge_type: format!(
                "{:?}",
                proto::AcmeChallengeType::try_from(s.acme_challenge_type)
                    .unwrap_or(proto::AcmeChallengeType::AcmeHttp01)
            ),
            acme_dns_provider: s.acme_dns_provider.clone(),
            acme_dns_config: s.acme_dns_config.clone(),
            min_tls_version: s.min_tls_version.clone(),
            hsts_enabled: s.hsts_enabled,
            hsts_max_age: s.hsts_max_age,
            always_use_https: s.always_use_https,
            enabled: s.enabled,
            max_tls_version: s.max_tls_version.clone(),
            pq_mode: s.pq_mode.clone(),
            self_signed: s.self_signed,
            mtls_enabled: s.mtls_enabled,
            mtls_client_ca: s.mtls_client_ca.clone(),
            certificate_id: s.certificate_id.clone(),
            mtls_revoked_fingerprints: s
                .mtls_revoked_fingerprints
                .iter()
                .map(|f| f.to_lowercase())
                .collect(),
            mtls_organization: s.mtls_organization.clone(),
            mtls_require_client_cert: Some(s.mtls_require_client_cert),
            http1_enabled: s.http1_enabled,
            http2_enabled: s.http2_enabled,
        }
    }

    pub(super) fn convert_upstream_config(
        u: &proto::UpstreamConfig,
    ) -> UpstreamConfig {
        UpstreamConfig {
            name: u.name.clone(),
            pq_mode: u.pq_mode.clone(),
            peers: u
                .peers
                .iter()
                .map(|p| UpstreamPeer {
                    address: p.address.clone(),
                    weight: p.weight,
                    tls: p.tls,
                })
                .collect(),
            // `algo` carries the full pingap spec; the legacy enum is kept for
            // caches that predate it.
            algo: if u.algo.is_empty() {
                format!(
                    "{:?}",
                    proto::LoadBalanceAlgorithm::try_from(u.algorithm)
                        .unwrap_or(proto::LoadBalanceAlgorithm::LbRoundRobin)
                )
                .to_lowercase()
            } else {
                u.algo.clone()
            },
            algorithm: format!(
                "{:?}",
                proto::LoadBalanceAlgorithm::try_from(u.algorithm)
                    .unwrap_or(proto::LoadBalanceAlgorithm::LbRoundRobin)
            ),
            health_check: u.health_check.as_ref().map(|h| HealthCheckConfig {
                enabled: h.enabled,
                path: h.path.clone(),
                interval_seconds: h.interval_seconds,
                timeout_ms: h.timeout_ms,
                unhealthy_threshold: h.unhealthy_threshold,
                healthy_threshold: h.healthy_threshold,
            }),
            connection_timeout_ms: u.connection_timeout_ms,
            read_timeout_ms: u.read_timeout_ms,
            write_timeout_ms: u.write_timeout_ms,
            pool_id: u.pool_id.clone(),
            sni: u.sni.clone(),
            // Kept tri-state: `null` reaches the control plane when a pool
            // has no opinion of its own, and the deployment-wide default is
            // applied once, in the configuration generator, against
            // `basic.origin_verify_cert`. Collapsing it to `Some(false)`
            // here would pin every pool to lenient and make the global
            // switch unreachable.
            verify_cert: u.verify_cert,
            // An older control plane sends nothing, and an empty string is
            // not a family: both fall back to the default instead of
            // reaching the data plane as an unparsable value.
            address_family: if u.address_family.is_empty() {
                default_address_family()
            } else {
                u.address_family.clone()
            },
            tunnel_id: u.tunnel_id.clone(),
            is_default: u.is_default,
        }
    }

    pub(super) fn convert_tunnel_config(
        t: &proto::TunnelConfig,
    ) -> TunnelConfig {
        TunnelConfig {
            tunnel_id: t.tunnel_id.clone(),
            name: t.name.clone(),
            session_public_key: t.session_public_key.clone(),
            enabled: t.enabled,
            targets: t
                .targets
                .iter()
                .filter_map(|target| {
                    pingwaf_tunnel::protocol::normalize_target(target)
                })
                .collect(),
        }
    }

    fn convert_route_config(r: &proto::RouteConfig) -> RouteConfig {
        RouteConfig {
            id: r.id.clone(),
            name: r.name.clone(),
            match_type: r.match_type.clone(),
            path: r.path.clone(),
            priority: r.priority,
            enabled: r.enabled,
            pool_id: r.pool_id.clone(),
            ip_ranges: r.ip_ranges.clone(),
            strip_prefix: r.strip_prefix,
            rewrite_path: r.rewrite_path.clone(),
            upstream_host: r.upstream_host.clone(),
        }
    }

    fn convert_response_replace(
        r: &proto::ResponseReplaceConfig,
    ) -> ResponseReplaceConfig {
        ResponseReplaceConfig {
            path: r.path.clone(),
            status_codes: r.status_codes.clone(),
            rules: r
                .rules
                .iter()
                .map(|rule| ResponseReplaceRule {
                    pattern: rule.pattern.clone(),
                    replacement: rule.replacement.clone(),
                    is_regex: rule.is_regex,
                })
                .collect(),
        }
    }
}
