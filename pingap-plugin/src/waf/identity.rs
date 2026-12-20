//! Client certificates, Basic authentication and the local visitor portal.

use super::*;

/// Client certificate policy of a site, built from its SSL posture. The
/// listener verifies the chain against the union of every mTLS site's CA;
/// what is left per site is requiring a certificate at all, rejecting the
/// ones the dashboard revoked and pinning the organization.
pub(super) struct MtlsPolicy {
    require_client_cert: bool,
    /// Organization every presented certificate must carry; empty skips the
    /// check.
    organization: String,
    /// Lowercase hex SHA-256 fingerprints of revoked certificates.
    revoked: HashSet<String>,
}

impl MtlsPolicy {
    /// `None` when the site does not use mTLS at all.
    pub(super) fn build(ssl: Option<&CacheSslConfig>) -> Option<Self> {
        let ssl = ssl.filter(|ssl| ssl.mtls_enabled)?;
        Some(Self {
            require_client_cert: ssl.mtls_requires_cert(),
            organization: ssl.mtls_organization.trim().to_string(),
            revoked: ssl
                .mtls_revoked_fingerprints
                .iter()
                .map(|fingerprint| fingerprint.trim().to_lowercase())
                .filter(|fingerprint| !fingerprint.is_empty())
                .collect(),
        })
    }

    /// The reason this request is refused, `None` when the client
    /// certificate — or its absence — is acceptable.
    pub(super) fn denial(&self, ctx: &Ctx) -> Option<&'static str> {
        let digest = ctx.conn.tls_peer_cert_digest.as_deref();
        let Some(digest) = digest else {
            return self
                .require_client_cert
                .then_some("client certificate required");
        };
        if self.revoked.contains(&digest.to_lowercase()) {
            return Some("client certificate revoked");
        }
        if !self.organization.is_empty()
            && ctx
                .conn
                .tls_peer_organization
                .as_deref()
                .is_none_or(|org| org != self.organization)
        {
            return Some("client certificate organization mismatch");
        }
        None
    }
}

/// The site's HTTP basic authentication credentials and gate.
///
/// The gate sits inside the WAF plugin, which runs ahead of the cache plugin
/// in the chain, so a stored response can never answer a request that has not
/// been authenticated. Credentials reach the data plane pre-encoded; the
/// request payload is decoded once and compared in constant time.
pub(super) struct BasicAuthGate {
    /// The gate applies to every request, not only to the clients an access
    /// rule with the `basic_auth` action singles out.
    pub(super) site_wide: bool,
    pub(super) realm: String,
    /// Decoded `user:password` payloads.
    pub(super) credentials: Vec<Vec<u8>>,
    pub(super) delay: Option<std::time::Duration>,
    pub(super) hide_credentials: bool,
    /// Empty scope = the gate applies to the whole site.
    pub(super) path: Option<PathFilter>,
}

/// Realm advertised when the site did not name one.
pub(super) const DEFAULT_BASIC_REALM: &str = "Restricted";

/// Keeps a configured realm from breaking out of the `WWW-Authenticate`
/// header.
fn sanitise_realm(value: &str) -> String {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
        .collect();
    if cleaned.is_empty() {
        DEFAULT_BASIC_REALM.to_string()
    } else {
        cleaned
    }
}

impl BasicAuthGate {
    /// `None` when the site has no usable credential: without one nothing
    /// can pass, so the gate is left out and the operator sees the warning
    /// logged instead. The credentials serve both the site-wide gate and the
    /// `basic_auth` rule action, so they are compiled even while the
    /// site-wide switch is off.
    pub(super) fn build(cfg: &CacheBasicAuthConfig) -> Option<Self> {
        let credentials: Vec<Vec<u8>> = cfg
            .credentials
            .iter()
            .filter_map(|credential| {
                match base64_decode(&credential.authorization) {
                    Ok(decoded) => Some(decoded),
                    Err(error) => {
                        warn!(
                            username = %credential.username,
                            error = %error,
                            "basic auth credential is not valid base64; entry ignored"
                        );
                        None
                    },
                }
            })
            .collect();
        if credentials.is_empty() {
            if cfg.enabled {
                warn!(
                    "basic auth is enabled without a usable credential; gate disabled"
                );
            }
            return None;
        }
        Some(Self {
            site_wide: cfg.enabled,
            realm: sanitise_realm(&cfg.realm),
            credentials,
            delay: (cfg.delay_seconds > 0).then(|| {
                std::time::Duration::from_secs(u64::from(cfg.delay_seconds))
            }),
            hide_credentials: cfg.hide_credentials,
            path: match PathFilter::compile(&cfg.path, &cfg.match_type) {
                Ok(filter) => filter,
                Err(err) => {
                    // A broken scope keeps the gate site-wide (fail-closed).
                    warn!(
                        path = %cfg.path,
                        error = %err,
                        "basic auth path failed to compile; requiring auth site-wide"
                    );
                    None
                },
            },
        })
    }

    /// Whether the request carries a credential this gate accepts.
    pub(super) fn verify(&self, headers: &[(String, String)]) -> bool {
        let Some(value) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.as_str())
        else {
            return false;
        };
        // The scheme is case-insensitive (RFC 7235).
        let Some((scheme, payload)) = value.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        let Ok(decoded) = base64_decode(payload.trim()) else {
            return false;
        };
        self.credentials
            .iter()
            .any(|expected| constant_time_eq(expected, &decoded))
    }
}

/// Whether this site's chain carries a plugin that serves `/_pingwaf/*`.
///
/// `visitor_auth` is registered only for `local` and `both` sites (the OIDC
/// plugin covers the rest), so on any other site those paths are not an
/// endpoint — they are just a path. Skipping rule evaluation for a path that
/// nothing serves would leave a way around the WAF, which is why the check is
/// here rather than in the path test alone.
pub(super) fn site_serves_a_login_page(session: &Session) -> bool {
    let Some(agent) = PingWafAgent::instance() else {
        // Standalone mode has no rule cache to consult. The plugin is
        // configured by hand there, so a login page means the operator also
        // wired `visitor_auth`; skipping is the behaviour they expect.
        return true;
    };
    let Some(host) = get_host(session.req_header()) else {
        return false;
    };
    let Some(rules) = agent.get_rules_for_domain(&host) else {
        // Unknown domain: this agent does not serve it, and the request will
        // be refused downstream. Evaluating rules is the safe default.
        return false;
    };
    rules.oidc.as_ref().is_some_and(|oidc| {
        oidc.auth_mode == "local" || oidc.auth_mode == "both"
    })
}

/// Whether any enabled access rule asks for the basic auth gate.
pub(super) fn access_rules_require_basic_auth(
    site_rules: &CacheSiteRules,
) -> bool {
    let ip_rule = site_rules.ip_access_rules.iter().any(|rule| {
        rule.enabled && matches!(rule.action, CacheIpAccessAction::BasicAuth)
    });
    let geo_rule = site_rules
        .geo_config
        .as_ref()
        .is_some_and(|geo| matches!(geo.action, CacheWafAction::BasicAuth));
    ip_rule || geo_rule
}
