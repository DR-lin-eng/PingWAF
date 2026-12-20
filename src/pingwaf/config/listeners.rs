//! Shared HTTP and TLS listener policy and certificate selection.

use pingap_config::{
    CertificateConf, ServerConf as PingapServerConf, ServerHeader,
};
use pingwaf_agent::cache::{CachedRules, ServerHeaderPolicy};
use std::collections::HashMap;
use tracing::warn;

use super::certificates::site_certificate_conf;
use crate::pingwaf::LOG_TARGET;
use crate::pingwaf::{all_addrs_ipv6, public_listen_addr};
use pingwaf_agent::cache::SiteRules;

/// The downstream PQ policy for the shared TLS listener.
///
/// One listener serves every site, so the per-site preferences are combined:
/// any `require` wins, all `off` stays off, and a mixed (or absent) set uses
/// `prefer` so PQ-capable clients still get the hybrid group.
fn effective_downstream_pq_mode(cached: &CachedRules) -> String {
    effective_pq_mode(cached.sites.values().filter_map(|site| {
        site.ssl_config
            .as_ref()
            .filter(|ssl| ssl.enabled)
            .map(|ssl| ssl.pq_mode.as_str())
    }))
}

/// Combines the per-site policies of the HTTPS sites into the listener's mode.
///
/// Any `require` wins (a PQ-only client restriction applies to the whole
/// listener), all `off` stays off, and a mixed/empty set uses `prefer`.
pub(super) fn effective_pq_mode<'a>(
    modes: impl Iterator<Item = &'a str>,
) -> String {
    let mut any_require = false;
    let mut any_prefer = false;
    let mut any_https = false;
    for mode in modes {
        any_https = true;
        match mode {
            "require" => any_require = true,
            "off" => {},
            // Empty predates the field; the default is prefer.
            _ => any_prefer = true,
        }
    }
    if any_require {
        "require".to_string()
    } else if any_prefer || !any_https {
        "prefer".to_string()
    } else {
        "off".to_string()
    }
}

#[derive(Default)]
pub(super) struct Listeners {
    certificates: HashMap<String, CertificateConf>,
    // PEM bundle of the CAs every mTLS-enabled site trusts. The listener
    // verifies client certificates as a whole, so the anchor is the union
    // across sites; pinning a certificate to its site is left to the WAF
    // plugin, which sees the request's SNI.
    mtls_ca_bundle: String,
    // The 443 listener is shared by every site and ALPN is negotiated once per
    // connection, so the per-site switches collapse into one listener-level
    // choice: HTTP/2 is advertised when any HTTPS site wants it, HTTP/1.1
    // when any site still serves it.
    listener_http1: bool,
    listener_http2: bool,
}

impl Listeners {
    pub(super) fn add_site(
        &mut self,
        site_id: &str,
        site: &SiteRules,
        host: &str,
    ) {
        // Only a site that actually serves HTTPS contributes a protocol to
        // the shared listener.
        if let Some(ssl) = site.ssl_config.as_ref().filter(|ssl| ssl.enabled) {
            self.listener_http1 |= ssl.http1_enabled.unwrap_or(true);
            self.listener_http2 |= ssl.http2_enabled.unwrap_or(true);
        }
        // Convert the TLS material and renewal settings for the site.
        if let Some(ref ssl) = site.ssl_config
            && ssl.enabled
        {
            let domains = host.to_string();
            let cert = site_certificate_conf(ssl, domains.clone());
            if let Some(cert) = cert {
                self.certificates.insert(format!("{site_id}_cert"), cert);
            } else {
                // The listener is up for this site but nothing can be
                // presented for its SNI, so every handshake for these names
                // fails (Cloudflare 525 / ERR_SSL_VERSION_OR_CIPHER_MISMATCH).
                // The control plane is supposed to keep a generated leaf as
                // the fallback (issue #132), so reaching this point means the
                // bundle arrived without material: say so instead of letting
                // the operator discover it from the CDN.
                warn!(target: LOG_TARGET,
                    site = %site.domain,
                    domains = %domains,
                    "site has HTTPS enabled but no certificate material; handshakes for it will fail"
                );
            }
        }

        // A site that turns mTLS on contributes its trust anchor to the
        // shared listener.
        if let Some(ssl) = site.ssl_config.as_ref()
            && ssl.mtls_enabled
            && !ssl.mtls_client_ca.trim().is_empty()
        {
            self.mtls_ca_bundle.push_str(ssl.mtls_client_ca.trim());
            self.mtls_ca_bundle.push('\n');
        }
    }

    pub(super) fn finish(
        self,
        cached: &CachedRules,
        location_names: Vec<String>,
    ) -> (
        HashMap<String, PingapServerConf>,
        HashMap<String, CertificateConf>,
    ) {
        let Self {
            mut certificates,
            mtls_ca_bundle,
            listener_http1,
            listener_http2,
        } = self;
        // TLS is a per-server switch in pingap: `global_certificates` turns it
        // on for every address that server listens on, so 80 and 443 cannot
        // share one server — a merged listener ran plaintext HTTP through TLS
        // handshakes, which also broke ACME HTTP-01 validation on port 80.
        //
        // 443 is bound even before the first certificate exists: the listener
        // comes up with an empty provider and handshakes fail until issuance
        // completes, but the moment a certificate is issued or uploaded the
        // provider serves it — no restart, no listener rebuild. Binding 443
        // only once a certificate existed left fresh deployments with the port
        // closed until the whole process restarted.
        if certificates.is_empty() {
            warn!(target: LOG_TARGET,
                "data plane: no certificates yet — TLS handshakes on 443 will \
                 fail until one is issued or uploaded"
            );
        }
        // Dual-stack by default: `[::]` plus `ipv6_only = false` serves IPv4 and
        // IPv6 from one socket, and IPv4 peers stay recognisable because the
        // client-IP resolver canonicalises their `::ffff:` form. A host without
        // IPv6 falls back to the IPv4 wildcard (see `public_listen_addr`); both
        // ports remain overridable for a non-root run or a split-family setup.
        let public_http_addr = public_listen_addr(
            "PINGWAF_LISTEN_HTTP_ADDR",
            "PINGWAF_ANALYSIS_HTTP_ADDR",
            80,
        );
        let public_https_addr = public_listen_addr(
            "PINGWAF_LISTEN_HTTPS_ADDR",
            "PINGWAF_ANALYSIS_HTTPS_ADDR",
            443,
        );
        let server_header = match &cached.server_header {
            Some(ServerHeaderPolicy::Custom(value)) => {
                Some(ServerHeader::Value(value.clone()))
            },
            Some(ServerHeaderPolicy::Hidden) => {
                Some(ServerHeader::Disabled(false))
            },
            None => None,
        };
        let mut servers: HashMap<String, PingapServerConf> = HashMap::new();
        servers.insert(
            "pingwaf".to_string(),
            PingapServerConf {
                server_header: server_header.clone(),
                ipv6_only: all_addrs_ipv6(&public_http_addr).then_some(false),
                addr: public_http_addr,
                locations: Some(location_names.clone()),
                global_certificates: Some(false),
                ..Default::default()
            },
        );
        servers.insert(
            "pingwaf_tls".to_string(),
            PingapServerConf {
                server_header,
                ipv6_only: all_addrs_ipv6(&public_https_addr).then_some(false),
                addr: public_https_addr,
                locations: Some(location_names),
                global_certificates: Some(true),
                client_ca_pem: (!mtls_ca_bundle.is_empty())
                    .then_some(mtls_ca_bundle),
                // Without these the listener stayed on pingap's default
                // (`enabled_h2 = false`), which is why no site ever negotiated
                // HTTP/2. A deployment with no HTTPS site leaves both unset:
                // writing `false/false` would trip pingap-config's
                // "at least one protocol" validation and the listener would not
                // start at all.
                enabled_h2: (listener_http1 || listener_http2)
                    .then_some(listener_http2),
                http1_enabled: (listener_http1 || listener_http2)
                    .then_some(listener_http1 || !listener_http2),
                pq_mode: Some(effective_downstream_pq_mode(cached)),
                ..Default::default()
            },
        );

        // The listener needs one default certificate for clients that send no
        // SNI (or an unmatched one). Pick it deterministically — the smallest
        // domain — because `cached.sites` is a HashMap and iterating it would
        // otherwise flip the default between restarts.
        if let Some((_, cert)) = certificates
            .iter_mut()
            .min_by(|a, b| a.1.domains.cmp(&b.1.domains))
        {
            cert.is_default = Some(true);
        }

        (servers, certificates)
    }
}
