// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::CertificateProvider;
use super::DynamicCertificates;
use super::{Error, LOG_TARGET, LoadedCertificate, TlsCertificate};
use ahash::AHashMap;
#[cfg(feature = "openssl")]
use async_trait::async_trait;
use pingap_config::CertificateConf;
use pingap_config::Hashable;
use pingora::listeners::tls::TlsSettings;
use pingora::protocols::tls::ALPN;
#[cfg(feature = "openssl")]
use pingora::tls::ssl::{NameType, SslRef, SslVersion};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;
#[cfg(feature = "openssl")]
use tracing::info;
use tracing::{debug, error, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

// Fallback server name used when:
// - No SNI (Server Name Indication) is provided in TLS handshake
// - No matching certificate is found for the requested domain
pub static DEFAULT_SERVER_NAME: &str = "*";

/// How long one unmatched SNI name stays quiet after being reported.
///
/// A missing name is not Internet background noise when an operator just
/// pointed a hostname at this edge: the handshake fails and, at `DEBUG`, there
/// is nothing to find (issue #132). Reporting each name once per window keeps
/// the signal while preserving the flood protection the 2026-10-18 audit asked
/// for.
const UNMATCHED_SNI_REPORT_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(600);

/// Hard ceiling on `WARN` lines per window across every name.
///
/// The per-name suppression alone does not bound a scanner cycling through
/// random names: every new name would be "new" and reported. A global budget
/// keeps the log at a handful of lines per window — enough to show the
/// operator's own hostname — and drops the rest back to `DEBUG`.
const UNMATCHED_SNI_MAX_REPORTS: u32 = 64;

/// Per-window report state: the names already reported and how much of the
/// global budget is spent.
#[derive(Debug, Default)]
struct UnmatchedSniReports {
    /// Names reported in the current window; at most
    /// [`UNMATCHED_SNI_MAX_REPORTS`] entries.
    names: AHashMap<String, ()>,
    window_start: Option<Instant>,
    reported: u32,
}

/// Reports an unmatched SNI at `WARN` at most once per name per window, and at
/// most [`UNMATCHED_SNI_MAX_REPORTS`] lines per window overall.
static UNMATCHED_SNI_REPORTS: Mutex<Option<UnmatchedSniReports>> =
    Mutex::new(None);

/// Whether this handshake should report its unmatched SNI.
fn should_report_unmatched_sni(sni: &str, now: Instant) -> bool {
    let mut guard = match UNMATCHED_SNI_REPORTS.lock() {
        Ok(guard) => guard,
        // A poisoned lock only costs the suppression, never the handshake.
        Err(poisoned) => poisoned.into_inner(),
    };
    let reports = guard.get_or_insert_with(UnmatchedSniReports::default);
    let window_expired = reports.window_start.is_none_or(|start| {
        now.duration_since(start) >= UNMATCHED_SNI_REPORT_INTERVAL
    });
    if window_expired {
        reports.names.clear();
        reports.window_start = Some(now);
        reports.reported = 0;
    }
    if reports.reported >= UNMATCHED_SNI_MAX_REPORTS {
        return false;
    }
    if reports.names.contains_key(sni) {
        return false;
    }
    reports.names.insert(sni.to_string(), ());
    reports.reported = reports.reported.saturating_add(1);
    true
}

/// Builds the certificate store (domain -> certificate) from the
/// configurations, keeping every entry of `previous` whose configuration
/// did not change: its PEM, key and chain are not parsed and loaded again.
///
/// Returns the store, `(name, error)` for the entries that failed, and the
/// names that were built anew.
pub fn update_certificates(
    certificate_configs: &HashMap<String, CertificateConf>,
    previous: &DynamicCertificates,
) -> (DynamicCertificates, Vec<(String, String)>, Vec<String>) {
    let mut previous_by_name: AHashMap<&str, &Arc<TlsCertificate>> =
        AHashMap::with_capacity(previous.len());
    for cert in previous.values() {
        if let Some(name) = &cert.name {
            previous_by_name.entry(name.as_str()).or_insert(cert);
        }
    }

    let mut dynamic_certs = AHashMap::new();
    let mut errors = vec![];
    let mut updated = vec![];
    for (name, conf) in certificate_configs.iter() {
        if conf.tls_cert.is_none() || conf.tls_key.is_none() {
            continue;
        }
        // The hash covers the configuration and, for file paths, the
        // files' content, so a matching one means nothing to reload.
        let hash_key = conf.hash_key();
        let reused = previous_by_name
            .get(name.as_str())
            .filter(|cert| cert.hash_key == hash_key)
            .map(|cert| Arc::clone(cert));
        let cert_arc = match reused {
            Some(cert) => cert,
            None => match TlsCertificate::try_from(conf) {
                Ok(mut cert) => {
                    cert.name = Some(name.clone());
                    updated.push(name.clone());
                    Arc::new(cert)
                },
                Err(e) => {
                    errors.push((name.clone(), e.to_string()));
                    continue;
                },
            },
        };

        // Determine which domains this certificate should be served for.
        let domains_to_serve: Cow<[String]> = if let Some(value) = &conf.domains
        {
            Cow::Owned(value.split(',').map(|s| s.trim().to_string()).collect())
        } else {
            Cow::Borrowed(&cert_arc.domains)
        };

        for domain in domains_to_serve.iter() {
            dynamic_certs.insert(domain.to_string(), cert_arc.clone());
        }

        if conf.is_default.unwrap_or_default() {
            dynamic_certs
                .insert(DEFAULT_SERVER_NAME.to_string(), cert_arc.clone());
        }
    }
    (dynamic_certs, errors, updated)
}

/// Builds the certificate store from scratch: `update_certificates` with
/// nothing to reuse.
pub fn parse_certificates(
    certificate_configs: &HashMap<String, CertificateConf>,
) -> (DynamicCertificates, Vec<(String, String)>) {
    let (certs, errors, _) =
        update_certificates(certificate_configs, &AHashMap::new());
    (certs, errors)
}

/// Parameters for configuring TLS settings
///
/// Contains all the necessary configuration options for setting up TLS,
/// including protocol versions, cipher suites, and HTTP/2 support.
#[derive(Debug)]
pub struct TlsSettingParams {
    pub server_name: String,
    pub enabled_h2: bool, // Enable HTTP/2 support
    /// Whether HTTP/1.1 stays available. `false` with `enabled_h2` true makes
    /// the listener advertise h2 only, which is how a site that turned
    /// HTTP/1.1 off is actually served.
    pub http1_enabled: bool,
    pub cipher_list: Option<String>, // Legacy cipher list
    pub cipher_suites: Option<String>, // Modern cipher suites
    pub tls_min_version: Option<String>, // Minimum TLS version
    pub tls_max_version: Option<String>, // Maximum TLS version
    /// PEM bundle of CAs trusted for downstream client certificates. `None`
    /// leaves client certificate verification off.
    pub client_ca_pem: Option<String>,
    /// Post-quantum key-exchange policy: `prefer` (default), `require` or
    /// `off`. `None` keeps the backend's default group order.
    pub pq_mode: Option<String>,
}

/// The ALPN protocols the listener advertises for a pair of switches.
///
/// A site that speaks neither protocol is refused by the control plane, so
/// the fallback here only guards a hand-written config.
fn alpn_for(http1_enabled: bool, http2_enabled: bool) -> ALPN {
    match (http1_enabled, http2_enabled) {
        (true, true) => ALPN::H2H1,
        (false, true) => ALPN::H2,
        (true, false) => ALPN::H1,
        // Never reachable through the API; keeping HTTP/1.1 on is the safer
        // fallback for a configuration written by hand.
        (false, false) => ALPN::H1,
    }
}

/// The OpenSSL protocol version named by a `tls_min_version` /
/// `tls_max_version` value. An unknown name is an error; it used to be
/// TLS 1.2 without a word.
#[cfg(feature = "openssl")]
fn convert_tls_version(version: &Option<String>) -> Result<Option<SslVersion>> {
    let Some(version) =
        version.as_deref().map(str::trim).filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let ssl_version = match version.to_lowercase().as_str() {
        "tlsv1.1" => SslVersion::TLS1_1,
        "tlsv1.2" => SslVersion::TLS1_2,
        "tlsv1.3" => SslVersion::TLS1_3,
        _ => {
            return Err(Error::Invalid {
                category: "tls_version".to_string(),
                message: format!(
                    "tls version {version:?} is invalid, expected tlsv1.1, tlsv1.2 or tlsv1.3"
                ),
            });
        },
    };
    Ok(Some(ssl_version))
}

/// Serves certificates to pingora's listener: exact, wildcard and default
/// SNI matches come from the provider, CA entries issue certificates on the
/// fly. The selection is shared by both TLS backends; only the hand-over
/// differs (`TlsAccept` for OpenSSL, `ResolvesServerCert` for rustls).
#[derive(Clone)]
pub struct GlobalCertificate {
    provider: Arc<dyn CertificateProvider>,
}

impl fmt::Debug for GlobalCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlobalCertificate").finish_non_exhaustive()
    }
}

impl GlobalCertificate {
    pub fn new(provider: Arc<dyn CertificateProvider>) -> Self {
        Self { provider }
    }

    /// Picks the certificate to present for `sni`.
    fn select(&self, sni: &str) -> Option<Arc<LoadedCertificate>> {
        // Certificate selection process:
        // 1. Try exact domain match (example.com)
        // 2. Try wildcard domain match (*.example.com)
        // 3. Fall back to default certificate (DEFAULT_SERVER_NAME)
        // 4. Handle special case for CA certificates (self-signed)
        let Some(d) = self.provider.get(sni) else {
            // Reported once per name per window, not once per handshake: the
            // 2026-10-18 audit demoted this to `DEBUG` because a scanner can
            // drive unbounded volume, but a hostname the operator just pointed
            // here then fails silently (issue #132). Suppression keeps both.
            if should_report_unmatched_sni(sni, Instant::now()) {
                warn!(
                    target: LOG_TARGET,
                    sni,
                    "no match certificate; TLS handshakes for this server name will fail"
                );
            } else {
                debug!(target: LOG_TARGET, sni, "no match certificate");
            }
            return None;
        };
        if d.is_ca {
            return match d.get_self_signed_certificate(sni) {
                Ok(cert) => Some(cert.certificate.clone()),
                Err(err) => {
                    error!(target: LOG_TARGET, error = %err, "get self signed cert fail");
                    None
                },
            };
        }
        d.certificate.clone()
    }
}

/// The floor the listener must enforce for `params`.
///
/// `require` promises PQ-only key exchange, and ML-KEM exists only in TLS 1.3:
/// a TLS 1.2 client would otherwise complete a classical ECDHE handshake that
/// the group list never sees, so that mode raises the floor to 1.3 regardless
/// of the site's min-version setting.
#[cfg(feature = "openssl")]
fn effective_min_tls_version(
    params: &TlsSettingParams,
) -> Result<Option<pingora::tls::ssl::SslVersion>, Error> {
    if params.pq_mode.as_deref() == Some("require") {
        return Ok(Some(pingora::tls::ssl::SslVersion::TLS1_3));
    }
    convert_tls_version(&params.tls_min_version)
}

/// The ceiling the listener must enforce for `params`.
///
/// `require` forces TLS 1.3 at both ends: a site that still carries a
/// `max_tls_version` of 1.2 would otherwise leave the listener with
/// `min = 1.3, max = 1.2`, which OpenSSL accepts but then fails every
/// handshake — a site that looks configured but serves nothing.
#[cfg(feature = "openssl")]
fn effective_max_tls_version(
    params: &TlsSettingParams,
) -> Result<Option<pingora::tls::ssl::SslVersion>, Error> {
    if params.pq_mode.as_deref() == Some("require") {
        return Ok(Some(pingora::tls::ssl::SslVersion::TLS1_3));
    }
    convert_tls_version(&params.tls_max_version)
}

#[cfg(feature = "openssl")]
impl GlobalCertificate {
    /// The listener's TLS settings. A cipher list, cipher suite or protocol
    /// version OpenSSL rejects is an error here, so the server does not
    /// come up with settings other than the ones configured; it used to
    /// log the rejection and carry on with OpenSSL's defaults.
    pub fn new_tls_settings(
        &self,
        params: &TlsSettingParams,
    ) -> Result<TlsSettings> {
        let name = params.server_name.as_str();
        let invalid = |what: &str, e: &dyn std::fmt::Display| Error::Invalid {
            category: "new_tls_settings".to_string(),
            message: format!("server {name}: {what} fail: {e}"),
        };
        let mut tls_settings =
            TlsSettings::with_callbacks(Box::new(self.clone()))
                .map_err(|e| invalid("new tls settings", &e))?;
        if let Some(index) = *HELLO_INDEX {
            tls_settings.set_client_hello_callback(move |ssl, _| {
                if let Some(digest) =
                    ssl.client_hello_ciphers().and_then(cipher_digest)
                {
                    ssl.set_ex_data(index, digest);
                }
                Ok(pingora::tls::ssl::ClientHelloResponse::SUCCESS)
            });
        }
        // `enable_h2()` is exactly `set_alpn(H2H1)`; spelling the pair out
        // lets a site that turned HTTP/1.1 off advertise h2 alone.
        tls_settings
            .set_alpn(alpn_for(params.http1_enabled, params.enabled_h2));
        if let Some(cipher_list) = &params.cipher_list {
            tls_settings
                .set_cipher_list(cipher_list)
                .map_err(|e| invalid("set cipher list", &e))?;
        }
        if let Some(cipher_suites) = &params.cipher_suites {
            tls_settings
                .set_ciphersuites(cipher_suites)
                .map_err(|e| invalid("set cipher suites", &e))?;
        }
        let min_version = effective_min_tls_version(params)?;
        if let Some(version) = min_version {
            tls_settings
                .set_min_proto_version(Some(version))
                .map_err(|e| invalid("set tls min proto version", &e))?;
            if version == pingora::tls::ssl::SslVersion::TLS1_1 {
                tls_settings.set_security_level(0);
                tls_settings
                    .clear_options(pingora::tls::ssl::SslOptions::NO_TLSV1_1);
            }
        }
        let max_version = effective_max_tls_version(params)?;
        tls_settings
            .set_max_proto_version(max_version)
            .map_err(|e| invalid("set tls max proto version", &e))?;

        if let Some(min_version) = tls_settings.min_proto_version() {
            info!(
                target: LOG_TARGET,
                name,
                min_version = format!("{min_version:?}"),
                "tls proto"
            );
        }
        if let Some(max_version) = tls_settings.max_proto_version() {
            info!(
                target: LOG_TARGET,
                name,
                max_version = format!("{max_version:?}"),
                "tls proto"
            );
        }
        if let Some(mode) = params.pq_mode.as_deref() {
            match pq_groups(mode) {
                Ok(Some(groups)) => {
                    tls_settings
                        .set_groups_list(groups)
                        .map_err(|e| invalid("set pq groups", &e))?;
                },
                Ok(None) => {
                    warn!(
                        target: LOG_TARGET,
                        name,
                        "pq_mode=prefer requested but this OpenSSL does not \
                         support X25519MLKEM768; using the classical group order"
                    );
                },
                Err(message) => {
                    return Err(Error::Invalid {
                        category: "new_tls_settings".to_string(),
                        message: format!("server {name}: {message}"),
                    });
                },
            }
        }
        if let Some(ca_pem) = params
            .client_ca_pem
            .as_deref()
            .filter(|pem| !pem.trim().is_empty())
        {
            apply_client_ca(&mut tls_settings, ca_pem)
                .map_err(|e| invalid("set client ca", &e))?;
        }

        Ok(tls_settings)
    }
}

/// The TLS 1.3 group list for a post-quantum policy.
///
/// `Ok(None)` means "keep the backend's default" (only reachable for
/// `prefer` on an OpenSSL that lacks ML-KEM); `Err` is a policy the backend
/// cannot honour (`require` without PQ support) or an invalid value.
#[cfg(feature = "openssl")]
fn pq_groups(mode: &str) -> Result<Option<&'static str>, String> {
    let supported = crate::pq_supported();
    match mode {
        "prefer" if !supported => Ok(None),
        "prefer" => Ok(Some("X25519MLKEM768:X25519:P-256:P-384")),
        "require" if !supported => Err(
            "pq_mode=require needs OpenSSL 3.5+ (X25519MLKEM768 is unavailable)"
                .to_string(),
        ),
        "require" => Ok(Some("X25519MLKEM768")),
        "off" => Ok(Some("X25519:P-256:P-384")),
        other => {
            Err(format!("invalid pq_mode '{other}'; expected prefer, require or off"))
        },
    }
}

/// Trusts `ca_pem` for downstream client certificates.
///
/// Verification is set to `PEER` only: a client that presents no certificate
/// still completes the handshake, which is what lets a non-mTLS location
/// share the port. Requiring a certificate happens per request in the WAF
/// plugin, where the failure can be logged and answered with a 403.
#[cfg(feature = "openssl")]
fn apply_client_ca(
    tls_settings: &mut TlsSettings,
    ca_pem: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use pingora::tls::ssl::SslVerifyMode;
    use pingora::tls::x509::{X509, store::X509StoreBuilder};

    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut builder = X509StoreBuilder::new()?;
    let mut count = 0usize;
    // A PEM bundle may hold several certificates; X509::from_pem only reads
    // the first block of the bytes it is handed, so walk the bundle.
    let mut rest = ca_pem;
    while let Some(start) = rest.find(BEGIN) {
        let body = &rest[start..];
        let Some(end) = body.find(END) else {
            break;
        };
        let block = &body[..end + END.len()];
        if let Ok(cert) = X509::from_pem(block.as_bytes()) {
            builder.add_cert(cert)?;
            count += 1;
        }
        rest = &body[end + END.len()..];
    }
    if count == 0 {
        return Err("the client CA bundle holds no certificate".into());
    }
    tls_settings.set_verify_cert_store(builder.build())?;
    tls_settings.set_verify(SslVerifyMode::PEER);
    Ok(())
}

#[cfg(feature = "tls-rustls")]
impl GlobalCertificate {
    pub fn new_tls_settings(
        &self,
        params: &TlsSettingParams,
    ) -> Result<TlsSettings> {
        let name = params.server_name.clone();
        // No certificate files: the resolver below supplies every certificate.
        let mut tls_settings =
            TlsSettings::intermediate("", "").map_err(|e| Error::Invalid {
                category: "new_tls_settings".to_string(),
                message: e.to_string(),
            })?;
        tls_settings.set_cert_resolver(Arc::new(self.clone()));
        // `enable_h2()` is exactly `set_alpn(H2H1)`; spelling the pair out
        // lets a site that turned HTTP/1.1 off advertise h2 alone.
        tls_settings
            .set_alpn(alpn_for(params.http1_enabled, params.enabled_h2));
        // pingora's rustls listener fixes TLS 1.2 + 1.3 with rustls' default
        // cipher suites; say so rather than silently dropping the settings.
        for (setting, value) in [
            ("tls_cipher_list", &params.cipher_list),
            ("tls_ciphersuites", &params.cipher_suites),
            ("tls_min_version", &params.tls_min_version),
            ("tls_max_version", &params.tls_max_version),
        ] {
            if value.is_some() {
                warn!(
                    target: LOG_TARGET,
                    name,
                    setting,
                    "ignored with the rustls backend, which fixes TLS 1.2/1.3 and its default cipher suites"
                );
            }
        }
        if let Some(mode) = params.pq_mode.as_deref() {
            match mode {
                // The provider's default group order is already PQ-first
                // (aws-lc-rs + prefer-post-quantum).
                "prefer" => {},
                "off" | "require" => {
                    warn!(
                        target: LOG_TARGET,
                        name,
                        mode,
                        "pq_mode is only configurable with the OpenSSL backend; \
                         rustls keeps the provider's PQ-first default order"
                    );
                },
                other => {
                    return Err(Error::Invalid {
                        category: "new_tls_settings".to_string(),
                        message: format!(
                            "server {name}: invalid pq_mode '{other}'; expected prefer, require or off"
                        ),
                    });
                },
            }
        }
        if let Some(ca_pem) = params
            .client_ca_pem
            .as_deref()
            .filter(|pem| !pem.trim().is_empty())
        {
            apply_client_ca(&mut tls_settings, ca_pem).map_err(|e| {
                Error::Invalid {
                    category: "new_tls_settings".to_string(),
                    message: format!("server {name}: set client ca fail: {e}"),
                }
            })?;
        }
        Ok(tls_settings)
    }
}

/// Trusts `ca_pem` for downstream client certificates, without requiring one:
/// a client that presents no certificate still completes the handshake, which
/// is what lets a non-mTLS location share the port. Requiring a certificate
/// happens per request in the WAF plugin, where the failure can be logged and
/// answered with a 403.
#[cfg(feature = "tls-rustls")]
fn apply_client_ca(
    tls_settings: &mut TlsSettings,
    ca_pem: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use pingora::tls::{CertificateDer, RootCertStore, WebPkiClientVerifier};

    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    let mut rest = ca_pem;
    while let Some(start) = rest.find(BEGIN) {
        let body = &rest[start..];
        let Some(end) = body.find(END) else {
            break;
        };
        let block = &body[..end + END.len()];
        if let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(block.as_bytes())
        {
            roots.add(CertificateDer::from(pem.contents))?;
            count += 1;
        }
        rest = &body[end + END.len()..];
    }
    if count == 0 {
        return Err("the client CA bundle holds no certificate".into());
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()?;
    tls_settings.set_client_cert_verifier(verifier);
    Ok(())
}

#[cfg(feature = "openssl")]
type HelloIndex = openssl::ex_data::Index<openssl::ssl::Ssl, [u8; 32]>;

#[cfg(feature = "openssl")]
static HELLO_INDEX: std::sync::LazyLock<Option<HelloIndex>> =
    std::sync::LazyLock::new(|| openssl::ssl::Ssl::new_ex_index().ok());

/// ClientHello is available only inside the callback. Keep a fixed digest,
/// never session IDs, random bytes or a client-controlled vector.
#[cfg(feature = "openssl")]
fn cipher_digest(ciphers: &[u8]) -> Option<[u8; 32]> {
    if ciphers.is_empty()
        || ciphers.len() > 1024
        || !ciphers.len().is_multiple_of(2)
    {
        return None;
    }
    let mut hash = openssl::sha::Sha256::new();
    for id in ciphers.as_chunks::<2>().0 {
        if (id[0] == id[1] && id[0] & 15 == 10)
            || *id == [0, 255]
            || *id == [86, 0]
        {
            continue;
        }
        hash.update(id);
    }
    Some(hash.finish())
}

#[cfg(all(test, feature = "openssl"))]
#[test]
fn cipher_fingerprint_ignores_grease_but_keeps_order() {
    assert_eq!(
        cipher_digest(&[0x1a, 0x1a, 19, 1, 19, 2, 0, 255]),
        cipher_digest(&[19, 1, 19, 2])
    );
    assert_ne!(
        cipher_digest(&[19, 1, 19, 2]),
        cipher_digest(&[19, 2, 19, 1])
    );
    assert_eq!(cipher_digest(&[19]), None);
}

#[cfg(feature = "openssl")]
#[async_trait]
impl pingora::listeners::TlsAccept for GlobalCertificate {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let sni = ssl
            .servername(NameType::HOST_NAME)
            .unwrap_or(DEFAULT_SERVER_NAME);
        debug!(
            target: LOG_TARGET,
            ssl = format!("{ssl:?}"),
            server_name = sni
        );
        if let Some(certificate) = self.select(sni) {
            certificate.apply(ssl);
        }
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &SslRef,
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        let client_hello = HELLO_INDEX
            .as_ref()
            .and_then(|index| ssl.ex_data(*index))
            .copied();
        let group = negotiated_group(ssl).unwrap_or_default();
        if group.is_empty() && client_hello.is_none() {
            return None;
        }
        let pq = group.contains("MLKEM");
        // Record the sample here, keyed by the SNI: the request path cannot
        // supply it when the WAF answers before a location is matched (a
        // blocked request still had a handshake, and the card must see it).
        if !group.is_empty()
            && let Some(sni) = ssl.servername(NameType::HOST_NAME)
        {
            pingap_core::record_tls_posture(
                sni,
                pingap_core::TlsPostureSample {
                    tls_version: Some(ssl.version_str().to_string()),
                    kx_group: Some(group.clone()),
                    pq: Some(pq),
                },
            );
        }
        Some(Arc::new(pingap_core::TlsKxInfo {
            pq,
            group,
            source: "negotiated",
            client_hello,
        }))
    }
}

/// The TLS 1.3 key-exchange group OpenSSL negotiated for this connection.
///
/// `SSL_get_negotiated_group` is a 3.0+ API; a runtime without it cannot
/// resolve the symbol, which matches the project's OpenSSL 3.x floor.
#[cfg(feature = "openssl")]
pub fn negotiated_group(ssl: &SslRef) -> Option<String> {
    use foreign_types::ForeignTypeRef;
    use pingora::tls::ssl_sys::{OBJ_nid2sn, SSL};
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int};
    use std::sync::OnceLock;

    type GroupName = unsafe extern "C" fn(*const SSL) -> *const c_char;
    type NegotiatedGroup = unsafe extern "C" fn(*const SSL) -> c_int;

    static GROUP_NAME: OnceLock<Option<GroupName>> = OnceLock::new();
    static NEGOTIATED: OnceLock<Option<NegotiatedGroup>> = OnceLock::new();

    fn symbol(name: &str) -> Option<*mut libc::c_void> {
        let name = CString::new(name).ok()?;
        // SAFETY: dlsym only looks the symbol up; RTLD_DEFAULT is the
        // process-wide handle.
        let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
        (!ptr.is_null()).then_some(ptr)
    }

    // OpenSSL 3.2+ has `SSL_get0_group_name` (the name directly); 3.0/3.1
    // only have `SSL_get_negotiated_group` (a NID). Resolve both at runtime:
    // linking either unconditionally breaks a build against an older libssl,
    // and a runtime without them simply reports no group.
    let group_name = GROUP_NAME.get_or_init(|| {
        let ptr = symbol("SSL_get0_group_name")?;
        // SAFETY: the symbol is the documented OpenSSL function.
        Some(unsafe {
            std::mem::transmute::<*mut libc::c_void, GroupName>(ptr)
        })
    });
    if let Some(get_name) = *group_name {
        // SAFETY: `ssl` is live for the callback; the returned pointer is a
        // static string owned by OpenSSL.
        let name = unsafe { get_name(ssl.as_ptr()) };
        if name.is_null() {
            return None;
        }
        return Some(
            unsafe { CStr::from_ptr(name) }
                .to_string_lossy()
                .into_owned(),
        );
    }

    let negotiated = NEGOTIATED.get_or_init(|| {
        let ptr = symbol("SSL_get_negotiated_group")?;
        // SAFETY: the symbol is the documented OpenSSL function.
        Some(unsafe {
            std::mem::transmute::<*mut libc::c_void, NegotiatedGroup>(ptr)
        })
    });
    let get = (*negotiated)?;
    // SAFETY: `ssl` is live for the callback.
    let nid = unsafe { get(ssl.as_ptr()) };
    if nid <= 0 {
        return None;
    }
    let name = unsafe { OBJ_nid2sn(nid) };
    if name.is_null() {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned(),
    )
}

#[cfg(feature = "tls-rustls")]
impl pingora::tls::ResolvesServerCert for GlobalCertificate {
    fn resolve(
        &self,
        client_hello: pingora::tls::ClientHello<'_>,
    ) -> Option<Arc<pingora::tls::sign::CertifiedKey>> {
        let sni = client_hello.server_name().unwrap_or(DEFAULT_SERVER_NAME);
        debug!(target: LOG_TARGET, server_name = sni);
        self.select(sni)
            .map(|certificate| certificate.certified_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::CertificateConf;
    use pretty_assertions::assert_eq;

    #[cfg(feature = "openssl")]
    #[test]
    fn pq_groups_follow_the_policy() {
        assert_eq!(pq_groups("off").unwrap(), Some("X25519:P-256:P-384"));
        assert!(pq_groups("bogus").is_err());
        if crate::pq_supported() {
            assert_eq!(
                pq_groups("prefer").unwrap(),
                Some("X25519MLKEM768:X25519:P-256:P-384")
            );
            assert_eq!(pq_groups("require").unwrap(), Some("X25519MLKEM768"));
        } else {
            // Prefer degrades to the backend default; require is refused
            // instead of silently handing out a classical handshake.
            assert_eq!(pq_groups("prefer").unwrap(), None);
            assert!(pq_groups("require").is_err());
        }
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn require_raises_the_tls_floor_to_1_3() {
        use pingora::tls::ssl::SslVersion;

        let mut params = TlsSettingParams {
            server_name: "example.com".to_string(),
            enabled_h2: true,
            http1_enabled: true,
            cipher_list: None,
            cipher_suites: None,
            tls_min_version: Some("tlsv1.2".to_string()),
            tls_max_version: None,
            client_ca_pem: None,
            pq_mode: Some("require".to_string()),
        };
        assert_eq!(
            effective_min_tls_version(&params).expect("valid"),
            Some(SslVersion::TLS1_3)
        );

        // prefer/off keep the configured floor.
        params.pq_mode = Some("prefer".to_string());
        assert_eq!(
            effective_min_tls_version(&params).expect("valid"),
            Some(SslVersion::TLS1_2)
        );
        params.pq_mode = None;
        assert_eq!(
            effective_min_tls_version(&params).expect("valid"),
            Some(SslVersion::TLS1_2)
        );

        // The ceiling moves with the floor: require must never leave the
        // listener with min 1.3 / max 1.2, which accepts no protocol at all.
        params.tls_max_version = Some("tlsv1.2".to_string());
        params.pq_mode = Some("require".to_string());
        assert_eq!(
            effective_max_tls_version(&params).expect("valid"),
            Some(SslVersion::TLS1_3)
        );
        params.pq_mode = Some("prefer".to_string());
        assert_eq!(
            effective_max_tls_version(&params).expect("valid"),
            Some(SslVersion::TLS1_2)
        );
    }

    /// Issue #132: a hostname that reaches the edge without a certificate used
    /// to log at `DEBUG` only, so the operator saw a failing handshake and
    /// nothing in the log. It is now reported at `WARN`, but still bounded: at
    /// most once per name per window and at most
    /// [`UNMATCHED_SNI_MAX_REPORTS`] lines per window overall, so a scanner
    /// cycling through random names cannot flood the log.
    ///
    /// One test covers the whole static (test threads run in parallel, and the
    /// suppression state is global), with a timeline that only moves forward.
    #[test]
    fn unmatched_sni_reports_are_deduplicated_and_capped() {
        let t0 = Instant::now();
        assert!(should_report_unmatched_sni("issue-132-a.example.com", t0));
        assert!(
            !should_report_unmatched_sni(
                "issue-132-a.example.com",
                t0 + std::time::Duration::from_secs(1)
            ),
            "the second handshake inside the window stays quiet"
        );

        // A full window later the budget and the seen names reset.
        let window = t0 + UNMATCHED_SNI_REPORT_INTERVAL;
        assert!(
            should_report_unmatched_sni("issue-132-a.example.com", window),
            "the name is reported again once the window passes"
        );
        assert!(
            should_report_unmatched_sni("issue-132-b.example.com", window),
            "a different name has its own budget"
        );

        // Every further name is reported until the global cap is reached.
        let mut reported = 2;
        while reported < UNMATCHED_SNI_MAX_REPORTS {
            assert!(should_report_unmatched_sni(
                &format!("issue-132-flood-{reported}.example.com"),
                window
            ));
            reported += 1;
        }
        assert!(
            !should_report_unmatched_sni(
                "issue-132-over-budget.example.com",
                window
            ),
            "the global cap stops a scanner from flooding the log"
        );

        // The next window has a fresh budget.
        assert!(should_report_unmatched_sni(
            "issue-132-next-window.example.com",
            window + UNMATCHED_SNI_REPORT_INTERVAL
        ));
    }

    fn get_tls_pem() -> (String, String) {
        // spellchecker:off
        (
            r###"-----BEGIN CERTIFICATE-----
MIID/TCCAmWgAwIBAgIQJUGCkB1VAYha6fGExkx0KTANBgkqhkiG9w0BAQsFADBV
MR4wHAYDVQQKExVta2NlcnQgZGV2ZWxvcG1lbnQgQ0ExFTATBgNVBAsMDHZpY2Fu
c29AdHJlZTEcMBoGA1UEAwwTbWtjZXJ0IHZpY2Fuc29AdHJlZTAeFw0yNDA3MDYw
MjIzMzZaFw0yNjEwMDYwMjIzMzZaMEAxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9w
bWVudCBjZXJ0aWZpY2F0ZTEVMBMGA1UECwwMdmljYW5zb0B0cmVlMIIBIjANBgkq
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv5dbylSPQNARrpT/Rn7qZf6JmH3cueMp
YdOpctuPYeefT0Jdgp67bg17fU5pfyR2BWYdwyvHCNmKqLdYPx/J69hwTiVFMOcw
lVQJjbzSy8r5r2cSBMMsRaAZopRDnPy7Ls7Ji+AIT4vshUgL55eR7ACuIJpdtUYm
TzMx9PTA0BUDkit6z7bTMaEbjDmciIBDfepV4goHmvyBJoYMIjnAwnTFRGRs/QJN
d2ikFq999fRINzTDbRDP1K0Kk6+zYoFAiCMs9lEDymu3RmiWXBXpINR/Sv8CXtz2
9RTVwTkjyiMOPY99qBfaZTiy+VCjcwTGKPyus1axRMff4xjgOBewOwIDAQABo14w
XDAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHwYDVR0jBBgw
FoAUhU5Igu3uLUabIqUhUpVXjk1JVtkwFAYDVR0RBA0wC4IJcGluZ2FwLmlvMA0G
CSqGSIb3DQEBCwUAA4IBgQDBimRKrqnEG65imKriM2QRCEfdB6F/eP9HYvPswuAP
tvQ6m19/74qbtkd6vjnf6RhMbj9XbCcAJIhRdnXmS0vsBrLDsm2q98zpg6D04F2E
L++xTiKU6F5KtejXcTHHe23ZpmD2XilwcVDeGFu5BEiFoRH9dmqefGZn3NIwnIeD
Yi31/cL7BoBjdWku5Qm2nCSWqy12ywbZtQCbgbzb8Me5XZajeGWKb8r6D0Nb+9I9
OG7dha1L3kxerI5VzVKSiAdGU0C+WcuxfsKAP8ajb1TLOlBaVyilfqmiF457yo/2
PmTYzMc80+cQWf7loJPskyWvQyfmAnSUX0DI56avXH8LlQ57QebllOtKgMiCo7cr
CCB2C+8hgRNG9ZmW1KU8rxkzoddHmSB8d6+vFqOajxGdyOV+aX00k3w6FgtHOoKD
Ztdj1N0eTfn02pibVcXXfwESPUzcjERaMAGg1hoH1F4Gxg0mqmbySAuVRqNLnXp5
CRVQZGgOQL6WDg3tUUDXYOs=
-----END CERTIFICATE-----"###
                .to_string(),
            r###"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC/l1vKVI9A0BGu
lP9Gfupl/omYfdy54ylh06ly249h559PQl2CnrtuDXt9Tml/JHYFZh3DK8cI2Yqo
t1g/H8nr2HBOJUUw5zCVVAmNvNLLyvmvZxIEwyxFoBmilEOc/LsuzsmL4AhPi+yF
SAvnl5HsAK4gml21RiZPMzH09MDQFQOSK3rPttMxoRuMOZyIgEN96lXiCgea/IEm
hgwiOcDCdMVEZGz9Ak13aKQWr3319Eg3NMNtEM/UrQqTr7NigUCIIyz2UQPKa7dG
aJZcFekg1H9K/wJe3Pb1FNXBOSPKIw49j32oF9plOLL5UKNzBMYo/K6zVrFEx9/j
GOA4F7A7AgMBAAECggEAWNDkx2XtxsDuAX2m3VpGdSPLS3rFURMCgwwpGEq6LEvA
qXB9gujswHbVkWBBPaR8ZcJR98EaknquccoUyaaF56Q9Y6yZZ7M07XS4vREUs06T
8wEX9Ec6BcjTOW/77BGpAGjyO7qOf7nA2oRsqF62Ua57CjglSryLU9nKxeCUZaEa
HWbpn/AVieddIBdCSK1ANFgXb1ySA3Rh2IaMggql1n2+gk2s4qyAScarNSz0PDps
v65iK1ZAABmQEItsklBE8XddIK0BE5ciaLShK+BLX/bnPjCle2QGdDOtbNKfn3Ab
8gMmY9q4/isO0i8njeNWtgrmOKpL8ETxbzCDGwqdEQKBgQDxe3nuxeDJSXUaj4Vl
LMJ+jln8AZTEegt5T0lm3kke4vJTyQAjwCtWrxB8xario5uWwf0Np/NvLvqJI7e4
+KIJF/5Vy15QngUHJ0c5D8Fm0DufWI9btuZDG3EYeqs4NRbc1Vu+QBziwZXvemkU
2hHwnVYn3lc2WKgiEXcLf2SAQwKBgQDLHAkc9JzWOnj6YIb/WWLGQxu7kVW6T3Fr
f+c4IZN9IhbjxrRilMG0Z/kQDX8dD2b3suOD+QjBZ1rJR34xDVGPPhbHx+3j+2rK
piUZLPAqk+vODHlx9ST9V7RklZnsitQpxZLI5OhylIKXkTk6I92jDUJNRF9ooeoV
zi2FHQasqQKBgFJg0g7PeEiSg51k+peyNkNgInhivbJtA/8FOkAaco1T1GEav65y
fxZaMGCwOgSI1aoPUVlYQyZZu2QPSDyUrQo3Ii94ahtMXOC82IIxysNdJAnO91DN
Sy33bZRxPHm3Oq5pJpv3WSNN8O06MCDJ57bSpbKCGfRTOEAu/xJwCgPrAoGBALtv
GN3WwvFTrpboA0yb8XIjNfGHMkSn0XQx6W+8VH5SuirjEU40FvnkRUzSF676qrwF
Ir6ET9cjCP3ccxDTSKPW2XDuCJOuTaPLZUrxVIUGUsKocl5+qu78Q+XaxNwsVZRi
1o176SLr+APlKZmExaEVuEzTvvQxD3Ol/A3udl1ZAoGBAKztzGZc2YG5nw62kJ8J
1XBrQG1rWuAMgrVbo/aDnPs04E31tPEOrZ2m7pKr/uGmf74OQeQrUaQ0+A5YZxrD
vmkKQHwfyX6cFGxuXwyCZa7q1E83qFNLPSZ0ZF8DHiJqeunLchxYm4uA4Y8BO1jK
aqcrKJfS+xaKWxXPiNlpBMG5
-----END PRIVATE KEY-----"###
                .to_string(),
        )
        // spellchecker:on
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_convert_tls_version() {
        let convert =
            |value: &str| convert_tls_version(&Some(value.to_string()));
        assert_eq!(Some(SslVersion::TLS1_1), convert("tlsv1.1").unwrap());
        assert_eq!(Some(SslVersion::TLS1_2), convert("TLSv1.2").unwrap());
        assert_eq!(Some(SslVersion::TLS1_3), convert("tlsv1.3").unwrap());
        assert_eq!(None, convert("").unwrap());
        assert_eq!(None, convert_tls_version(&None).unwrap());
        assert_eq!(
            "Invalid error, category: tls_version, tls version \"tlsv1.0\" is invalid, expected tlsv1.1, tlsv1.2 or tlsv1.3",
            convert("tlsv1.0").expect_err("error").to_string()
        );
    }

    /// A reload keeps the certificates whose configuration did not change
    /// and reports only the rebuilt ones.
    #[test]
    fn test_update_certificates_reuses_unchanged() {
        let (tls_cert, tls_key) = get_tls_pem();
        let conf = CertificateConf {
            tls_cert: Some(tls_cert),
            tls_key: Some(tls_key),
            domains: Some("a.example.com, b.example.com".to_string()),
            ..Default::default()
        };
        let configs = HashMap::from([("first".to_string(), conf.clone())]);
        let (certs, errors, updated) =
            update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty());
        assert_eq!(vec!["first".to_string()], updated);
        assert_eq!(2, certs.len());
        assert_eq!(
            true,
            Arc::ptr_eq(&certs["a.example.com"], &certs["b.example.com"])
        );

        // Same configuration: the same certificate object, nothing updated.
        let (again, errors, updated) = update_certificates(&configs, &certs);
        assert_eq!(true, errors.is_empty());
        assert_eq!(true, updated.is_empty());
        assert_eq!(
            true,
            Arc::ptr_eq(&certs["a.example.com"], &again["a.example.com"])
        );

        // A changed configuration is rebuilt; a broken one is reported and
        // left out.
        let mut changed = conf.clone();
        changed.is_default = Some(true);
        let configs = HashMap::from([
            ("first".to_string(), changed),
            (
                "broken".to_string(),
                CertificateConf {
                    tls_cert: Some("nope".to_string()),
                    tls_key: Some("nope".to_string()),
                    ..Default::default()
                },
            ),
        ]);
        let (next, errors, updated) = update_certificates(&configs, &again);
        assert_eq!(vec!["first".to_string()], updated);
        assert_eq!(1, errors.len());
        assert_eq!("broken", errors[0].0);
        assert_eq!(3, next.len());
        assert_eq!(
            false,
            Arc::ptr_eq(&again["a.example.com"], &next["a.example.com"])
        );
        assert_eq!(true, next.contains_key(DEFAULT_SERVER_NAME));
    }

    #[test]
    fn test_parse_certificate() {
        let (tls_cert, tls_key) = get_tls_pem();
        let cert_info = CertificateConf {
            tls_cert: Some(tls_cert),
            tls_key: Some(tls_key),
            is_default: Some(true),
            ..Default::default()
        };
        let dynamic_certificate: TlsCertificate =
            (&cert_info).try_into().unwrap();
        let info = dynamic_certificate.info.unwrap_or_default();

        assert_eq!("pingap.io", dynamic_certificate.domains.join(","));
        assert_eq!(
            "O=mkcert development CA, OU=vicanso@tree, CN=mkcert vicanso@tree",
            info.issuer
        );
        assert_eq!(1720232616, info.not_before);
        assert_eq!(1791253416, info.not_after);
        assert_eq!(true, dynamic_certificate.certificate.is_some());
    }
}
