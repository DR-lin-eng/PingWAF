//! Periodic upstream and downstream TLS handshake probes.

use std::net::ToSocketAddrs;
use std::sync::Arc;

use super::public_listen_addr;

/// Periodically probes every origin pool's TLS handshake and records the
/// negotiated key-exchange group for the agent heartbeat.
pub(super) fn spawn_tls_probe() {
    tokio::spawn(async {
        // Let the first configuration sync land before probing.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        loop {
            probe_origins().await;
            probe_downstream().await;
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        }
    });
}

async fn probe_origins() {
    let Some(agent) = pingwaf_agent::PingWafAgent::instance() else {
        return;
    };
    let cached = agent.rule_cache.all_sites();
    let global = cached.upstream_pq_mode.clone();
    for site in cached.sites.values() {
        for pool in &site.upstreams {
            let pool = pool.clone();
            let global = global.clone();
            let _ = tokio::task::spawn_blocking(move || {
                probe_origin(&pool, &global)
            })
            .await;
        }
    }
}

/// One probe: connect to the pool's first origin with a PQ-preferring rustls
/// client and record the negotiated group. Verification is off on purpose:
/// the probe asks "what group does the origin negotiate", and a self-signed
/// origin must still answer it. Using the rustls client here keeps the probe
/// independent of how the server binary linked OpenSSL (the release builds a
/// static OpenSSL whose symbols `dlsym(RTLD_DEFAULT)` cannot see).
fn probe_origin(
    pool: &pingwaf_agent::cache::UpstreamConfig,
    global: &str,
) -> Option<()> {
    if pool.sni.is_empty()
        || pool.peers.is_empty()
        || !pool.tunnel_id.is_empty()
    {
        return None;
    }
    let address = &pool.peers[0].address;
    let address = if address.contains(':') {
        address.clone()
    } else {
        format!("{address}:443")
    };
    let sock_addr = address.to_socket_addrs().ok()?.next()?;
    let mut tcp = std::net::TcpStream::connect_timeout(
        &sock_addr,
        std::time::Duration::from_secs(3),
    )
    .ok()?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok()?;

    let provider = Arc::new(rustls_kx_provider(&pool.pq_mode, global)?);
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from(pool.sni.clone()).ok()?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), server_name).ok()?;
    conn.complete_io(&mut tcp).ok()?;
    let group = conn.negotiated_key_exchange_group()?;
    let name = format!("{:?}", group.name());
    let pq = name.contains("MLKEM");
    pingap_core::record_upstream_posture(pingap_core::UpstreamTlsPosture {
        pool_id: pool.pool_id.clone(),
        kx_group: Some(name),
        pq: Some(pq),
    });
    Some(())
}

/// The rustls provider with the group order the pool asked for.
fn rustls_kx_provider(
    mode: &str,
    global: &str,
) -> Option<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mode = if mode.is_empty() || mode == "inherit" {
        global
    } else {
        mode
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = match mode {
        "prefer" | "" => rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),
        "require" => vec![kx_group::X25519MLKEM768],
        "off" => vec![kx_group::X25519, kx_group::SECP256R1],
        _ => return None,
    };
    Some(provider)
}

/// Accepts any origin certificate: the probe only asks which group the
/// origin negotiates, so a self-signed origin must still answer.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Self-probe of the local HTTPS listener for the rustls backend.
///
/// pingora 0.9.1's rustls `TlsRef` does not expose the negotiated group, so
/// the OpenSSL handshake callback has no rustls counterpart. Connecting to
/// the listener with each site's SNI measures exactly what a client sees —
/// the listener's configured group order and the negotiated result — without
/// a pingora patch.
async fn probe_downstream() {
    let Some(agent) = pingwaf_agent::PingWafAgent::instance() else {
        return;
    };
    let cached = agent.rule_cache.all_sites();
    let listen = public_listen_addr(
        "PINGWAF_LISTEN_HTTPS_ADDR",
        "PINGWAF_ANALYSIS_HTTPS_ADDR",
        443,
    );
    let Some(addr) = loopback_probe_addr(&listen) else {
        return;
    };
    for site in cached.sites.values() {
        let Some(ssl) = site.ssl_config.as_ref() else {
            continue;
        };
        if !ssl.enabled {
            continue;
        }
        let site_id = site.site_id.to_string();
        let domain = site.domain.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            probe_downstream_one(addr, &site_id, &domain)
        })
        .await;
    }
}

/// A connectable address for a listen spec (`[::]:443`, `0.0.0.0:443`,
/// `127.0.0.1:8443`, a comma-separated list).
fn loopback_probe_addr(listen: &str) -> Option<std::net::SocketAddr> {
    let first = listen.split(',').next()?.trim();
    let (host, port) = first.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host.trim_matches(['[', ']']);
    let host = match host {
        "" | "0.0.0.0" | "::" => "127.0.0.1",
        other => other,
    };
    let address = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    address.to_socket_addrs().ok()?.next()
}

fn probe_downstream_one(
    addr: std::net::SocketAddr,
    site_id: &str,
    domain: &str,
) -> Option<()> {
    let mut tcp = std::net::TcpStream::connect_timeout(
        &addr,
        std::time::Duration::from_secs(3),
    )
    .ok()?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok()?;
    let provider = Arc::new(rustls_kx_provider("prefer", "")?);
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from(domain.to_string()).ok()?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), server_name).ok()?;
    conn.complete_io(&mut tcp).ok()?;
    let group = conn.negotiated_key_exchange_group()?;
    let name = format!("{:?}", group.name());
    let version = conn.protocol_version().map(|version| match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        other => format!("{other:?}"),
    });
    pingap_core::record_tls_posture(
        &format!("{site_id}_loc"),
        pingap_core::TlsPostureSample {
            tls_version: version,
            kx_group: Some(name.clone()),
            pq: Some(name.contains("MLKEM")),
        },
    );
    Some(())
}
