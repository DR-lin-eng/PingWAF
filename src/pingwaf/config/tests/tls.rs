use super::*;

#[test]
fn acme_certificate_survives_a_site_without_an_upstream() {
    let mut site = site_rules("site1", "acme.example.com");
    site.upstreams.clear();
    site.ssl_config = Some(acme_ssl());

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("an ACME certificate is valid work without a proxy location");

    assert!(config.locations.is_empty());
    assert!(config.certificates.contains_key("site1_cert"));
    assert_eq!(
        config
            .servers
            .get("pingwaf")
            .and_then(|server| server.locations.as_ref())
            .map(Vec::len),
        Some(0)
    );
    // The configuration must survive the same parser used by the data
    // plane: a certificate-only site still needs its 80/443 listeners.
    let servers = parse_from_conf(config);
    let addrs: Vec<&str> =
        servers.iter().map(|server| server.addr.as_str()).collect();
    assert!(listens_on(addrs.iter().copied(), 80), "{servers:?}");
    assert!(listens_on(addrs.iter().copied(), 443), "{servers:?}");
}

fn default_certificate_domains(config: &PingapConfig) -> Vec<String> {
    config
        .certificates
        .values()
        .filter(|cert| cert.is_default == Some(true))
        .filter_map(|cert| cert.domains.clone())
        .collect()
}

/// A client that sends no SNI (health checks, old scanners) gets the
/// listener default instead of a refused handshake. The provider registers
/// exactly one certificate as the default, keyed `*`.
#[test]
fn first_certificate_is_the_default_for_no_sni_clients() {
    let mut site = site_rules("site1", "a.example.com");
    site.ssl_config = Some(site_ssl("a.example.com"));
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let defaults = default_certificate_domains(&config);
    assert_eq!(defaults.len(), 1);
    assert!(defaults[0].contains("a.example.com"));
}

/// The default must not depend on HashMap iteration order: the smallest
/// domain wins, so the certificate a no-SNI client sees is stable across
/// restarts and config syncs.
#[test]
fn the_smallest_domain_is_the_default_certificate() {
    let mut site_a = site_rules("site-a", "a.example.com");
    site_a.ssl_config = Some(site_ssl("a.example.com"));
    let mut site_b = site_rules("site-b", "b.example.com");
    site_b.ssl_config = Some(site_ssl("b.example.com"));
    let mut cached = one_site_cache(site_b);
    cached
        .sites
        .insert(site_a.site_id.clone(), Arc::new(site_a));
    let config = cached_rules_to_pingap_config(
        &cached,
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let defaults = default_certificate_domains(&config);
    assert_eq!(defaults.len(), 1);
    assert!(defaults[0].contains("a.example.com"));
}

#[test]
fn certified_sites_split_plaintext_and_tls_servers() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    site.ssl_config = Some(acme_ssl());
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    assert_eq!(config.servers.len(), 2);
    let http = config.servers.get("pingwaf").expect("http server");
    assert_eq!(extract_port(&http.addr), "80");
    assert_eq!(http.ipv6_only, expected_ipv6_only(&http.addr));
    assert_eq!(http.global_certificates, Some(false));
    let tls = config.servers.get("pingwaf_tls").expect("tls server");
    assert_eq!(extract_port(&tls.addr), "443");
    assert_eq!(tls.ipv6_only, expected_ipv6_only(&tls.addr));
    assert_eq!(tls.global_certificates, Some(true));
    let names = tls.locations.as_deref().expect("tls locations");
    assert_eq!(names, http.locations.as_deref().expect("http locations"));
    assert!(names.contains(&"site1_loc".to_string()));
}

/// The consumer half of "a shared certificate reaches the edge": the control
/// plane injects the linked PEM into `SslConfig`, and this translation is
/// what turns it into the certificate the listener actually serves.
///
/// The site's **own** hostname set is what the certificate is presented for
/// — a shared PEM is not served under the owner's names — and no ACME task
/// is attached, because a certificate the site does not own is not the
/// site's to renew.
#[test]
fn an_injected_certificate_pem_is_served_for_the_site_hostnames() {
    let mut site = site_rules("site1", "a.example.com");
    site.alternate_domains = vec!["b.example.com".into()];
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    // The shape a linked certificate takes on the wire: a PEM pair and no
    // ACME order of the site's own.
    let mut ssl = acme_ssl();
    ssl.cert_pem = "-----BEGIN CERTIFICATE-----\nLINKED\n".to_string();
    ssl.key_pem = "-----BEGIN PRIVATE KEY-----\nLINKED\n".to_string();
    ssl.acme_enabled = false;
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let cert = config
        .certificates
        .get("site1_cert")
        .expect("the injected PEM is served");
    assert_eq!(cert.domains.as_deref(), Some("a.example.com,b.example.com"));
    assert_eq!(
        cert.tls_cert.as_deref(),
        Some("-----BEGIN CERTIFICATE-----\nLINKED\n")
    );
    assert_eq!(cert.acme, None);
    // ... and the TLS listener exists to serve it.
    assert!(
        config
            .servers
            .get("pingwaf_tls")
            .is_some_and(|server| server.global_certificates == Some(true))
    );
}

#[test]
fn a_generated_self_signed_certificate_is_served_for_the_site() {
    let mut site = site_rules("site1", "a.example.com");
    site.alternate_domains = vec!["www.a.example.com".into()];
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    // Exactly the shape the control plane stores for a self-signed site:
    // the issued leaf lands in `cert_pem`, not in an ACME order.
    let alternates: Vec<String> = site
        .alternate_domains
        .iter()
        .map(|domain| domain.to_string())
        .collect();
    let issued = pingwaf_server::site_cert::issue(
        &site.domain,
        &alternates,
        pingwaf_server::site_cert::SITE_CERT_DAYS,
    )
    .expect("a site certificate must be issuable");
    let mut ssl = acme_ssl();
    ssl.cert_pem = issued.cert_pem;
    ssl.key_pem = issued.key_pem;
    ssl.acme_enabled = false;
    ssl.self_signed = true;
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let cert = config
        .certificates
        .get("site1_cert")
        .expect("the generated leaf is served");
    assert_eq!(
        cert.domains.as_deref(),
        Some("a.example.com,www.a.example.com")
    );
    assert_eq!(cert.acme, None, "a self-signed site must not order ACME");
    assert!(
        cert.tls_cert
            .as_deref()
            .is_some_and(|pem| pem.contains("BEGIN CERTIFICATE"))
    );
    assert!(
        config
            .servers
            .get("pingwaf_tls")
            .is_some_and(|server| server.global_certificates == Some(true))
    );
}

#[test]
fn mtls_sites_contribute_their_ca_to_the_tls_listener() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    let mut ssl = acme_ssl();
    ssl.mtls_enabled = true;
    ssl.mtls_client_ca = "-----BEGIN CERTIFICATE-----\nCA1\n".to_string();
    site.ssl_config = Some(ssl);
    let mut second = site_rules("site2", "b.example.com");
    second.upstreams = vec![pool("pool2", vec![peer("10.0.0.2:8080")])];
    let mut second_ssl = acme_ssl();
    second_ssl.mtls_enabled = true;
    second_ssl.mtls_client_ca = "-----BEGIN CERTIFICATE-----\nCA2".to_string();
    second.ssl_config = Some(second_ssl);
    // A site with the plain TLS posture must not add an anchor.
    let mut plain = site_rules("site3", "c.example.com");
    plain.upstreams = vec![pool("pool3", vec![peer("10.0.0.3:8080")])];
    plain.ssl_config = Some(acme_ssl());

    let mut cache = one_site_cache(site);
    cache.sites.insert("site2".into(), Arc::new(second));
    cache.sites.insert("site3".into(), Arc::new(plain));
    let config = cached_rules_to_pingap_config(
        &cache,
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let tls = config.servers.get("pingwaf_tls").expect("tls server");
    let bundle = tls.client_ca_pem.as_deref().expect("client ca bundle");
    assert!(bundle.contains("CA1"), "{bundle}");
    assert!(bundle.contains("CA2"), "{bundle}");
    // The plaintext listener never verifies client certificates.
    let http = config.servers.get("pingwaf").expect("http server");
    assert_eq!(http.client_ca_pem, None);
}

#[test]
fn sites_without_mtls_leave_client_verification_off() {
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    // mTLS disabled even though an anchor is on file.
    let mut ssl = acme_ssl();
    ssl.mtls_client_ca = "-----BEGIN CERTIFICATE-----\nCA1".to_string();
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let tls = config.servers.get("pingwaf_tls").expect("tls server");
    assert_eq!(tls.client_ca_pem, None);
}

#[test]
fn sites_without_certificates_still_bind_tls() {
    // 443 comes up even with an empty certificate provider: handshakes
    // fail until the first certificate lands, but the port is listening
    // and the certificate takes effect without a restart.
    let mut site = site_rules("site1", "a.example.com");
    let mut default_pool = pool("pool1", vec![peer("10.0.0.1:8080")]);
    default_pool.is_default = true;
    site.upstreams = vec![default_pool];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    assert_eq!(config.servers.len(), 2);
    let server = config.servers.get("pingwaf").expect("server");
    assert_eq!(extract_port(&server.addr), "80");
    assert_eq!(server.ipv6_only, expected_ipv6_only(&server.addr));
    assert_eq!(server.global_certificates, Some(false));
    let tls = config.servers.get("pingwaf_tls").expect("tls server");
    assert_eq!(extract_port(&tls.addr), "443");
    assert_eq!(tls.ipv6_only, expected_ipv6_only(&tls.addr));
    assert_eq!(tls.global_certificates, Some(true));
}

#[test]
fn tls_listener_advertises_http2_when_a_site_enables_it() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let mut ssl = acme_ssl();
    ssl.http1_enabled = Some(true);
    ssl.http2_enabled = Some(true);
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let tls = config
        .servers
        .get("pingwaf_tls")
        .expect("the 443 listener is always built");
    // Without these the listener kept pingap's default (h2 off), which is
    // why no site ever negotiated HTTP/2.
    assert_eq!(tls.enabled_h2, Some(true));
    assert_eq!(tls.http1_enabled, Some(true));
}

#[test]
fn tls_listener_leaves_protocols_unset_without_an_https_site() {
    // No site_ssl row at all: the listener must not be pinned to
    // h1=false/h2=false, which pingap-config rejects at startup.
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let tls = config
        .servers
        .get("pingwaf_tls")
        .expect("the 443 listener is always built");
    assert_eq!(tls.enabled_h2, None);
    assert_eq!(tls.http1_enabled, None);
}

#[test]
fn tls_listener_stays_http11_when_every_site_disables_http2() {
    let mut site = site_rules("site1", "a.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let mut ssl = acme_ssl();
    ssl.http1_enabled = Some(true);
    ssl.http2_enabled = Some(false);
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");
    let tls = config
        .servers
        .get("pingwaf_tls")
        .expect("the 443 listener is always built");
    assert_eq!(tls.enabled_h2, Some(false));
    assert_eq!(tls.http1_enabled, Some(true));
}
