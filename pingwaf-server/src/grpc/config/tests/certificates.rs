use super::*;

/* ── Linked certificates reach the data plane ─────────────────── */

/// A linked certificate row as `site_certificate_links` makes it visible:
/// owned by another site, carrying a complete PEM pair unless `pem` is
/// `None` (an ACME order that has not been issued yet).
fn linked_cert(domain: &str, pem: Option<&str>) -> site_certificates::Model {
    site_certificates::Model {
        id: Uuid::new_v4(),
        site_id: Some(Uuid::new_v4()),
        domain: domain.to_string(),
        cert_pem: pem.map(|pem| format!("{pem}-CERT")),
        key_pem: pem.map(|pem| format!("{pem}-KEY")),
        issuer: None,
        not_before: None,
        expires_at: None,
        auto_renew: true,
        acme_email: None,
        acme_challenge_type: acme_challenge::HTTP_01.to_string(),
        acme_dns_provider: None,
        acme_dns_config: None,
        acme_issuer_agent_id: None,
        status: "active".to_string(),
        failure_reason: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// A posture row that selects nothing and asks for nothing: the shape of a
/// site a certificate was just bound to.
fn bare_ssl_row(site_id: Uuid) -> site_ssl::Model {
    site_ssl::Model {
        id: Uuid::new_v4(),
        site_id,
        cert_pem: None,
        key_pem: None,
        issuer: None,
        domain: "a.example.com".to_string(),
        expires_at: None,
        auto_renew: true,
        acme_email: None,
        acme_challenge_type: None,
        acme_dns_provider: None,
        acme_dns_config: None,
        https_enabled: true,
        min_tls_version: "1.2".to_string(),
        max_tls_version: None,
        pq_mode: "prefer".to_string(),
        last_tls_version: None,
        last_kx_group: None,
        last_pq: None,
        last_posture_at: None,
        last_tls_backend: None,
        last_pq_available: None,
        self_signed: false,
        certificate_id: None,
        mtls_enabled: false,
        mtls_client_ca: None,
        mtls_organization: None,
        mtls_require_client_cert: false,
        hsts_enabled: false,
        hsts_max_age: 0,
        always_use_https: false,
        http1_enabled: true,
        http2_enabled: true,
        created_at: Utc::now(),
    }
}

fn certs(
    own: Vec<site_certificates::Model>,
    linked: Vec<site_certificates::Model>,
) -> SiteCertificates {
    SiteCertificates { own, linked }
}

fn hosts<'a>(domain: &'a str, alternate: &'a [String]) -> SiteHosts<'a> {
    SiteHosts { domain, alternate }
}

/// The gap this closes: sharing a certificate only granted *selection*, so a
/// site that never picked one out of its grants served no certificate at
/// all. A site with no material of its own now serves the linked PEM.
#[test]
fn a_linked_certificate_is_injected_when_the_site_has_none_of_its_own() {
    let site_id = Uuid::new_v4();
    let row = bare_ssl_row(site_id);
    let linked = vec![linked_cert("a.example.com", Some("linked"))];

    let ssl = ssl_to_proto(
        &row,
        &certs(Vec::new(), linked),
        hosts("a.example.com", &[]),
        &MtlsPush::default(),
    );

    assert_eq!(ssl.cert_pem, "linked-CERT");
    assert_eq!(ssl.key_pem, "linked-KEY");
    // The edge attributes its certificate events through this id, and the
    // material really is that row's.
    assert!(!ssl.certificate_id.is_empty());
    // Sharing must never turn a certificate into an ACME order for the
    // site that borrowed it.
    assert!(!ssl.acme_enabled);
    // ... nor switch HTTPS on: that stays the site's own setting.
    assert!(ssl.enabled);
}

/// The priority rule: what the site chose itself always wins, so adding a
/// link never silently replaces a certificate the operator selected.
#[test]
fn an_owned_selected_certificate_wins_over_a_linked_one() {
    let site_id = Uuid::new_v4();
    let mut row = bare_ssl_row(site_id);
    let mut own = linked_cert("a.example.com", Some("own"));
    own.site_id = Some(site_id);
    row.certificate_id = Some(own.id);
    let own_id = own.id.to_string();

    let ssl = ssl_to_proto(
        &row,
        &certs(
            vec![own],
            vec![linked_cert("a.example.com", Some("linked"))],
        ),
        hosts("a.example.com", &[]),
        &MtlsPush::default(),
    );

    assert_eq!(ssl.cert_pem, "own-CERT");
    assert_eq!(ssl.certificate_id, own_id);
}

/// ... and a site with no link keeps the historical behaviour: an HTTPS
/// posture with no material, which the edge reports as a failed handshake
/// rather than serving someone else's certificate.
#[test]
fn a_site_without_links_gets_no_certificate() {
    let row = bare_ssl_row(Uuid::new_v4());
    let ssl = ssl_to_proto(
        &row,
        &certs(Vec::new(), Vec::new()),
        hosts("a.example.com", &[]),
        &MtlsPush::default(),
    );

    assert!(ssl.cert_pem.is_empty());
    assert!(ssl.key_pem.is_empty());
    assert!(ssl.certificate_id.is_empty());
}

/// Several grants, one winner: the certificate that leaves the fewest site
/// hostnames uncovered, i.e. the one whose handshake will actually work for
/// most of the site.
#[test]
fn the_linked_certificate_covering_most_hostnames_wins() {
    let row = bare_ssl_row(Uuid::new_v4());
    let alternate = vec!["b.example.com".to_string()];
    let linked = vec![
        linked_cert("a.example.com", Some("narrow")),
        linked_cert("a.example.com,b.example.com", Some("wide")),
    ];

    let ssl = ssl_to_proto(
        &row,
        &certs(Vec::new(), linked),
        hosts("a.example.com", &alternate),
        &MtlsPush::default(),
    );

    assert_eq!(ssl.cert_pem, "wide-CERT");
}

/// A grant that covers nothing is worse than no certificate — the browser
/// rejects the name instead of the handshake failing — so it is not served.
#[test]
fn a_linked_certificate_covering_nothing_is_not_injected() {
    let row = bare_ssl_row(Uuid::new_v4());
    let ssl = ssl_to_proto(
        &row,
        &certs(Vec::new(), vec![linked_cert("other.com", Some("wrong"))]),
        hosts("a.example.com", &[]),
        &MtlsPush::default(),
    );

    assert!(ssl.cert_pem.is_empty());
}

/// A linked row whose order has not been issued carries no PEM: it must not
/// shadow a grant that can actually be served.
#[test]
fn an_unissued_linked_certificate_never_shadows_a_servable_one() {
    let row = bare_ssl_row(Uuid::new_v4());
    let linked = vec![
        linked_cert("a.example.com", None),
        linked_cert("a.example.com", Some("issued")),
    ];

    let ssl = ssl_to_proto(
        &row,
        &certs(Vec::new(), linked),
        hosts("a.example.com", &[]),
        &MtlsPush::default(),
    );

    assert_eq!(ssl.cert_pem, "issued-CERT");
}

/// The site's own ACME intent outranks a linked certificate: a site waiting
/// for its own order must not start serving someone else's PEM, which would
/// pre-empt the order it asked for.
#[test]
fn an_acme_site_is_not_preempted_by_a_linked_certificate() {
    let mut row = bare_ssl_row(Uuid::new_v4());
    row.acme_email = Some("admin@example.com".to_string());

    let ssl = ssl_to_proto(
        &row,
        &certs(Vec::new(), vec![linked_cert("a.example.com", Some("x"))]),
        hosts("a.example.com", &[]),
        &MtlsPush::default(),
    );

    assert!(ssl.cert_pem.is_empty());
    assert!(ssl.acme_enabled);
}

/// Same for a self-signed site: the posture asks the edge to generate a
/// certificate, so it keeps doing that.
#[test]
fn a_self_signed_site_is_not_preempted_by_a_linked_certificate() {
    let mut row = bare_ssl_row(Uuid::new_v4());
    row.self_signed = true;

    let ssl = ssl_to_proto(
        &row,
        &certs(Vec::new(), vec![linked_cert("a.example.com", Some("x"))]),
        hosts("a.example.com", &[]),
        &MtlsPush::default(),
    );

    assert!(ssl.cert_pem.is_empty());
    assert!(ssl.self_signed);
}
