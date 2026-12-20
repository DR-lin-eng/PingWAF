//! Certificate selection, TLS posture and client revocations.

use super::*;

pub(super) async fn load_ssl(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<Option<site_ssl::Model>, sea_orm::DbErr> {
    site_ssl::Entity::find()
        .filter(site_ssl::Column::SiteId.eq(site_id))
        .one(db)
        .await
}

/// The certificates a site can reach, split by how it reaches them.
///
/// Both halves matter and for different reasons: the posture row may *select* a
/// certificate of either kind, and a linked one is also the fallback material
/// when the site has none of its own (see [`pick_linked_certificate`]).
pub(super) struct SiteCertificates {
    /// Rows owned by this site (`site_certificates.site_id`).
    pub(super) own: Vec<site_certificates::Model>,
    /// Rows granted through `site_certificate_links`.
    pub(super) linked: Vec<site_certificates::Model>,
}

impl SiteCertificates {
    /// Every row the site can select, owned first.
    fn selectable(&self) -> impl Iterator<Item = &site_certificates::Model> {
        self.own.iter().chain(self.linked.iter())
    }
}

pub(super) async fn load_certificates(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<SiteCertificates, sea_orm::DbErr> {
    // Own certificates plus the ones shared through `site_certificate_links`;
    // the posture row may select either. One link query and one certificate
    // query, then the ownership split is a field comparison — the alternative
    // (a second certificate query for the linked half) would read the same rows
    // twice.
    let linked_ids: Vec<Uuid> = certificate_links::Entity::find()
        .filter(certificate_links::Column::SiteId.eq(site_id))
        .all(db)
        .await?
        .into_iter()
        .map(|link| link.certificate_id)
        .collect();
    let mut condition =
        Condition::any().add(site_certificates::Column::SiteId.eq(site_id));
    if !linked_ids.is_empty() {
        condition =
            condition.add(site_certificates::Column::Id.is_in(linked_ids));
    }
    let rows = site_certificates::Entity::find()
        .filter(condition)
        .order_by_desc(site_certificates::Column::UpdatedAt)
        .all(db)
        .await?;

    let mut certificates = SiteCertificates {
        own: Vec::with_capacity(rows.len()),
        linked: Vec::new(),
    };
    for row in rows {
        if row.site_id == Some(site_id) {
            certificates.own.push(row);
        } else {
            certificates.linked.push(row);
        }
    }
    Ok(certificates)
}

/// The hostnames a site answers for, as certificate coverage measures them.
///
/// Borrowed rather than copied: the bundle builder already holds the site row,
/// and the coverage check runs once per site.
#[derive(Clone, Copy)]
pub(super) struct SiteHosts<'a> {
    pub(super) domain: &'a str,
    pub(super) alternate: &'a [String],
}

/// The linked certificate that covers most of a site's hostnames, if any.
///
/// `site_certificate_links` says a site *may* serve a certificate; it does not
/// say which of several grants it should serve, so the material is chosen the
/// way an operator would read the warning list: the certificate naming the
/// fewest hostnames this site does not serve wins, because those are the ones
/// whose TLS handshake would fail.
///
/// Candidates must be servable — a complete PEM pair — and must cover at least
/// one of the site's hostnames:
///
/// - a linked ACME row that has not been issued yet has nothing to serve, and
///   must not shadow a usable grant;
/// - a certificate covering *none* of the site's hostnames is worse than no
///   certificate at all (a browser rejects the name instead of failing the
///   handshake), so it is skipped with a warning rather than injected.
///
/// Ties keep the first candidate in query order (`updated_at` descending) and
/// log the rest: two certificates covering a site equally well is an operator
/// decision the control plane should not make silently.
pub(super) fn pick_linked_certificate<'a>(
    site: SiteHosts<'_>,
    linked: &'a [site_certificates::Model],
) -> Option<&'a site_certificates::Model> {
    let served_count = std::iter::once(site.domain)
        .chain(site.alternate.iter().map(String::as_str))
        .filter(|host| !host.is_empty())
        .count();

    let mut best: Option<(&site_certificates::Model, usize)> = None;
    for cert in linked {
        let servable = cert
            .cert_pem
            .as_deref()
            .is_some_and(|pem| !pem.trim().is_empty())
            && cert
                .key_pem
                .as_deref()
                .is_some_and(|pem| !pem.trim().is_empty());
        if !servable {
            continue;
        }
        // "Covers the most" is measured on the *site* side: the hostnames this
        // certificate cannot validate are the ones whose handshake would fail.
        let uncovered =
            uncovered_site_hostnames(&cert.domain, site.domain, site.alternate)
                .len();
        if uncovered >= served_count {
            tracing::warn!(
                site_domain = %site.domain,
                cert_id = %cert.id,
                domain = %cert.domain,
                "linked certificate covers none of the site hostnames; not serving it"
            );
            continue;
        }
        match best {
            None => best = Some((cert, uncovered)),
            Some((_, kept_uncovered)) if uncovered < kept_uncovered => {
                best = Some((cert, uncovered));
            },
            Some((kept, kept_uncovered)) if uncovered == kept_uncovered => {
                tracing::warn!(
                    site_domain = %site.domain,
                    kept = %kept.id,
                    ignored = %cert.id,
                    "two linked certificates cover this site equally well; serving the newest"
                );
            },
            Some(_) => {},
        }
    }
    best.map(|(cert, _)| cert)
}

pub(super) fn ssl_to_proto(
    row: &site_ssl::Model,
    certs: &SiteCertificates,
    site: SiteHosts<'_>,
    mtls: &MtlsPush,
) -> SslConfig {
    // The posture row selects a certificate but does not copy its material:
    // the PEM of an uploaded certificate and every ACME setting (email,
    // challenge type, DNS provider config) live on the `site_certificates`
    // row only, so they are backfilled here for the agent.
    let selected = row
        .certificate_id
        .and_then(|id| certs.selectable().find(|cert| cert.id == id));
    // A selected certificate row wins over the legacy inline copy on
    // `site_ssl`. Preferring the inline PEM made a switch look ignored on
    // installations that predate the certificate table (their `site_ssl` row
    // still carries the old material).
    let mut cert_pem = selected
        .and_then(|cert| cert.cert_pem.clone())
        .or_else(|| row.cert_pem.clone())
        .unwrap_or_default();
    let mut key_pem = selected
        .and_then(|cert| cert.key_pem.clone())
        .or_else(|| row.key_pem.clone())
        .unwrap_or_default();
    let acme_email = row
        .acme_email
        .clone()
        .or_else(|| selected.and_then(|cert| cert.acme_email.clone()))
        .unwrap_or_default();
    let auto_renew =
        row.auto_renew || selected.is_some_and(|cert| cert.auto_renew);
    let acme_enabled = auto_renew && !acme_email.is_empty();
    let acme_challenge_type = acme_challenge_proto(
        row.acme_challenge_type.as_deref().or_else(|| {
            selected
                .as_ref()
                .map(|cert| cert.acme_challenge_type.as_str())
        }),
    );
    let acme_dns_provider = row
        .acme_dns_provider
        .clone()
        .or_else(|| selected.and_then(|cert| cert.acme_dns_provider.clone()))
        .unwrap_or_default();
    let acme_dns_config =
        json_to_string_map(&row.acme_dns_config.clone().or_else(|| {
            selected.and_then(|cert| cert.acme_dns_config.clone())
        }));
    let mut certificate_id = row
        .certificate_id
        .or(selected.map(|cert| cert.id))
        .map(|id| id.to_string())
        .unwrap_or_default();

    // Sharing, data plane side: a site that owns no material of its own serves
    // the best certificate linked to it. `site_certificate_links` used to grant
    // *selection* only, so a site that never picked a certificate out of its
    // grants served none — one uploaded PEM shared with three sites took effect
    // on the one site that selected it.
    //
    // The priority is the site's own intent first:
    //   1. the certificate its posture selects (or the legacy inline PEM),
    //   2. a linked certificate, but only when the site asked for neither an
    //      ACME order (`acme_enabled`) nor a generated certificate
    //      (`self_signed`),
    //   3. nothing, which leaves the handshake to fail as it did before.
    //
    // An injected certificate never creates an ACME order: `acme_enabled` stays
    // false, so a using site cannot renew a certificate it does not own.
    if cert_pem.trim().is_empty() && !acme_enabled && !row.self_signed {
        if let Some(cert) = pick_linked_certificate(site, &certs.linked) {
            cert_pem = cert.cert_pem.clone().unwrap_or_default();
            key_pem = cert.key_pem.clone().unwrap_or_default();
            // The edge attributes its certificate events through this id, and
            // the material really is that row's.
            certificate_id = cert.id.to_string();
            tracing::debug!(
                site_domain = %site.domain,
                cert_id = %cert.id,
                domain = %cert.domain,
                "serving a linked certificate"
            );
        }
    }

    SslConfig {
        cert_pem,
        key_pem,
        acme_enabled,
        acme_email,
        acme_challenge_type,
        acme_dns_provider,
        acme_dns_config,
        acme_issuer_agent_id: selected
            .and_then(|cert| cert.acme_issuer_agent_id)
            .map(|id| id.to_string())
            .unwrap_or_default(),
        min_tls_version: row.min_tls_version.clone(),
        hsts_enabled: row.hsts_enabled,
        hsts_max_age: row.hsts_max_age.max(0) as u32,
        always_use_https: row.always_use_https,
        enabled: row.https_enabled,
        max_tls_version: row.max_tls_version.clone().unwrap_or_default(),
        pq_mode: row.pq_mode.clone(),
        self_signed: row.self_signed,
        mtls_enabled: row.mtls_enabled,
        mtls_client_ca: row.mtls_client_ca.clone().unwrap_or_default(),
        certificate_id,
        // Revocations and the expected organization come from the managed-CA
        // tables loaded by the caller.
        mtls_revoked_fingerprints: mtls.revoked_fingerprints.clone(),
        mtls_organization: row.mtls_organization.clone().unwrap_or_default(),
        // Turning mTLS on means clients must present a certificate.
        mtls_require_client_cert: row.mtls_enabled
            && row.mtls_require_client_cert,
        http1_enabled: Some(row.http1_enabled),
        http2_enabled: Some(row.http2_enabled),
    }
}

/// The mTLS material a site adds to the pushed configuration that is not stored
/// on `site_ssl`: the fingerprints the edge rejects.
///
/// The trust anchor itself travels as `SslConfig.mtls_client_ca`; the edge
/// unions the anchors of every mTLS site into the shared TLS listener.
#[derive(Debug, Default, Clone)]
pub struct MtlsPush {
    pub revoked_fingerprints: Vec<String>,
}

/// Loads the mTLS material pushed to agents for one site.
///
/// Only revoked certificates are pushed: the edge compares the fingerprint of
/// whatever the client presents against this list, so it stays small.
pub(super) async fn load_mtls(
    db: &DatabaseConnection,
    site_id: Uuid,
) -> Result<MtlsPush, sea_orm::DbErr> {
    let revoked = mtls_client_certificate::Entity::find()
        .filter(mtls_client_certificate::Column::SiteId.eq(site_id))
        .filter(
            mtls_client_certificate::Column::Status
                .eq(client_cert_status::REVOKED),
        )
        .all(db)
        .await?;
    Ok(MtlsPush {
        revoked_fingerprints: revoked
            .into_iter()
            .map(|row| normalise_fingerprint(&row.fingerprint_sha256))
            .collect(),
    })
}
