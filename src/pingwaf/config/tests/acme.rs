use super::*;

#[test]
fn acme_http01_conf_marks_acme_without_dns_fields() {
    let ssl = acme_ssl();
    let cert = acme_certificate_conf(&ssl, "a.example.com".to_string())
        .expect("plain hostnames issue over http-01");
    assert_eq!(cert.acme.as_deref(), Some("http://admin@example.com"));
    assert_eq!(cert.domains.as_deref(), Some("a.example.com"));
    assert_eq!(cert.dns_challenge, None);
    assert_eq!(cert.dns_provider, None);
}

/// Issue #132: while an ACME order is pending the site is served by the
/// generated leaf (the control plane keeps it as the fallback). The same
/// entry has to keep the ACME marker, or keeping the site reachable would
/// silently stop the order from ever completing.
#[test]
fn a_fallback_leaf_does_not_disable_the_acme_order() {
    let mut site = site_rules("site1", "sub.example.com");
    site.upstreams = vec![pool("", vec![peer("10.0.0.1:8080")])];
    let mut ssl = acme_ssl();
    ssl.cert_pem = "LEAF".to_string();
    ssl.key_pem = "LEAFKEY".to_string();
    ssl.acme_enabled = true;
    site.ssl_config = Some(ssl);

    let config = cached_rules_to_pingap_config(
        &one_site_cache(site),
        Path::new("/tmp/pingwaf-test-cache"),
    )
    .expect("config should build");

    let cert = config
        .certificates
        .get("site1_cert")
        .expect("the fallback leaf is served while the order runs");
    assert_eq!(cert.domains.as_deref(), Some("sub.example.com"));
    assert_eq!(
        cert.tls_cert.as_deref(),
        Some("LEAF"),
        "the leaf must be present, or the handshake has nothing to present"
    );
    assert_eq!(
        cert.acme.as_deref(),
        Some("http://admin@example.com"),
        "keeping the leaf must not drop the pending order"
    );
}

#[test]
fn acme_wildcards_are_skipped_unless_dns01_is_usable() {
    // http-01 cannot validate a wildcard: the order is dropped instead
    // of retried forever.
    let ssl = acme_ssl();
    assert!(acme_certificate_conf(&ssl, "*.example.com".to_string()).is_none());
    assert!(
        acme_certificate_conf(&ssl, "example.com,*.example.com".to_string())
            .is_none()
    );

    // dns-01 with a provider that resolves to no endpoint falls back to
    // http-01, so a wildcard is dropped there too.
    let mut ssl = acme_ssl();
    ssl.acme_challenge_type = "AcmeDns01".to_string();
    ssl.acme_dns_provider = "not-a-provider".to_string();
    assert!(acme_certificate_conf(&ssl, "*.example.com".to_string()).is_none());

    // Manual mode renders no DNS challenge either.
    ssl.acme_dns_provider = "manual".to_string();
    assert!(acme_certificate_conf(&ssl, "*.example.com".to_string()).is_none());

    // A real provider issues the wildcard through dns-01.
    ssl.acme_dns_provider = "ali".to_string();
    let cert = acme_certificate_conf(&ssl, "*.example.com".to_string())
        .expect("dns-01 issues wildcards");
    assert_eq!(cert.dns_challenge, Some(true));
    assert_eq!(cert.dns_provider.as_deref(), Some("ali"));

    // The unknown-provider fallback still serves plain hostnames.
    ssl.acme_challenge_type = "AcmeDns01".to_string();
    ssl.acme_dns_provider = "not-a-provider".to_string();
    assert!(acme_certificate_conf(&ssl, "a.example.com".to_string()).is_some());
}

#[test]
fn acme_dns01_conf_builds_provider_endpoint_with_credentials() {
    let mut ssl = acme_ssl();
    ssl.acme_challenge_type = "AcmeDns01".to_string();
    // "aliyun" is an accepted alias; the canonical name the config
    // carries is "ali".
    ssl.acme_dns_provider = "aliyun".to_string();
    ssl.acme_dns_config
        .insert("access_key_id".to_string(), "AK 1/2".to_string());
    ssl.acme_dns_config
        .insert("access_key_secret".to_string(), "s3cret".to_string());

    let cert = acme_certificate_conf(&ssl, "a.example.com".to_string())
        .expect("ali resolves to an endpoint");
    assert_eq!(cert.dns_challenge, Some(true));
    assert_eq!(cert.dns_provider.as_deref(), Some("ali"));
    let url = cert.dns_service_url.expect("service url");
    assert!(url.starts_with("https://alidns.aliyuncs.com?"), "{url}");
    assert!(url.contains("access_key_id=AK%201%2F2"), "{url}");
    assert!(url.contains("access_key_secret=s3cret"), "{url}");
}

#[test]
fn route53_keeps_apex_and_wildcard_in_one_dns_order() {
    let mut ssl = acme_ssl();
    ssl.acme_challenge_type = "AcmeDns01".to_string();
    ssl.acme_dns_provider = "Route53".to_string();
    ssl.acme_dns_config
        .insert("hosted_zone_id".into(), "/hostedzone/Z123".into());
    let domains = "example.com,*.example.com";
    let cert = acme_certificate_conf(&ssl, domains.into()).unwrap();
    assert_eq!(cert.domains.as_deref(), Some(domains));
    assert_eq!(cert.dns_challenge, Some(true));
    assert_eq!(cert.dns_provider.as_deref(), Some("route53"));
    assert_eq!(
        pingap_config::parse_route53_service_url(
            cert.dns_service_url.as_deref().unwrap()
        )
        .unwrap(),
        Some("Z123".into()),
    );
}

#[test]
fn synced_route53_pem_retains_renewal_configuration() {
    let mut ssl = acme_ssl();
    ssl.acme_enabled = true;
    ssl.acme_challenge_type = "AcmeDns01".into();
    ssl.acme_dns_provider = "route53".into();
    ssl.cert_pem = "issued PEM".into();
    ssl.key_pem = "issued key".into();
    let domains = "example.com,*.example.com";
    let cert = site_certificate_conf(&ssl, domains.into()).unwrap();
    assert_eq!(cert.tls_cert.as_deref(), Some("issued PEM"));
    assert!(cert.acme.is_some());
    assert_eq!(cert.dns_provider.as_deref(), Some("route53"));

    // Every managed provider keeps renewing after the synced PEM comes
    // back, not just Route 53.
    ssl.acme_dns_provider = "cf".into();
    let cert = site_certificate_conf(&ssl, domains.into()).unwrap();
    assert!(cert.acme.is_some());
    assert_eq!(cert.dns_provider.as_deref(), Some("cf"));

    // HTTP-01 certificates are managed the same way. The wildcard domain set
    // cannot be validated over HTTP-01, so use an apex-only set here.
    ssl.acme_challenge_type = "AcmeHttp01".into();
    ssl.acme_dns_provider.clear();
    let cert = site_certificate_conf(&ssl, "example.com".into()).unwrap();
    assert!(cert.acme.is_some());
    assert_eq!(cert.dns_challenge, None);

    ssl.acme_enabled = false;
    let cert = site_certificate_conf(&ssl, domains.into()).unwrap();
    assert_eq!(cert.tls_cert.as_deref(), Some("issued PEM"));
    assert!(cert.acme.is_none());
}

#[test]
fn hurricane_electric_renewal_uses_the_fixed_endpoint() {
    let mut ssl = acme_ssl();
    ssl.acme_challenge_type = "AcmeDns01".into();
    ssl.acme_dns_provider = "Hurricane-Electric".into();
    ssl.acme_dns_config = HashMap::from([
        ("username".into(), "user+issuer@example.com".into()),
        ("password".into(), "pass &+#".into()),
    ]);

    ssl.cert_pem = "issued PEM".into();
    ssl.key_pem = "issued key".into();
    let cert = site_certificate_conf(&ssl, "example.com,*.example.com".into())
        .expect("Hurricane Electric ACME config");
    assert!(cert.acme.is_some());
    assert_eq!(cert.tls_cert.as_deref(), Some("issued PEM"));
    assert_eq!(cert.dns_challenge, Some(true));
    assert_eq!(cert.dns_provider.as_deref(), Some("he"));
    assert_eq!(
        pingap_config::parse_he_service_url(
            cert.dns_service_url.as_deref().expect("HE URL")
        )
        .unwrap(),
        ("user+issuer@example.com".into(), "pass &+#".into()),
    );
}

#[test]
fn regional_endpoint_applies_only_to_huawei() {
    let config = HashMap::from([("region".into(), "test-region".into())]);
    for (provider, endpoint) in [
        ("huawei", "https://dns.test-region.myhuaweicloud.com"),
        ("route53", "https://route53.amazonaws.com"),
        ("cf", "https://api.cloudflare.com"),
        ("ali", "https://alidns.aliyuncs.com"),
        ("tencent", "https://dnspod.tencentcloudapi.com"),
    ] {
        assert_eq!(
            acme_dns_service_url(provider, &config).as_deref(),
            Some(endpoint)
        );
    }
}

#[test]
fn acme_dns01_unknown_provider_stays_on_http01() {
    let mut ssl = acme_ssl();
    ssl.acme_challenge_type = "AcmeDns01".to_string();
    ssl.acme_dns_provider = "not-a-provider".to_string();

    let cert = acme_certificate_conf(&ssl, "a.example.com".to_string())
        .expect("unknown providers fall back to http-01");
    assert_eq!(cert.dns_challenge, None);
    assert_eq!(cert.dns_provider, None);
}

#[test]
fn merge_config_state_empty_prev_is_identity() {
    let new_toml = "[certificates.c1]\ntls_key = \"k\"\n";
    assert_eq!(merge_config_state(new_toml, ""), new_toml);
}

#[test]
fn merge_config_state_carries_issued_pems_and_storages() {
    let prev_toml = "\
[certificates.c1]
tls_cert = \"ISSUED\"
tls_key = \"KEY\"

[certificates.c2]
tls_cert = \"UPLOAD\"
tls_key = \"UPKEY\"

[storages.acme]
type = \"file\"
path = \"/tmp/acme\"
";
    let new_toml = "\
[certificates.c1]
acme = \"http://a@example.com\"

[certificates.c2]
tls_cert = \"NEWUPLOAD\"
tls_key = \"NEWKEY\"
";
    let merged = merge_config_state(new_toml, prev_toml)
        .parse::<toml::Table>()
        .expect("merged config must parse");

    let c1 = merged
        .get("certificates")
        .and_then(|v| v.get("c1"))
        .expect("c1 entry");
    assert_eq!(
        c1.get("tls_cert").and_then(|v| v.as_str()),
        Some("ISSUED"),
        "issued pem must be carried over"
    );
    assert_eq!(
        c1.get("tls_key").and_then(|v| v.as_str()),
        Some("KEY"),
        "issued key must be carried over"
    );

    let c2 = merged
        .get("certificates")
        .and_then(|v| v.get("c2"))
        .expect("c2 entry");
    assert_eq!(
        c2.get("tls_cert").and_then(|v| v.as_str()),
        Some("NEWUPLOAD"),
        "fresh upload must win over the previous pem"
    );

    let storages = merged.get("storages").expect("storages section");
    assert_eq!(
        storages
            .get("acme")
            .and_then(|v| v.get("path"))
            .and_then(|v| v.as_str()),
        Some("/tmp/acme")
    );
}
