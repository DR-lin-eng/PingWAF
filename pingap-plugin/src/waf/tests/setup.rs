use super::*;

#[test]
fn deferred_body_entry_limit_tracks_the_per_request_cap() {
    assert_eq!(deferred_body_max_entries(64 * 1024), 1024);
    assert_eq!(deferred_body_max_entries(8 * 1024 * 1024), 8);
    assert_eq!(deferred_body_max_entries(0), 1024);
    assert_eq!(deferred_body_max_entries(usize::MAX), 1);
}

#[test]
fn identical_ip_ranges_share_one_compiled_instance() {
    let a = vec!["10.0.0.0/24".to_string(), "192.168.1.1".to_string()];
    // Same content, different vector instances (what two sites carry).
    let b = vec!["10.0.0.0/24".to_string(), "192.168.1.1".to_string()];
    let shared_a = shared_ip_rules(&a);
    let shared_b = shared_ip_rules(&b);
    assert!(Arc::ptr_eq(&shared_a, &shared_b));
    assert!(Arc::strong_count(&shared_a) > 1);

    // A different set must not share.
    let c = vec!["10.0.1.0/24".to_string()];
    assert!(!Arc::ptr_eq(&shared_a, &shared_ip_rules(&c)));
    // Whitespace-only differences normalise to the same content.
    let a_trimmed =
        vec![" 10.0.0.0/24 ".to_string(), " 192.168.1.1 ".to_string()];
    assert!(Arc::ptr_eq(&shared_a, &shared_ip_rules(&a_trimmed)));
}

#[test]
fn acme_exemption_requires_a_token_shape() {
    assert!(is_acme_challenge_path(
        "/.well-known/acme-challenge/LoqXcYV8-q"
    ));
    assert!(!is_acme_challenge_path("/.well-known/acme-challenge/"));
    assert!(!is_acme_challenge_path(
        "/.well-known/acme-challenge/../../admin"
    ));
    assert!(!is_acme_challenge_path("/.well-known/acme-challenge/x%2Fy"));
    assert!(!is_acme_challenge_path("/other"));
}

#[test]
fn request_body_staging_withholds_until_the_cap() {
    let mut passthrough = false;
    let mut buffer = BytesMut::new();

    // Chunks accumulate in the buffer and are withheld from the
    // upstream (the caller replaces the outgoing chunk with an empty
    // one).
    assert!(matches!(
        stage_chunk(
            10,
            true,
            &mut passthrough,
            &mut buffer,
            Some(b"12345".as_slice())
        ),
        StageAction::Withhold
    ));
    assert!(matches!(
        stage_chunk(
            10,
            true,
            &mut passthrough,
            &mut buffer,
            Some(b"6789".as_slice())
        ),
        StageAction::Withhold
    ));
    assert_eq!(&buffer[..], b"123456789");
    assert!(!passthrough);

    // Crossing the cap flushes prefix plus current chunk as one piece
    // and switches the entry to passthrough.
    let StageAction::Flush(staged) = stage_chunk(
        10,
        true,
        &mut passthrough,
        &mut buffer,
        Some(b"0123".as_slice()),
    ) else {
        panic!("expected a flush once the cap is crossed");
    };
    assert_eq!(&staged[..], b"1234567890123");
    assert!(passthrough);
    assert!(buffer.is_empty());

    // Later chunks flow through untouched.
    assert!(matches!(
        stage_chunk(
            10,
            true,
            &mut passthrough,
            &mut buffer,
            Some(b"x".as_slice())
        ),
        StageAction::PassThrough
    ));
}

#[test]
fn request_body_staging_is_skipped_for_log_only_entries() {
    let mut passthrough = false;
    let mut buffer = BytesMut::new();
    assert!(matches!(
        stage_chunk(
            10,
            false,
            &mut passthrough,
            &mut buffer,
            Some(b"data".as_slice())
        ),
        StageAction::PassThrough
    ));
    assert!(buffer.is_empty());
    assert!(!passthrough);
}

#[test]
fn test_waf_params() {
    let plugin = WafPlugin::new(
        &toml::from_str::<PluginConf>(
            r###"
mode = "block"
paranoia_level = 3
anomaly_threshold = 30
detections = ["sqli", "xss", "rce", "lfi", "ssrf"]
ml_enabled = true
ml_threshold = 0.75
"###,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(WafMode::Block, plugin.mode);
    assert_eq!(3, plugin.paranoia_level);
    assert_eq!(30, plugin.anomaly_threshold);
    assert!(plugin.ml_enabled);
    assert_eq!(5, plugin.detections.len());
    assert_eq!(PluginStep::EarlyRequest, plugin.plugin_step);
}
