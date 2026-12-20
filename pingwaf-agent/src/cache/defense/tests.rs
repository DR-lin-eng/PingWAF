use super::*;
use DefenseSignal::*;

const A: &str = "198.51.100.3";
const B: &str = "198.51.100.4";

fn bundle() -> proto::RuleBundle {
    proto::RuleBundle {
        site_id: "site".into(),
        waf: Some(proto::WafConfig {
            enabled: true,
            mode: 2,
            http_defense: Some(proto::HttpDefense {
                challenge: Some(proto::ChallengeAbuse {
                    mode: "block".into(),
                    threshold: 2,
                    window_secs: 60,
                    duration_secs: 120,
                    unanswered_threshold: 3,
                }),
                directory: Some(proto::DirectoryScan {
                    mode: "block".into(),
                    threshold: 3,
                    window_secs: 60,
                    duration_secs: 120,
                    distinct_paths: 2,
                    ignore_static: true,
                    exclude_prefixes: vec![],
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn install(cache: &RuleCache, config: proto::RuleBundle) -> Arc<SiteRules> {
    cache
        .update_from_site_config(&proto::SiteConfig {
            sites: vec![proto::Site {
                id: "site".into(),
                domain: "a.test".into(),
                alternate_domains: vec!["alias.test".into()],
                rules: Some(config),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
    cache.get_site_rules("a.test").unwrap()
}

#[test]
fn deduplicates_missing_paths_preserves_recent_distinct_paths_and_expires() {
    let mut shard = counters::Shard::default();
    let start = Instant::now();
    let cfg = bundle()
        .waf
        .unwrap()
        .http_defense
        .unwrap()
        .directory
        .unwrap();
    let mut record = |path, sec| {
        shard.update(
            &"site".into(),
            A.parse().unwrap(),
            Missing(path),
            Policy::Directory(&cfg),
            start + Duration::from_secs(sec),
        )
    };
    assert!(record(1, 0).is_none());
    assert!(record(1, 1).is_none());
    assert!(record(1, 2).is_none());
    assert!(record(2, 3).is_some());
    assert!(record(1, 4).is_none());
    assert!(record(2, 64).is_none());
    assert!(record(2, 65).is_none());
    assert!(record(2, 66).is_none());
    assert!(record(3, 67).is_some());
}

#[test]
fn unanswered_challenges_require_a_grace_period_and_success_clears_both_counts()
{
    let mut shard = counters::Shard::default();
    let start = Instant::now();
    let cfg = bundle()
        .waf
        .unwrap()
        .http_defense
        .unwrap()
        .challenge
        .unwrap();
    let mut record = |event, sec| {
        shard.update(
            &"site".into(),
            A.parse().unwrap(),
            event,
            Policy::Challenge(&cfg),
            start + Duration::from_secs(sec),
        )
    };
    for _ in 0..4 {
        assert!(record(Issued, 0).is_none());
    }
    assert!(record(Failed, 1).is_none());
    assert!(record(Solved, 2).is_none());
    assert!(record(Failed, 3).is_none());
    assert!(record(IssueLimited, 12).is_none());
    for t in 14..17 {
        assert!(record(Issued, t).is_none());
    }
    assert!(record(IssueLimited, 23).is_none());
    assert_eq!(
        record(IssueLimited, 24).unwrap().reason,
        "unanswered challenges"
    );
}

#[test]
fn manual_blocks_and_unrelated_controls_survive_policy_changes() {
    let dir = tempfile::tempdir().unwrap();
    let cache = RuleCache::new(dir.path().into(), "test".into()).unwrap();
    let mut config = bundle();
    let site = install(&cache, config.clone());
    let alias = cache.get_site_rules("alias.test").unwrap();
    assert!(cache.record_defense(&site, A, Failed).is_none());
    assert!(
        cache
            .record_defense(&alias, "::ffff:198.51.100.3", Failed)
            .unwrap()
            .blocked
    );
    let expiry = cache.blocked_expires_at("site", A).unwrap();
    for _ in 0..4 {
        assert!(cache.record_defense(&site, A, Failed).is_none());
    }
    assert_eq!(expiry, cache.blocked_expires_at("site", A).unwrap());
    assert!(!cache.is_ip_blocked("other", A));
    for path in [1, 1, 2] {
        cache.record_defense(&site, B, Missing(path));
    }
    assert!(cache.is_ip_blocked("site", B));
    cache.block_ip("site", "192.0.2.8", None, "http: failed challenges");
    config
        .waf
        .as_mut()
        .unwrap()
        .http_defense
        .as_mut()
        .unwrap()
        .challenge
        .as_mut()
        .unwrap()
        .mode = "monitor".into();
    cache.update_from_bundle(&config).unwrap();
    assert!(!cache.is_ip_blocked("site", A));
    assert!(cache.is_ip_blocked("site", B));
    assert!(cache.is_ip_blocked("site", "192.0.2.8"));
    let latest = cache.get_site_rules_by_id("site").unwrap();
    assert!(cache.record_defense(&site, A, Failed).is_none());
    assert!(cache.record_defense(&latest, A, Failed).is_none());
    assert!(!cache.record_defense(&latest, A, Failed).unwrap().blocked);
    config.observation_mode = true;
    let latest = install(&cache, config);
    assert!(!cache.is_ip_blocked("site", B));
    assert!(cache.is_ip_blocked("site", "192.0.2.8"));
    for path in [2, 3, 4, 5] {
        cache.record_defense(&latest, B, Missing(path));
    }
    assert!(!cache.is_ip_blocked("site", B));
}

#[test]
fn matching_bans_survive_a_restart_and_unblocking_resets_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let cache = RuleCache::new(dir.path().into(), "test".into()).unwrap();
    let site = install(&cache, bundle());
    cache.record_defense(&site, A, Failed);
    cache.unblock_ip("site", A);
    assert!(cache.record_defense(&site, A, Failed).is_none());
    assert!(cache.record_defense(&site, A, Failed).unwrap().blocked);
    cache.persist_to_disk().unwrap();
    cache.flush_blocked_ips();
    drop(cache);
    let cache = RuleCache::new(dir.path().into(), "test".into()).unwrap();
    assert!(cache.is_ip_blocked("site", A));
    cache.unblock_ip("site", "::ffff:198.51.100.3");
    assert!(!cache.is_ip_blocked("site", A));
}

#[test]
fn parallel_failures_only_create_one_ban() {
    let dir = tempfile::tempdir().unwrap();
    let cache = RuleCache::new(dir.path().into(), "test".into()).unwrap();
    let site = install(&cache, bundle());
    let hits = std::thread::scope(|s| {
        let threads: Vec<_> = (0..12)
            .map(|_| s.spawn(|| cache.record_defense(&site, A, Failed)))
            .collect();
        threads
            .into_iter()
            .filter_map(|t| t.join().unwrap())
            .count()
    });
    assert_eq!(hits, 1);
}
