use super::super::{proto, RuleCache};
use super::*;

fn config() -> RandomPathConfig {
    RandomPathConfig {
        mode: "block".into(),
        min_rps: 4,
        min_sources: 4,
        max_rps: 8,
        max_inflight: 4,
        ..RandomPathConfig::disabled()
    }
}

fn visit(guard: &Guard, path: &str, source: u64) -> Visit {
    Visit {
        path: guard.classify(path).unwrap(),
        source: Some(source),
        cache_miss: false,
        document: false,
        verified: false,
    }
}

fn serve(g: &Arc<Guard>, v: Visit, t: u64, status: u16) -> Option<Reason> {
    let a = g.admit_at(v, t);
    if let Some(origin) = a.origin {
        origin.complete(status, 10, t)
    }
    a.decision.map(|d| d.reason)
}

#[test]
fn distributed_200s_escalate_even_without_404_or_a_repeated_source() {
    let g = Arc::new(Guard::new(config(), 1, false));
    for w in 0..3 {
        for i in 0..10 {
            let key = w * 10 + i;
            let v = visit(&g, &format!("/section/{key}"), key);
            assert_eq!(serve(&g, v, w * 2000 + i * 150, 200), None);
        }
        let r = g.snapshot_at((w + 1) * 2000);
        assert_eq!(r.level, w as u32 + 1);
        assert_eq!(r.sources, 10);
        assert_eq!(r.missing_percent, 0);
        assert_eq!(r.known_paths, 0);
        assert_eq!(r.distinct_percent, 100);
        assert_ne!(r.signal_flags & flags::DISTRIBUTED, 0);
    }
    let before = g.snapshot_at(6100);
    for i in 0..40 {
        let v = visit(&g, &format!("/x{i}"), i + 100);
        serve(&g, v, 6500, 200);
    }
    let r = g.snapshot_at(8000);
    assert_eq!(r.level, 4);
    assert!(r.admitted - before.admitted <= 8);
    assert!(r.throttled >= 32);
    assert_eq!(r.inflight, 0);
    assert!(r.last_pressure_at > 0);
    let quiet = g.snapshot_at(20000);
    assert_eq!(quiet.level, 0);
    assert_eq!(quiet.last_level, 4);
    assert_eq!(quiet.last_new_rps, 20);
    assert_eq!(quiet.last_sources, 40);
    assert_eq!(quiet.last_distinct_percent, 100);
    assert_eq!(quiet.new_rps, 0);
    assert_eq!(serve(&g, visit(&g, "/after", 1), 20001, 200), None);
}

#[test]
fn fast_first_burst_is_limited_and_challenge_only_targets_documents() {
    let g = Arc::new(Guard::new(config(), 1, false));
    for i in 0..16 {
        let v = visit(&g, &format!("/w8x{i}a2b"), i);
        serve(&g, v, 100, 200);
    }
    let mut v = visit(&g, "/try", 42);
    assert_eq!(serve(&g, v, 101, 200), Some(Reason::Rate));
    v.document = true;
    assert_eq!(serve(&g, v, 102, 200), Some(Reason::Challenge));
    v.verified = true;
    assert_eq!(serve(&g, v, 103, 200), Some(Reason::Rate));
    assert_eq!(serve(&g, v, 1201, 200), None);
    assert_eq!(g.snapshot_at(1202).challenged, 1);
}

#[test]
fn healthy_repeated_routes_survive_traffic_pressure_but_new_200s_do_not_train()
{
    let g = Arc::new(Guard::new(config(), 1, false));
    let normal = visit(&g, "/home", 5);
    let absent = visit(&g, "/missing", 5);
    for t in [1, 2001] {
        serve(&g, normal, t, 200);
        serve(&g, absent, t, 404);
    }
    let before = g.snapshot_at(4000);
    assert_eq!(before.known_paths, 1);
    for i in 0..60 {
        serve(&g, visit(&g, &format!("/different{i}"), i), 4100, 200);
    }
    assert_eq!(serve(&g, normal, 4101, 200), None);
    assert_eq!(serve(&g, absent, 4102, 404), Some(Reason::Rate));
    assert_eq!(g.snapshot_at(4103).known_requests, 1);
    assert_eq!(g.snapshot_at(6000).known_paths, 1);
}

#[test]
fn repeated_hot_url_and_single_random_label_do_not_trigger_path_protection() {
    let g = Arc::new(Guard::new(config(), 1, false));
    for w in 0..8 {
        for i in 0..80 {
            assert!(serve(&g, visit(&g, "/a2c34def", i), w * 2000 + i, 200)
                .is_none());
        }
    }
    let r = g.snapshot_at(16000);
    assert_eq!((r.level, r.throttled, r.challenged), (0, 0, 0));
    assert_eq!(r.known_paths, 1);
}

#[test]
fn admission_reservations_are_shared_and_released_on_cancellation_or_headers() {
    let g = Arc::new(Guard::new(config(), 1, false));
    g.lock().report.level = 3;
    let mut permits = Vec::new();
    for i in 0..4 {
        permits.push(
            g.admit_at(visit(&g, &format!("/p{i}"), i), 0)
                .origin
                .unwrap(),
        );
    }
    assert_eq!(g.snapshot_at(1).inflight, 4);
    assert_eq!(
        serve(&g, visit(&g, "/p5", 5), 2, 200),
        Some(Reason::Concurrency)
    );
    drop(permits.pop());
    assert_eq!(serve(&g, visit(&g, "/p6", 6), 3, 200), None);
    assert_eq!(g.snapshot_at(4).inflight, 3);
    drop(permits);
    assert_eq!(g.snapshot_at(5).inflight, 0);
}

#[test]
fn concurrent_admission_never_spends_more_than_the_limit() {
    let g = Arc::new(Guard::new(config(), 1, false));
    g.lock().report.level = 3;
    let origin = std::thread::scope(|scope| {
        let workers: Vec<_> = (1..=24)
            .map(|i| {
                let g = Arc::clone(&g);
                scope.spawn(move || {
                    g.admit_at(visit(&g, &format!("/a{i}"), i), 10).origin
                })
            })
            .collect();
        workers
            .into_iter()
            .filter_map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(origin.len(), 4);
    assert_eq!(g.snapshot_at(11).throttled, 20);
    drop(origin);
    assert_eq!(g.snapshot_at(12).inflight, 0);
}

#[test]
fn benign_and_adverse_cache_evidence_are_distinct() {
    let g = Arc::new(Guard::new(config(), 1, false));
    for _ in 0..12 {
        g.cache_hit();
    }
    let mut v = visit(&g, "/x", 1);
    v.cache_miss = true;
    for _ in 0..4 {
        serve(&g, v, 100, 200);
    }
    let r = g.snapshot_at(2000);
    assert_eq!(
        (r.attempts, r.admitted, r.cache_hits, r.cache_misses),
        (4, 4, 12, 4)
    );
    assert_eq!(r.cache_miss_percent, 25);
    assert_eq!(r.window_cache_lookups, 16);
    assert_eq!(r.level, 0);
    for i in 1..=12 {
        let mut v = visit(&g, &format!("/test{i}"), i);
        v.cache_miss = true;
        g.admit_at(v, 2100)
            .origin
            .unwrap()
            .complete(503, 1500, 2200);
    }
    let r = g.snapshot_at(4000);
    for flag in [flags::SLOW, flags::ERRORS, flags::DISTRIBUTED, flags::MISS] {
        assert_ne!(r.signal_flags & flag, 0);
    }
}

fn install(
    cache: &RuleCache,
    config: RandomPathConfig,
    master: bool,
    observe: bool,
) -> Arc<super::super::SiteRules> {
    let bundle = proto::RuleBundle {
        site_id: "site".into(),
        challenge: Some(proto::ChallengeConfig {
            enabled: master,
            ..Default::default()
        }),
        waf: Some(proto::WafConfig {
            random_path_cc: Some(proto::RandomPathPolicy {
                config: Some(config),
                revision: 5,
            }),
            ..Default::default()
        }),
        observation_mode: observe,
        ..Default::default()
    };
    cache
        .update_from_site_config(&proto::SiteConfig {
            sites: vec![proto::Site {
                id: "site".into(),
                domain: "a.test".into(),
                alternate_domains: vec!["b.test".into()],
                rules: Some(bundle),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
    cache.get_site_rules("a.test").unwrap()
}

#[test]
fn registry_honors_cc_mode_aliases_reload_and_disabled_sites() {
    let dir = tempfile::tempdir().unwrap();
    let cache = RuleCache::new(dir.path().into(), "test".into()).unwrap();
    let site = install(&cache, config(), true, true);
    let g = cache.random_path_guard(&site).unwrap();
    for n in 1..40 {
        let a = g.admit_at(visit(&g, &format!("/name{n}"), n), 10);
        assert!(a.origin.is_some());
        if let Some(d) = a.decision {
            assert!(d.observe)
        }
    }
    let alias = cache.get_site_rules("b.test").unwrap();
    assert!(Arc::ptr_eq(&g, &cache.random_path_guard(&alias).unwrap()));
    let r = cache.cache_statuses().pop().unwrap().random_path.unwrap();
    assert!(r.observe && r.observed > 0 && r.throttled == 0);
    let same = install(&cache, config(), true, true);
    assert!(Arc::ptr_eq(&g, &cache.random_path_guard(&same).unwrap()));
    let live = install(&cache, config(), true, false);
    let guard = cache.random_path_guard(&live).unwrap();
    assert!(!Arc::ptr_eq(&g, &guard));
    assert!(g.classify("/another").is_none());
    assert_eq!(guard.snapshot_at(100).level, 0);
    cache.persist_to_disk().unwrap();
    let offline = RuleCache::new(dir.path().into(), "test".into()).unwrap();
    assert!(offline
        .cache_statuses()
        .pop()
        .unwrap()
        .random_path
        .is_some());
    let off = install(&cache, config(), false, false);
    assert!(cache.random_path_guard(&off).is_none());
    let off = install(&cache, RandomPathConfig::disabled(), true, false);
    assert!(cache.random_path_guard(&off).is_none());
    assert!(cache.random_paths.is_empty());
}

#[test]
fn changing_only_the_query_does_not_look_like_path_churn() {
    let g = Arc::new(Guard::new(config(), 3, false));
    for w in 0..5 {
        for i in 0..512 {
            // Only path bytes arrive from the early filter.
            let path = if i % 2 == 0 { "/catalog" } else { "/%63atalog" };
            assert!(serve(&g, visit(&g, path, i), w * 2000 + i, 200).is_none());
        }
        let s = g.snapshot_at((w + 1) * 2000);
        assert_eq!(s.level, 0);
        assert!(s.sources <= 64);
        assert!(s.distinct_percent < 2);
    }
}

#[test]
fn suspect_windows_never_train_even_with_spa_successes() {
    let g = Arc::new(Guard::new(config(), 1, true));
    for w in 0..6 {
        for i in 0..300 {
            let v = visit(&g, &format!("/mixed/word{i}"), i);
            serve(&g, v, w * 2000 + i, 200);
        }
        let status = g.snapshot_at((w + 1) * 2000);
        assert_eq!(status.known_paths, 0);
        assert_eq!(status.baseline_rps, 0);
        assert_eq!(status.sources, 64);
        assert_eq!(status.distinct_percent, 100);
        assert_ne!(status.last_signal_flags & flags::DISTRIBUTED, 0);
    }
    let status = g.snapshot_at(12000);
    assert_eq!(status.admitted, status.attempts);
    assert_eq!(status.throttled, 0);
    assert!(status.observed > 0);
}

#[test]
fn disabling_page_challenges_keeps_rate_and_concurrency_limits() {
    let mut cfg = config();
    cfg.challenge_browsers = false;
    let g = Arc::new(Guard::new(cfg, 4, false));
    for i in 0..24 {
        let mut v = visit(&g, &format!("/p{i}"), i);
        v.document = true;
        serve(&g, v, 15, 200);
    }
    let report = g.snapshot_at(16);
    assert_eq!(report.challenged, 0);
    assert!(report.throttled > 0);
}

#[test]
fn slow_headers_churn_and_low_fanout_need_independent_evidence() {
    let mut cfg = config();
    cfg.min_sources = 12;
    let g = Arc::new(Guard::new(cfg, 1, false));
    for w in 0..4 {
        for i in 0..10 {
            let v = visit(&g, &format!("/words/item{}", 10 * w + i), 1);
            let origin = g.admit_at(v, 2000 * w + i).origin.unwrap();
            origin.complete(200, 5, 2000 * w + i);
        }
    }
    assert_eq!(g.snapshot_at(8000).level, 0);
    for w in 4..6 {
        for i in 0..10 {
            let v = visit(&g, &format!("/words/problem{}", 10 * w + i), 1);
            let origin = g.admit_at(v, 2000 * w + i).origin.unwrap();
            origin.complete(200, 900, 2000 * w + i);
        }
    }
    let report = g.snapshot_at(12000);
    assert_eq!(report.level, 2);
    assert_ne!(report.signal_flags & flags::SLOW, 0);
    assert_eq!(report.signal_flags & flags::DISTRIBUTED, 0);
}
