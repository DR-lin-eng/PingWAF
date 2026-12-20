use super::*;

fn sample(requests: u64, errors: u64, suspicious: u64) -> Sample {
    Sample {
        requests,
        responses: requests,
        suspicious,
        errors,
        millis: requests * 42,
        active: 1,
        hot: 0,
        ..Default::default()
    }
}

fn config() -> AdaptiveCcConfig {
    AdaptiveCcConfig {
        min_rps: 20,
        enforce_extra_signals: true,
        latency_ms: 800,
        error_percent: 15,
    }
}

#[test]
fn learns_healthy_history_freezes_under_pressure_and_recovers() {
    let mut history = History::default();
    for _ in 0..12 {
        history.update(config(), sample(50, 0, 0), WINDOW);
    }
    assert_eq!(history.baseline.rps, 10.0);
    for expected in [1, 2, 3, 3] {
        history.update(config(), sample(600, 100, 0), WINDOW);
        assert_eq!(history.last.level, expected);
        assert_eq!(history.baseline.rps, 10.0);
    }
    for _ in 0..9 {
        history.update(config(), sample(50, 0, 0), WINDOW);
    }
    assert_eq!(history.last.level, 0);
}

#[test]
fn healthy_crowd_outage_and_isolated_spikes_do_not_enforce() {
    let mut history = History::default();
    for _ in 0..10 {
        history.update(config(), sample(100, 0, 0), WINDOW);
    }
    for _ in 0..5 {
        history.update(config(), sample(1000, 0, 0), WINDOW);
        history.update(config(), sample(50, 40, 0), WINDOW);
        assert_eq!(history.last.level, 0);
    }
    history.update(config(), sample(1000, 500, 500), WINDOW);
    assert_eq!(history.last.level, 1);
    history.update(config(), Sample::default(), 60);
    assert_eq!(history.last.level, 0);
}

#[test]
fn distributed_overload_targets_only_concentrated_route() {
    let meter = Arc::new(Meter::new(Baseline {
        rps: 10.0,
        latency: 42.0,
        windows: 20,
        from_logs: false,
    }));
    for window in 1..=3 {
        for client in 0..200 {
            let route = if client < 160 { 7 } else { 5 };
            meter.record(
                config(),
                Evidence {
                    source: Some(client),
                    route,
                    ..Default::default()
                },
            );
            meter.track(client, 800).response(503, Some(15));
        }
        meter.rotate_at(config(), window * 5);
    }
    let report = meter.snapshot(config(), false);
    assert_eq!(report.level, 3);
    assert_eq!(report.hot_route_percent, 80);
    assert_eq!(report.suspicious_percent, 0);
    assert!(meter.hot(7));
    assert!(!meter.hot(5));
    assert_eq!((0..10).filter(|_| meter.shed_read()).count(), 5);
    // Recovery leaves the deployment at level 3 for a short time,
    // but five low-rate successful reads must never move the limit.
    for user in 0..5 {
        meter.record(
            config(),
            Evidence {
                source: Some(user),
                route: 9,
                ..Default::default()
            },
        );
        meter.track(user, 800).response(200, Some(1));
    }
    meter.rotate_at(config(), 20);
    assert_eq!(meter.snapshot(config(), false).level, 3);
    assert_eq!(meter.snapshot(config(), false).hot_route_percent, 100);
    assert!(!meter.hot(9));
    assert!(!meter.hot(7));
    meter.rotate_at(config(), 60);
    assert_eq!(meter.snapshot(config(), false).level, 0);
}

#[test]
fn a_healthy_distributed_search_or_an_outage_alone_never_enforces() {
    let mut h = History::default();
    for _ in 0..10 {
        h.update(config(), sample(50, 0, 0), WINDOW);
    }
    for _ in 0..6 {
        let mut search = sample(300, 0, 0);
        search.hot = 300;
        search.queries = 190;
        search.queried = 300;
        search.sources = 182;
        h.update(config(), search, WINDOW);
        assert_ne!(h.last.signal_flags & signal::QUERY_CHURN, 0);
        assert_eq!(h.last.level, 0);
    }
    for _ in 0..4 {
        let mut outage = sample(20, 20, 0);
        outage.slow = 20;
        h.update(config(), outage, WINDOW);
        assert_eq!(h.last.level, 0);
        assert_eq!(h.last.last_pressure_at, 0);
    }
}

#[test]
fn distinct_paths_and_rejection_codes_expose_probing_without_raw_strings() {
    let meter = Arc::new(Meter::new(Baseline::default()));
    for window in 1..=2 {
        for n in 0..220 {
            meter.record(
                config(),
                Evidence {
                    source: Some(n),
                    route: n,
                    query: None,
                    repeated: false,
                },
            );
            meter.track(n, 800).response(404, Some(10));
        }
        meter.rotate_at(config(), window * WINDOW);
    }
    let report = meter.snapshot(config(), true);
    assert_eq!(report.level, 2);
    assert_eq!(report.missing_percent, 100);
    assert_eq!(report.path_buckets, 220);
    assert_eq!(report.source_buckets, 220);
    assert_ne!(report.signal_flags & signal::PATH_SCAN, 0);
    assert_ne!(report.signal_flags & signal::DISTRIBUTED, 0);
    assert!(report.last_pressure_at > 0);
    meter.rotate_at(config(), 60);
    let quiet = meter.snapshot(config(), true);
    assert_eq!(
        (quiet.level, quiet.path_buckets, quiet.signal_flags),
        (0, 0, 0)
    );
    assert_eq!(quiet.last_pressure_flags, report.signal_flags);
    assert_eq!(quiet.last_pressure_level, 2);
}

#[test]
fn upstream_backpressure_tail_latency_and_auth_failures_are_distinct() {
    let mut h = History::default();
    for _ in 0..6 {
        h.update(config(), sample(50, 0, 0), WINDOW);
    }
    for _ in 0..2 {
        let mut auth = sample(300, 0, 0);
        auth.sources = 212;
        auth.hot = 300;
        auth.denied = 280;
        h.update(config(), auth, WINDOW);
    }
    assert_eq!(h.last.level, 2);
    assert_ne!(h.last.signal_flags & signal::AUTH_REJECTS, 0);
    assert_eq!(h.last.origin_error_percent, 0);
    let mut pressure = sample(300, 0, 0);
    pressure.queried = 300;
    pressure.hot = 290;
    pressure.queries = 200;
    pressure.sources = 220;
    pressure.slow = 60;
    pressure.millis = 300 * 200;
    pressure.upstream_limit = 90;
    h.update(config(), pressure, WINDOW);
    assert_eq!(h.last.level, 3);
    let flags = h.last.signal_flags;
    assert_eq!(flags & signal::SLOW, 0);
    assert_ne!(flags & signal::SLOW_TAIL, 0);
    assert_ne!(flags & signal::UPSTREAM_LIMIT, 0);
    assert_ne!(flags & signal::QUERY_CHURN, 0);
    assert_eq!(h.last.upstream_throttle_percent, 30);
    assert_eq!(h.baseline.windows, 6);
}

#[test]
fn only_valid_historical_data_can_warm_a_cold_edge() {
    let meter = Meter::new(Baseline::default());
    assert!(meter.claim_bootstrap());
    assert!(!meter.claim_bootstrap());
    let mut data = super::super::proto::CcBaselineReply {
        rps: 42.0,
        latency_ms: 60.0,
        minutes: 2,
        ..Default::default()
    };
    meter.seed(&data);
    assert_eq!(meter.baseline().windows, 0);
    data.minutes = 10;
    meter.seed(&data);
    data.rps = 1_000_000.0;
    meter.seed(&data);
    assert_eq!(meter.baseline().rps, 42.0);
    assert!(meter.snapshot(config(), true).seeded_from_logs);
}

#[test]
fn legacy_site_observes_new_signals_until_explicitly_enabled() {
    let cfg: AdaptiveCcConfig = serde_json::from_str(
        r#"{"min_rps":20,"latency_ms":800,"error_percent":15}"#,
    )
    .unwrap();
    assert!(!cfg.enforce_extra_signals);
    let mut history = History::default();
    let overloaded = || Sample {
        sources: 180,
        upstream_limit: 100,
        hot: 300,
        ..sample(300, 0, 0)
    };
    for _ in 0..4 {
        history.update(cfg, overloaded(), WINDOW);
    }
    assert_eq!(history.last.level, 0);
    assert!(history.last.extra_signals_observe);
    assert_ne!(history.last.last_pressure_flags & signal::UPSTREAM_LIMIT, 0);
    assert_eq!(history.last.last_pressure_level, 1);
    for _ in 0..3 {
        history.update(config(), overloaded(), WINDOW);
    }
    assert_eq!(history.last.level, 3);
    history.update(cfg, overloaded(), WINDOW);
    assert_eq!(history.last.level, 0);
    for _ in 0..3 {
        history.update(cfg, sample(300, 100, 0), WINDOW);
    }
    assert_eq!(history.last.level, 3, "existing 5xx policy still acts");
}

#[test]
fn hard_limited_samples_do_not_train_the_baseline() {
    let meter = Arc::new(Meter::new(Baseline::default()));
    for client in 1..50 {
        meter.record(
            config(),
            Evidence {
                source: Some(client),
                route: 3,
                ..Default::default()
            },
        );
        meter.limited(client);
    }
    meter.rotate_at(config(), 5);
    assert_eq!(meter.snapshot(config(), false).healthy_windows, 0);
    let guard = meter.try_track(11, 800, 1).unwrap();
    assert!(meter.try_track(13, 800, 1).is_none());
    assert_eq!(meter.active.load(Relaxed), 1);
    drop(guard);
    assert!(meter.try_track(13, 800, 1).is_some());
}

#[test]
fn cold_repetition_latency_queue_and_cleanup() {
    let mut h = History::default();
    for _ in 0..3 {
        h.update(config(), sample(150, 0, 140), WINDOW);
    }
    assert_eq!(h.last.level, 2);
    let mut slow = sample(150, 0, 130);
    slow.millis = 150 * 1000;
    h.update(config(), slow, WINDOW);
    assert_eq!(h.last.level, 3);
    let meter = Arc::new(Meter::new(Baseline::default()));
    let guard = meter.track(0, 800);
    assert_eq!(meter.active.load(Relaxed), 1);
    drop(guard);
    assert_eq!(meter.active.load(Relaxed), 0);
}
