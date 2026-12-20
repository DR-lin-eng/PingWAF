use super::clients::{visit, Client};
use super::*;
use pingwaf_proto::{UrlCcBurst, UrlCcWaitingRoom};

fn rule(path: &str, method: &str, kind: &str) -> UrlCcRule {
    UrlCcRule {
        name: "sample".into(),
        enabled: true,
        method: method.into(),
        path: path.into(),
        match_type: kind.into(),
        mode: "throttle".into(),
        ip_rpm: 2,
        ..Default::default()
    }
}
fn config(rules: Vec<UrlCcRule>) -> UrlCcPolicy {
    UrlCcPolicy {
        rules,
        admission_rules: Vec::new(),
        revision: 8,
        latency_ms: 500,
        error_percent: 15,
    }
}
fn visit_from(ip: u64) -> Evidence {
    Evidence {
        source: Some(ip),
        route: 42,
        ..Default::default()
    }
}

#[test]
fn specific_scopes_win_without_matching_siblings() {
    let group = Policies::compile(
        &config(vec![
            rule("/api", "*", "prefix"),
            rule("/api/items", "*", "exact"),
            rule("/api/items", "*", "prefix"),
            rule("/api/items", "POST", "exact"),
            UrlCcRule {
                enabled: false,
                ..rule("/api/items/1", "GET", "exact")
            },
        ]),
        None,
    );
    assert_eq!(
        group.find("POST", "/api/items").unwrap().rule.method,
        "POST"
    );
    assert_eq!(
        group.find("GET", "/api/items").unwrap().rule.match_type,
        "exact"
    );
    assert_eq!(
        group.find("GET", "/api/items/1").unwrap().rule.path,
        "/api/items"
    );
    assert!(group.find("GET", "/api-other").is_none());
    assert_eq!(
        group.find("GET", "/api//items").unwrap().rule.match_type,
        "exact"
    );
    assert_eq!(group.find("GET", "/api").unwrap().rule.path, "/api");
}

#[test]
fn counters_isolate_rules_visitors_and_sites_and_survive_unrelated_sync() {
    let mut cfg = config(vec![rule("/api", "*", "prefix")]);
    let first = Policies::compile(&cfg, None);
    let second = Policies::compile(&cfg, None);
    let r = first.find("POST", "/api/a").unwrap();
    for _ in 0..2 {
        assert!(r
            .admit(visit_from(1), false, false, false, false)
            .decision
            .is_none());
    }
    assert!(r
        .admit(visit_from(2), false, false, false, false)
        .decision
        .is_none());
    assert!(second
        .find("GET", "/api")
        .unwrap()
        .admit(visit_from(1), false, true, false, false)
        .decision
        .is_none());
    cfg.revision += 1;
    cfg.rules.insert(0, rule("/elsewhere", "GET", "exact"));
    let third = Policies::compile(&cfg, Some(&first));
    let hit = third.find("GET", "/api/b").unwrap().admit(
        visit_from(1),
        false,
        true,
        false,
        false,
    );
    assert!(hit.guard.is_none());
    assert_eq!(hit.decision.unwrap().cause, Cause::Ip);
    let status = third
        .snapshot(false)
        .into_iter()
        .find(|r| r.rule_index == 1)
        .unwrap();
    assert_eq!(status.revision, 9);
    assert_eq!(status.ip_hits, 1);
    assert_eq!(status.sample.unwrap().mitigated, 1);
    cfg.rules[1].ip_rpm = 1;
    let changed = Policies::compile(&cfg, Some(&third));
    assert!(changed
        .find("GET", "/api")
        .unwrap()
        .admit(visit_from(1), false, true, false, false)
        .decision
        .is_none());
}

#[test]
fn observation_is_not_enforcement_and_api_writes_never_receive_js() {
    let mut r = rule("/x", "*", "exact");
    r.mode = "challenge".into();
    r.ip_rpm = 1;
    let group = Policies::compile(&config(vec![r]), None);
    let route = group.find("GET", "/x").unwrap();
    assert!(route
        .admit(visit_from(1), true, true, false, false)
        .decision
        .is_none());
    let seen = route.admit(visit_from(1), true, true, false, true);
    assert!(seen.guard.is_some());
    assert!(seen.decision.unwrap().observe);
    assert!(
        !route
            .admit(visit_from(1), false, false, false, false)
            .decision
            .unwrap()
            .challenge
    );
    assert!(
        route
            .admit(visit_from(1), true, true, false, false)
            .decision
            .unwrap()
            .challenge
    );
    assert!(route
        .admit(visit_from(1), true, true, true, false)
        .decision
        .is_none());
    let sample = group.snapshot(true)[0].sample.unwrap();
    assert_eq!((sample.observed, sample.mitigated), (1, 2));
}

#[test]
fn inflight_release_and_aggregate_limits_apply_after_clearance() {
    let mut r = rule("/x", "*", "prefix");
    r.mode = "challenge".into();
    r.max_inflight = 1;
    let t = Policies::compile(&config(vec![r]), None);
    let route = t.find("GET", "/x").unwrap();
    let guard = route.admit(visit_from(1), true, true, false, false);
    assert!(guard.guard.is_some());
    let limit = route
        .admit(visit_from(2), true, true, true, false)
        .decision
        .unwrap();
    assert!(!limit.challenge);
    assert_eq!(limit.cause, Cause::Inflight);
    drop(guard);
    assert!(route
        .admit(visit_from(2), true, true, true, false)
        .guard
        .is_some());
}

#[test]
fn fixed_table_and_time_windows_are_bounded() {
    let mut slots = [Client::default(); 4];
    for n in 1..=25 {
        assert_eq!(visit(&mut slots, 5, 1, 0).burst, n);
    }
    let next = visit(&mut slots, 5, 1, 11);
    assert_eq!((next.burst, next.hits), (1, 26));
    assert_eq!(visit(&mut slots, 5, 1, 60).hits, 1);
    for i in 2..10000 {
        assert_eq!(visit(&mut slots, 5, i, 60).hits, 1);
    }
    assert_eq!(visit(&mut slots, 6, 9999, 60).hits, 1);
}

#[test]
fn multiple_workers_cannot_reserve_more_slots_than_configured() {
    let mut r = rule("/reports", "GET", "exact");
    r.ip_rpm = 0;
    r.max_inflight = 3;
    let p = Policies::compile(&config(vec![r]), None);
    let route = p.find("GET", "/reports").unwrap();
    let barrier = std::sync::Barrier::new(8);
    let total = std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|n| {
                let b = &barrier;
                s.spawn(move || {
                    let result =
                        route.admit(visit_from(n), false, true, false, false);
                    b.wait();
                    u32::from(result.guard.is_some())
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).sum::<u32>()
    });
    assert_eq!(total, 3);
    assert_eq!(p.snapshot(false)[0].inflight_hits, 5);
}
#[test]
fn concurrent_workers_share_a_single_aggregate_budget() {
    let rate = Rate::default();
    let allowed = std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| (0..100).filter(|_| rate.allow(10, 127)).count())
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .sum::<usize>()
    });
    assert_eq!(allowed, 127);
    assert!(!rate.allow(9, 127));
    assert!(rate.allow(11, 127));
}

#[test]
fn stale_revisions_do_not_seed_reordered_url_baselines() {
    let mut r = rule("/home", "GET", "exact");
    r.min_rps = 1;
    let p = Policies::compile(&config(vec![r]), None);
    assert!(p.claim_bootstrap());
    assert!(!p.claim_bootstrap());
    let mut response = proto::CcBaselineReply {
        url_policy_revision: 7,
        urls: vec![proto::UrlCcBaseline {
            rule_index: 0,
            minutes: 6,
            rps: 12.0,
            latency_ms: 50.0,
        }],
        ..Default::default()
    };
    p.seed(&response);
    assert_eq!(p.snapshot(false)[0].sample.unwrap().healthy_windows, 0);
    response.url_policy_revision = 8;
    p.seed(&response);
    let sample = p.snapshot(false)[0].sample.unwrap();
    assert_eq!(sample.baseline_rps, 12.0);
    assert!(sample.seeded_from_logs);
}

#[test]
fn fallback_preserves_old_limits_without_masking_prefixes() {
    let base = UrlCcRule {
        enabled: true,
        ip_rpm: 100,
        ..Default::default()
    };
    let old_shape = serde_json::to_value(&base).unwrap();
    assert!(old_shape.get("ip_burst").is_none());
    assert!(old_shape.get("waiting_room").is_none());
    let mut policy = UrlCcPolicy {
        rules: vec![base.clone()],
        ..Default::default()
    };
    assert_eq!(policy.clone().for_transport(), policy);
    let old_cache = serde_json::to_value(&policy).unwrap();
    assert!(old_cache.get("admission_rules").is_none());
    assert_eq!(
        serde_json::from_value::<UrlCcPolicy>(old_cache).unwrap(),
        policy
    );
    let room = UrlCcWaitingRoom {
        active_ips: 1,
        idle_secs: 15,
        queue_size: 10,
    };
    policy.rules[0].waiting_room = Some(room);
    policy.rules.push(UrlCcRule {
        ip_rpm: 0,
        ..policy.rules[0].clone()
    });
    let wire = policy.clone().for_transport();
    assert_eq!(wire.effective_rules(), policy.rules);
    assert_eq!(wire.rules[0], base);
    assert!(!wire.rules[1].enabled);
    assert!(wire.rules.iter().all(|r| !r.has_admission()));
    assert_eq!(wire.clone().for_transport(), wire);
    let cache = serde_json::to_value(&wire).unwrap();
    assert_eq!(serde_json::from_value::<UrlCcPolicy>(cache).unwrap(), wire);
}

#[test]
fn token_refill_is_continuous_across_clock_boundaries_and_never_goes_backwards()
{
    let mut r = rule("/api", "POST", "exact");
    r.ip_rpm = 0;
    r.ip_burst = Some(UrlCcBurst {
        requests: 2,
        window_secs: 2,
        cooldown_secs: 0,
    });
    let p = Policies::compile(&config(vec![r]).for_transport(), None);
    let route = p.find("POST", "/api").unwrap();
    let hit = |ms| {
        route
            .admit_at(visit_from(100), false, false, false, false, ms)
            .decision
    };
    assert!(hit(59_999).is_none() && hit(59_999).is_none());
    let decision = hit(60_000).unwrap();
    assert_eq!(decision.cause, Cause::Burst);
    assert_eq!(decision.retry_after, 1);
    assert!(hit(60_998).is_some());
    assert!(hit(60_999).is_none());
    assert!(hit(59_999).is_some());
    assert!(hit(61_998).is_some());
    assert!(hit(61_999).is_none());
    assert_eq!(p.snapshot(false)[0].burst_hits, 4);
}

#[test]
fn cooldown_is_scoped_non_extending_and_never_promoted_from_monitor() {
    let mut r = rule("/orders", "*", "prefix");
    r.ip_rpm = 0;
    r.ip_burst = Some(UrlCcBurst {
        requests: 1,
        window_secs: 1,
        cooldown_secs: 7,
    });
    let p = Policies::compile(&config(vec![r]), None);
    let route = p.find("GET", "/orders/new").unwrap();
    let hit = |ms, ip, monitor| {
        route
            .admit_at(visit_from(ip), true, true, true, monitor, ms)
            .decision
    };
    assert!(hit(0, 1, true).is_none());
    assert!(hit(0, 1, true).unwrap().observe);
    assert!(hit(100, 1, false).is_none());
    assert_eq!(hit(101, 1, false).unwrap().retry_after, 7);
    assert!(hit(102, 2, false).is_none());
    let blocked = hit(7100, 1, false).unwrap();
    assert_eq!(blocked.cause, Cause::Cooldown);
    assert_eq!(blocked.retry_after, 1);
    assert!(hit(7101, 1, false).is_none());
    assert_eq!(p.snapshot(false)[0].cooldown_hits, 1);
    assert!(p.find("GET", "/other").is_none());
}

fn room_rule() -> UrlCcRule {
    UrlCcRule {
        waiting_room: Some(UrlCcWaitingRoom {
            active_ips: 1,
            idle_secs: 5,
            queue_size: 2,
        }),
        ip_rpm: 0,
        ..rule("/sale", "GET", "exact")
    }
}

#[test]
fn waiting_ips_do_not_spend_origin_limits_or_lose_their_place_to_newcomers() {
    let r = UrlCcRule {
        max_rps: 1,
        max_inflight: 1,
        mode: "challenge".into(),
        ..room_rule()
    };
    let p = Policies::compile(&config(vec![r]).for_transport(), None);
    let route = p.find("GET", "/sale").unwrap();
    let hit = |ip, ms| {
        served(route.admit_at(visit_from(ip), true, true, true, false, ms))
            .decision
    };
    assert!(hit(1, 0).is_none());
    let wait = hit(2, 1001).unwrap();
    assert_eq!(wait.cause, Cause::Waiting);
    assert!(!wait.challenge);
    assert!(hit(1, 1002).is_none()); // queue poll did not spend this second's QPS
    assert_eq!(hit(3, 1003).unwrap().cause, Cause::Waiting);
    assert_eq!(hit(2, 1100).unwrap().cause, Cause::Waiting);
    assert_eq!(hit(4, 1200).unwrap().cause, Cause::QueueFull);
    assert_eq!(hit(3, 6003).unwrap().cause, Cause::Waiting);
    assert_eq!(hit(4, 6004).unwrap().cause, Cause::Waiting);
    assert!(hit(2, 6005).is_none());
    let status = p.snapshot(false)[0];
    assert_eq!(
        (
            status.active_ips,
            status.waiting_ips,
            status.admitted_from_queue
        ),
        (1, 2, 1)
    );
    assert_eq!((status.waiting_hits, status.queue_full_hits), (5, 1));
    assert_eq!(status.rate_hits, 0);
}

#[test]
fn expired_waiters_and_observation_cannot_pin_active_slots() {
    let p = Policies::compile(&config(vec![room_rule()]), None);
    let route = p.find("GET", "/sale").unwrap();
    let admit = |ip, ms, observe| {
        served(route.admit_at(visit_from(ip), true, true, false, observe, ms))
    };
    assert!(admit(1, 0, true).decision.is_none());
    let observed = admit(2, 100, true);
    assert!(observed.guard.is_some() && observed.decision.unwrap().observe);
    assert!(admit(3, 101, false).decision.is_none());
    assert_eq!(admit(4, 102, false).decision.unwrap().cause, Cause::Waiting);
    assert!(admit(5, 21000, false).decision.is_none()); // expired queue
    assert!(admit(6, 21001, false).decision.is_some());
    assert!(admit(7, 26001, false).decision.is_some()); // seat reserved for 6
    assert!(admit(7, 36001, false).decision.is_none()); // unclaimed seat released
    assert_eq!(p.snapshot(false)[0].admitted_from_queue, 1);
}

#[test]
fn concurrent_room_capacity_is_shared_and_bounds_the_queue() {
    let mut r = room_rule();
    r.waiting_room.as_mut().unwrap().active_ips = 3;
    let p = Policies::compile(&config(vec![r]), None);
    let route = p.find("GET", "/sale").unwrap();
    let admitted = std::thread::scope(|s| {
        let workers: Vec<_> = (1..=12)
            .map(|ip| {
                s.spawn(move || {
                    served(route.admit_at(
                        visit_from(ip),
                        false,
                        true,
                        false,
                        false,
                        0,
                    ))
                    .decision
                    .is_none()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| usize::from(w.join().unwrap()))
            .sum::<usize>()
    });
    assert_eq!(admitted, 3);
    let status = p.snapshot(false)[0];
    assert_eq!(
        (
            status.active_ips,
            status.waiting_ips,
            status.queue_full_hits
        ),
        (3, 2, 7)
    );
}

#[test]
fn url_caps_cannot_be_waived_by_burst_clearance() {
    let mut r = room_rule();
    r.mode = "challenge".into();
    r.ip_burst = Some(UrlCcBurst {
        requests: 1,
        window_secs: 2,
        cooldown_secs: 7,
    });
    r.max_inflight = 1;
    let p = Policies::compile(&config(vec![r]), None);
    let route = p.find("GET", "/sale").unwrap();
    let attempt = |ip, cleared| {
        route.admit_at(visit_from(ip), true, true, cleared, false, 0)
    };
    let first = attempt(1, false);
    assert!(first.guard.is_some());
    assert!(attempt(1, false).decision.unwrap().challenge);
    assert_eq!(attempt(1, true).decision.unwrap().cause, Cause::Inflight);
    assert_eq!(attempt(2, true).decision.unwrap().cause, Cause::Waiting);
    first.guard.unwrap().response(200, None);
    assert!(attempt(1, true).decision.is_none());
}

#[test]
fn selected_final_errors_apply_to_the_next_request_only() {
    let r = UrlCcRule {
        ip_rpm: 0,
        mode: "challenge".into(),
        error_limit: Some(pingwaf_proto::UrlCcErrors {
            status_codes: vec![401, 403],
            threshold: 2,
            window_secs: 60,
            cooldown_secs: 20,
            include_basic_auth: true,
        }),
        ..rule("/sign-in", "*", "prefix")
    };
    let policy = config(vec![r]).for_transport();
    let p = Policies::compile(&policy, None);
    let route = p.find("POST", "/sign-in").unwrap();
    let attempt =
        |ip, observe| route.admit(visit_from(ip), true, true, true, observe);
    for monitor in [true, false] {
        drop(attempt(1, monitor)); // no origin
        for status in [200, 404, 401, 500, 403] {
            let admission = attempt(1, monitor);
            assert!(admission.decision.is_none());
            admission.guard.unwrap().response(status, Some(2));
        }
        let hit = attempt(1, monitor);
        let limit = hit.decision.unwrap();
        assert_eq!(limit.cause, Cause::Errors);
        assert_eq!(limit.observe, monitor);
        assert!(!limit.challenge);
        assert_eq!(hit.guard.is_some(), monitor);
        assert!(attempt(2, monitor).decision.is_none());
        assert!(route.basic_cooldown(1, monitor).is_some());
    }
    let status = p.snapshot(false)[0];
    assert_eq!((status.origin_errors, status.error_cooldowns), (4, 2));
    assert_eq!(status.basic_auth_failures, 0);
    assert!(p.find("GET", "/sign-in-extra").is_none());
}

fn served(mut result: Admission) -> Admission {
    if let Some(origin) = &mut result.guard {
        origin.served(200);
    }
    result
}

#[test]
fn later_denials_and_cancelled_requests_never_pin_the_room() {
    let p = Policies::compile(&config(vec![room_rule()]), None);
    let route = p.find("GET", "/sale").unwrap();
    let enter = |ip| route.admit(visit_from(ip), true, true, false, false);
    let a = enter(1);
    let b = enter(1);
    drop(a);
    assert_eq!(p.snapshot(false)[0].active_ips, 1);
    drop(b);
    assert_eq!(p.snapshot(false)[0].active_ips, 0);
    enter(2).guard.unwrap().response(403, None);
    assert_eq!(p.snapshot(false)[0].active_ips, 0);
    let a = enter(3);
    let b = enter(3);
    b.guard.unwrap().response(200, None);
    drop(a);
    assert_eq!(p.snapshot(false)[0].active_ips, 1);
    assert_eq!(enter(4).decision.unwrap().cause, Cause::Waiting);
}

#[test]
fn cancelled_first_request_gives_the_next_seat_to_the_waiting_visitor() {
    let p = Policies::compile(&config(vec![room_rule()]), None);
    let route = p.find("GET", "/sale").unwrap();
    let enter = |ip| route.admit(visit_from(ip), true, true, false, false);
    let first = enter(1);
    assert_eq!(enter(2).decision.unwrap().cause, Cause::Waiting);
    drop(first);
    assert_eq!(enter(1).decision.unwrap().cause, Cause::Waiting);
    enter(2).guard.unwrap().response(200, None);
    assert_eq!(p.snapshot(false)[0].admitted_from_queue, 1);
}
