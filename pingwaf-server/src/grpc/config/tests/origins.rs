use super::*;

fn pool_model(
    name: &str,
    lb_algorithm: &str,
    sni: Option<&str>,
    is_default: bool,
) -> site_upstream_pools::Model {
    site_upstream_pools::Model {
        tunnel_id: None,
        pq_mode: "inherit".into(),
        last_kx_group: None,
        last_pq: None,
        last_probed_at: None,
        id: Uuid::new_v4(),
        site_id: Uuid::nil(),
        name: name.into(),
        lb_algorithm: lb_algorithm.into(),
        sni: sni.map(Into::into),
        verify_cert: None,
        health_check_enabled: false,
        health_check_path: "/".into(),
        health_check_interval_seconds: 10,
        health_check_timeout_ms: 3000,
        health_check_unhealthy_threshold: 2,
        health_check_healthy_threshold: 1,
        address_family: "auto".into(),
        is_default,
        created_at: Utc::now(),
    }
}

fn node_model(
    pool_id: Uuid,
    address: &str,
    weight: i32,
) -> site_upstreams::Model {
    site_upstreams::Model {
        id: Uuid::new_v4(),
        site_id: Uuid::nil(),
        pool_id,
        name: "origin".into(),
        address: address.into(),
        weight,
        tls: false,
        health_status: "unknown".into(),
        created_at: Utc::now(),
    }
}

#[test]
fn pools_group_their_nodes_and_skip_empty_ones() {
    let default_pool = pool_model("default", "round_robin", None, true);
    let tls_pool =
        pool_model("static", "hash:path", Some("cdn.example.com"), false);
    let empty_pool = pool_model("empty", "round_robin", None, false);

    let nodes = vec![
        node_model(default_pool.id, "10.0.0.1:8080", 3),
        node_model(default_pool.id, "10.0.0.2:8080", 1),
        node_model(tls_pool.id, "10.0.0.3:9090", 2),
    ];

    let configs = pools_to_proto(
        &[default_pool.clone(), tls_pool, empty_pool],
        &nodes,
        None,
    );
    assert_eq!(configs.len(), 2);

    assert_eq!(configs[0].name, "default");
    assert_eq!(configs[0].pool_id, default_pool.id.to_string());
    assert!(configs[0].is_default);
    assert_eq!(configs[0].algo, "round_robin");
    assert_eq!(configs[0].algorithm, 0);
    assert_eq!(configs[0].peers.len(), 2);
    assert_eq!(configs[0].peers[0].weight, 3);
    assert_eq!(configs[0].sni, "");

    assert_eq!(configs[1].name, "static");
    assert_eq!(configs[1].algo, "hash:path");
    assert_eq!(configs[1].sni, "cdn.example.com");
    assert_eq!(configs[1].peers.len(), 1);
    assert!(!configs[1].is_default);

    assert!(pools_to_proto(&[], &nodes, None).is_empty());
}

#[test]
fn pools_pass_verify_cert_through() {
    let mut pool = pool_model("default", "round_robin", None, true);
    pool.verify_cert = Some(false);
    let nodes = vec![node_model(pool.id, "10.0.0.1:8080", 1)];
    let configs = pools_to_proto(&[pool], &nodes, None);
    assert_eq!(configs[0].verify_cert, Some(false));
}

/// `$host` SNI plus a disabled certificate check (pool pin, site default
/// or deployment-wide fallback) is the combination the config builder
/// warns about; every other shape stays silent.
#[test]
fn host_sni_without_verification_is_detected() {
    let flagged =
        |sni: Option<&str>, pin: Option<bool>| site_upstream_pools::Model {
            verify_cert: pin,
            ..pool_model("p", "round_robin", sni, false)
        };
    let pools = vec![
        flagged(Some("$host"), None),
        flagged(Some("$host"), Some(false)),
        flagged(Some("$host"), Some(true)),
        flagged(Some("origin.example.com"), None),
        flagged(None, None),
    ];

    // Deployment-wide verify off: both unpinned and explicitly-off
    // `$host` pools are flagged.
    assert_eq!(
        host_sni_without_verification(&pools, Some(false)),
        vec!["p", "p"]
    );
    // Strict everywhere: only the pool's own `Some(false)` pin flags.
    assert_eq!(host_sni_without_verification(&pools, Some(true)), vec!["p"]);
    // No opinion at any level: only the explicit pin flags.
    assert_eq!(host_sni_without_verification(&pools, None), vec!["p"]);
}

/// The three-level certificate-verification cascade: a pool pin wins
/// over the site default; a pool without one inherits the site value;
/// when both are unset the wire value stays `NULL` (the agent fills in
/// the deployment-wide default from `RuleBundle.origin_verify_cert`).
#[test]
fn site_origin_verify_cert_cascade() {
    let pinned_true = site_upstream_pools::Model {
        verify_cert: Some(true),
        ..pool_model("pinned-true", "round_robin", Some("a.example.com"), false)
    };
    let unpinned =
        pool_model("unpinned", "round_robin", Some("b.example.com"), false);
    let pinned_false = site_upstream_pools::Model {
        verify_cert: Some(false),
        ..pool_model(
            "pinned-false",
            "round_robin",
            Some("c.example.com"),
            false,
        )
    };
    let both_unset =
        pool_model("both-unset", "round_robin", Some("d.example.com"), false);
    // Pools without nodes are skipped, so each pool carries one node.
    let nodes = vec![
        node_model(pinned_true.id, "10.0.0.1:8080", 1),
        node_model(unpinned.id, "10.0.0.2:8080", 1),
        node_model(pinned_false.id, "10.0.0.3:8080", 1),
        node_model(both_unset.id, "10.0.0.4:8080", 1),
    ];

    // Strict site default: the explicit opt-out survives, everything
    // unpinned inherits the site's verify.
    let configs = pools_to_proto(
        &[
            pinned_true.clone(),
            unpinned.clone(),
            pinned_false.clone(),
            both_unset.clone(),
        ],
        &nodes,
        Some(true),
    );
    assert_eq!(configs[0].verify_cert, Some(true), "pool pin wins");
    assert_eq!(configs[1].verify_cert, Some(true), "site fills in");
    assert_eq!(
        configs[2].verify_cert,
        Some(false),
        "explicit opt-out survives a strict site"
    );
    assert_eq!(configs[3].verify_cert, Some(true), "site fills in");

    // Lenient site default: only the strict pin keeps verifying.
    let configs = pools_to_proto(
        &[pinned_true, unpinned, pinned_false, both_unset],
        &nodes,
        Some(false),
    );
    assert_eq!(configs[0].verify_cert, Some(true), "pool pin wins");
    assert_eq!(configs[1].verify_cert, Some(false), "site fills in");
    assert_eq!(
        configs[2].verify_cert,
        Some(false),
        "opt-out keeps skipping"
    );
    assert_eq!(configs[3].verify_cert, Some(false), "site fills in");

    // No site opinion: the wire value stays `NULL` and the agent falls
    // back to `RuleBundle.origin_verify_cert`.
    let unpinned =
        pool_model("unpinned", "round_robin", Some("e.example.com"), false);
    let nodes = vec![node_model(unpinned.id, "10.0.0.5:8080", 1)];
    let configs = pools_to_proto(&[unpinned], &nodes, None);
    assert_eq!(
        configs[0].verify_cert, None,
        "global fallback is the agent's job"
    );
}

#[test]
fn pools_carry_health_check_only_when_enabled() {
    let nodes_of =
        |pool_id: Uuid| vec![node_model(pool_id, "10.0.0.1:8080", 1)];

    // Disabled: no health check message at all — the agent stays on its
    // default TCP probe.
    let pool = pool_model("plain", "round_robin", None, false);
    let nodes = nodes_of(pool.id);
    let configs = pools_to_proto(&[pool], &nodes, None);
    assert_eq!(configs[0].health_check, None);

    // Enabled: every knob rides through, normalized path included.
    let mut pool = pool_model("plain", "round_robin", None, false);
    let nodes = nodes_of(pool.id);
    pool.health_check_enabled = true;
    pool.health_check_path = "/healthz".into();
    pool.health_check_interval_seconds = 15;
    pool.health_check_timeout_ms = 2000;
    pool.health_check_unhealthy_threshold = 3;
    pool.health_check_healthy_threshold = 2;
    let configs = pools_to_proto(&[pool], &nodes, None);
    let hc = configs[0].health_check.as_ref().expect("health check");
    assert!(hc.enabled);
    assert_eq!(hc.path, "/healthz");
    assert_eq!(hc.interval_seconds, 15);
    assert_eq!(hc.timeout_ms, 2000);
    assert_eq!(hc.unhealthy_threshold, 3);
    assert_eq!(hc.healthy_threshold, 2);

    // A corrupt row (zeroes) is clamped instead of producing a
    // zero-timeout probe downstream.
    let mut pool = pool_model("corrupt", "round_robin", None, false);
    let nodes = nodes_of(pool.id);
    pool.health_check_enabled = true;
    pool.health_check_interval_seconds = 0;
    pool.health_check_timeout_ms = 0;
    pool.health_check_unhealthy_threshold = 0;
    pool.health_check_healthy_threshold = 0;
    let configs = pools_to_proto(&[pool], &nodes, None);
    let hc = configs[0].health_check.as_ref().expect("health check");
    assert_eq!(hc.interval_seconds, 1);
    assert_eq!(hc.timeout_ms, 1);
    assert_eq!(hc.unhealthy_threshold, 1);
    assert_eq!(hc.healthy_threshold, 1);
}

fn route_model(
    enabled: bool,
    priority: Option<i32>,
    pool_id: Uuid,
) -> site_routes::Model {
    site_routes::Model {
        id: Uuid::new_v4(),
        site_id: Uuid::nil(),
        name: "r".into(),
        match_type: route_match_type::EXACT.into(),
        path: "/api".into(),
        priority,
        enabled,
        pool_id,
        ip_group_id: None,
        strip_prefix: false,
        rewrite_path: None,
        upstream_host: None,
        created_at: Utc::now(),
    }
}

#[test]
fn routes_skip_disabled_and_nodeless_pools() {
    let pool = pool_model("default", "round_robin", None, true);
    let empty = pool_model("empty", "round_robin", None, false);
    let nodes = vec![node_model(pool.id, "10.0.0.1:8080", 1)];

    let routes = vec![
        route_model(true, Some(10), pool.id),
        route_model(false, None, pool.id),
        route_model(true, None, empty.id),
    ];
    let protos = routes_to_proto(
        &routes,
        &[pool.clone(), empty.clone()],
        &nodes,
        &HashMap::new(),
    );
    assert_eq!(protos.len(), 1);
    assert_eq!(protos[0].pool_id, routes[0].pool_id.to_string());
    assert_eq!(protos[0].match_type, route_match_type::EXACT);
    assert_eq!(protos[0].path, "/api");
    assert_eq!(protos[0].priority, Some(10));

    // Losing the last node drops the route along with the pool.
    let protos = routes_to_proto(&routes, &[pool, empty], &[], &HashMap::new());
    assert!(protos.is_empty());
}

#[test]
fn route_gates_expand_from_their_ip_group() {
    let pool = pool_model("default", "round_robin", None, true);
    let nodes = vec![node_model(pool.id, "10.0.0.1:8080", 1)];
    let group_id = Uuid::new_v4();
    let group = ip_groups::Model {
        id: group_id,
        name: "internal".into(),
        group_key: "internal-test".into(),
        description: None,
        ip_ranges: vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
        action: "allow".into(),
        is_global: false,
        apply_access: true,
        subscription_kind: None,
        subscription_enabled: true,
        source_url: None,
        sync_interval_minutes: None,
        last_synced_at: None,
        last_sync_error: None,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };

    let mut gated = route_model(true, None, pool.id);
    gated.ip_group_id = Some(group_id);
    let open = route_model(true, None, pool.id);

    let groups: HashMap<Uuid, ip_groups::Model> =
        [(group_id, group)].into_iter().collect();
    let protos = routes_to_proto(
        &[gated.clone(), open],
        std::slice::from_ref(&pool),
        &nodes,
        &groups,
    );
    assert_eq!(protos.len(), 2);
    assert_eq!(
        protos[0].ip_ranges,
        vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()]
    );
    // An ungated route keeps matching every client.
    assert!(protos[1].ip_ranges.is_empty());

    // A gate the control plane can no longer resolve drops the route
    // instead of publishing it as match-everything.
    let protos = routes_to_proto(
        &[gated],
        std::slice::from_ref(&pool),
        &nodes,
        &HashMap::new(),
    );
    assert!(protos.is_empty());
}

#[test]
fn trusted_proxy_ranges_merge_site_and_group_entries() {
    let group_id = Uuid::nil();
    let groups = HashMap::from([(
        group_id,
        vec!["10.0.0.0/8".to_string(), "203.0.113.0/24".to_string()],
    )]);
    let site = vec!["10.0.0.0/8".to_string(), "192.0.2.1/32".to_string()];

    // Site entries and group ranges union; duplicates collapse.
    let merged = merge_trusted_proxy_ranges(&site, &[group_id], &groups);
    assert_eq!(
        merged,
        vec![
            "10.0.0.0/8".to_string(),
            "192.0.2.1/32".to_string(),
            "203.0.113.0/24".to_string(),
        ]
    );

    // A group the loader skipped (disabled or deleted) widens nothing.
    let missing = merge_trusted_proxy_ranges(&site, &[Uuid::max()], &groups);
    assert_eq!(missing, site);
}

fn ip_rule_model(
    group_id: Option<Uuid>,
    ip_ranges: Vec<String>,
) -> ip_access_rules::Model {
    ip_access_rules::Model {
        id: Uuid::new_v4(),
        site_id: Uuid::nil(),
        name: "rule".into(),
        ip_ranges,
        action: "block".into(),
        note: None,
        enabled: true,
        path: String::new(),
        match_type: "prefix".to_string(),
        priority: 0,
        group_id,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

#[test]
fn group_backed_rules_expand_to_live_group_ranges() {
    let group_id = Uuid::new_v4();
    let group = ip_group_model(group_id, &["203.0.113.0/24", "198.51.100.7"]);

    // The rule keeps its own action; the ranges come from the group.
    let grouped = ip_rule_model(Some(group_id), Vec::new());
    let mut groups = HashMap::new();
    groups.insert(group_id, group.clone());
    let proto =
        ip_access_rule_to_proto(&grouped, &groups, false).expect("expands");
    assert_eq!(proto.ip_ranges, group.ip_ranges);
    assert_eq!(proto.action, ip_action::to_proto("block"));
    assert_eq!(proto.name, "rule");

    // A group-backed rule whose group is missing or disabled is skipped
    // when it has no ranges of its own.
    assert!(ip_access_rule_to_proto(&grouped, &HashMap::new(), false).is_none());

    // A manual rule keeps its own ranges and ignores groups entirely.
    let manual = ip_rule_model(None, vec!["10.0.0.0/8".to_string()]);
    let proto =
        ip_access_rule_to_proto(&manual, &groups, false).expect("manual");
    assert_eq!(proto.ip_ranges, vec!["10.0.0.0/8".to_string()]);

    // A rule with neither group nor ranges matches nothing and is skipped.
    let empty = ip_rule_model(None, Vec::new());
    assert!(ip_access_rule_to_proto(&empty, &groups, false).is_none());
}
