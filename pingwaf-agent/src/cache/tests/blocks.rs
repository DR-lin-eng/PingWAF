use super::*;

#[test]
fn cidr_block_covers_member_addresses_including_ipv6() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    cache.block_ip("site-1", "203.0.113.0/24", None, "manual: range");
    cache.block_ip("site-1", "2001:db8::/32", None, "manual: v6 range");
    cache.block_ip("site-1", "198.51.100.7", None, "manual: single");

    // Members of the range match; neighbours do not.
    assert_eq!(
        cache.blocked_reason("site-1", "203.0.113.55").as_deref(),
        Some("manual: range")
    );
    assert_eq!(cache.blocked_reason("site-1", "203.0.114.55"), None);
    assert_eq!(cache.blocked_reason("site-1", "198.51.100.55"), None);
    // IPv6 CIDR matching.
    assert!(cache.is_ip_blocked("site-1", "2001:db8:dead::1"));
    assert!(!cache.is_ip_blocked("site-1", "2001:db9::1"));
    // Legacy single-address behaviour is unchanged.
    assert_eq!(
        cache.blocked_reason("site-1", "198.51.100.7").as_deref(),
        Some("manual: single")
    );
    // Another site is not affected by site-1's ranges.
    assert_eq!(cache.blocked_reason("site-2", "203.0.113.55"), None);
}

#[test]
fn block_persist_is_debounced_until_flush() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    cache.block_ip("site-1", "203.0.113.7", None, "waf: sqli");
    // The map is authoritative immediately — enforcement needs no disk.
    assert_eq!(
        cache.blocked_reason("site-1", "203.0.113.7").as_deref(),
        Some("waf: sqli")
    );
    // ...but nothing was written: the hot path only marks dirty.
    assert!(!dir.path().join("blocked_ips.json").exists());

    // The flush task's unit of work persists the pending change.
    cache.flush_blocked_ips();
    let raw = std::fs::read(dir.path().join("blocked_ips.json"))
        .expect("flush wrote blocked_ips.json");
    let entries: Vec<BlockedIpEntry> =
        serde_json::from_slice(&raw).expect("flushed snapshot parses");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].reason, "waf: sqli");

    // Write the rule snapshot too so a reload takes the disk path, then
    // verify the flushed blocks are restored by a fresh cache.
    cache.persist_to_disk().unwrap();
    let reloaded =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    assert_eq!(
        reloaded.blocked_reason("site-1", "203.0.113.7").as_deref(),
        Some("waf: sqli")
    );

    // Unblock also only marks dirty; the next flush removes it on disk.
    cache.unblock_ip("site-1", "203.0.113.7");
    assert_eq!(cache.blocked_reason("site-1", "203.0.113.7"), None);
    cache.flush_blocked_ips();
    cache.persist_to_disk().unwrap();
    let reloaded =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    assert_eq!(reloaded.blocked_reason("site-1", "203.0.113.7"), None);
}

#[test]
fn rule_persist_skips_blocked_write_when_not_dirty() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    let blocked_path = dir.path().join("blocked_ips.json");

    // Block then flush: the map is clean (dirty=false) and the file exists.
    cache.block_ip("site-1", "203.0.113.7", None, "waf: sqli");
    cache.flush_blocked_ips();
    let before = std::fs::read(&blocked_path).expect("flush wrote the file");

    // A rule persist with no blocked change must NOT rewrite the file.
    cache.persist_to_disk().unwrap();
    let after = std::fs::read(&blocked_path).unwrap();
    assert_eq!(
        before, after,
        "an unchanged blocked map must not be rewritten on rule persist"
    );

    // A new block marks dirty; the next rule persist rewrites the file.
    cache.block_ip("site-1", "203.0.113.9", None, "waf: xss");
    cache.persist_to_disk().unwrap();
    let entries: Vec<BlockedIpEntry> =
        serde_json::from_slice(&std::fs::read(&blocked_path).unwrap()).unwrap();
    assert_eq!(
        entries.len(),
        2,
        "a dirty blocked map must be persisted on rule persist"
    );
}

#[test]
fn rule_persist_rebuilds_missing_blocked_file() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    let blocked_path = dir.path().join("blocked_ips.json");

    cache.block_ip("site-1", "203.0.113.7", None, "waf: sqli");
    cache.flush_blocked_ips();
    assert!(blocked_path.exists());

    // Delete the snapshot out from under the cache: the map is clean
    // (dirty=false) but the next rule persist must rebuild the file.
    std::fs::remove_file(&blocked_path).unwrap();
    cache.persist_to_disk().unwrap();
    assert!(
        blocked_path.exists(),
        "a missing snapshot must be rebuilt even when not dirty"
    );
    let entries: Vec<BlockedIpEntry> =
        serde_json::from_slice(&std::fs::read(&blocked_path).unwrap()).unwrap();
    assert_eq!(entries.len(), 1);
}

#[test]
fn legacy_bot_flags_and_new_master_are_distinct() {
    let mut legacy = proto::BotProtectionConfig {
        enabled: true,
        ..Default::default()
    };
    let old = RuleCache::convert_bot_protection(&legacy);
    assert!(old.enabled && old.methods.ua_analysis.is_none());
    legacy.enabled = false;
    legacy.detectors_enabled = Some(true);
    legacy.ua_analysis = Some(false);
    legacy.js_detection = true;
    let new = RuleCache::convert_bot_protection(&legacy);
    assert!(new.enabled && new.methods.js_detection);
    assert_eq!(new.methods.ua_analysis, Some(false));
}

#[test]
fn rotating_pages_cover_all_live_blocks_without_false_deletions() {
    let dir = tempfile::tempdir().unwrap();
    let cache = RuleCache::new(dir.path().to_owned(), "qa".into()).unwrap();
    for n in 1..=5 {
        cache.block_ip("s", &format!("192.0.2.{n}"), None, "manual");
    }
    for (cursor, expected) in [
        (None, "192.0.2.1"),
        (Some(("s", "192.0.2.2")), "192.0.2.3"),
        (Some(("s", "192.0.2.4")), "192.0.2.5"),
        (Some(("s", "192.0.2.5")), "192.0.2.1"),
    ] {
        let (rows, truncated) = cache.blocked_ips_after(2, cursor);
        assert!(truncated);
        assert_eq!(rows[0].ip, expected);
    }
}

#[test]
fn blocked_page_matches_sorted_snapshot_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    for i in 0..50 {
        cache.block_ip("site-a", &format!("203.0.113.{}", i), None, "waf");
        cache.block_ip("site-b", &format!("198.51.100.{}", i), None, "waf");
    }

    let limit = 10;
    let (page, truncated) = cache.blocked_ips_page(limit);
    assert!(
        truncated,
        "more live blocks than the limit must mark truncated"
    );
    assert_eq!(page.len(), limit);

    // Reference: the full snapshot sorted by (site_id, ip), truncated.
    let mut all = cache.blocked_ips_snapshot();
    all.sort_by(|a, b| {
        (a.site_id.as_str(), a.ip.as_str())
            .cmp(&(b.site_id.as_str(), b.ip.as_str()))
    });
    all.truncate(limit);

    let page_ids: Vec<(&str, &str)> = page
        .iter()
        .map(|e| (e.site_id.as_str(), e.ip.as_str()))
        .collect();
    let all_ids: Vec<(&str, &str)> = all
        .iter()
        .map(|e| (e.site_id.as_str(), e.ip.as_str()))
        .collect();
    assert_eq!(
        page_ids, all_ids,
        "the page must equal the sorted snapshot prefix"
    );

    // A limit larger than the live set returns everything, not truncated.
    let (all_page, all_truncated) = cache.blocked_ips_page(1000);
    assert!(!all_truncated);
    assert_eq!(all_page.len(), 100);
}

#[test]
fn blocked_lookup_semantics_and_reentrancy() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    cache.block_ip("site-1", "203.0.113.7", None, "waf: sqli");
    cache.block_ip("site-1", "10.3.0.0/16", None, "manual: range");

    // Fast-path hit, plain miss, mapped-v6 hit, and CIDR slow-path hit.
    assert_eq!(
        cache.blocked_reason("site-1", "203.0.113.7").as_deref(),
        Some("waf: sqli")
    );
    assert_eq!(cache.blocked_reason("site-1", "203.0.113.200"), None);
    assert!(cache.is_ip_blocked("site-1", "::ffff:203.0.113.7"));
    assert_eq!(
        cache.blocked_reason("site-1", "10.3.44.5").as_deref(),
        Some("manual: range")
    );

    // Re-entrancy: an `extract` closure that itself performs a lookup must
    // not panic on the shared key buffer (it falls back to an owned one).
    let nested = cache.blocked_lookup("site-1", "203.0.113.7", |_e| {
        cache.is_ip_blocked("site-1", "10.3.44.5")
    });
    assert_eq!(nested, Some(true));
}

#[test]
fn blocked_capacity_evicts_expired_then_oldest() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    // Fill to the (test) ceiling: first three entries are permanent,
    // the fourth is already-expiring, the fifth is the newest permanent.
    for i in 0..3 {
        cache.block_ip("site-1", &format!("10.0.0.{i}"), None, "waf: old");
    }
    cache.block_ip(
        "site-1",
        "10.0.1.1",
        Some(Duration::from_millis(1)),
        "waf: expiring",
    );
    std::thread::sleep(Duration::from_millis(50));
    cache.block_ip("site-1", "10.0.2.1", None, "waf: newest");

    // limit=5, headroom=2 → target=3: the expired entry is swept first
    // (4 remain), then the single oldest block is evicted.
    cache.enforce_blocked_capacity_inner(5, 2);

    assert_eq!(cache.blocked_reason("site-1", "10.0.1.1"), None);
    assert_eq!(cache.blocked_reason("site-1", "10.0.0.0"), None);
    assert_eq!(
        cache.blocked_reason("site-1", "10.0.0.1").as_deref(),
        Some("waf: old")
    );
    assert_eq!(
        cache.blocked_reason("site-1", "10.0.0.2").as_deref(),
        Some("waf: old")
    );
    assert_eq!(
        cache.blocked_reason("site-1", "10.0.2.1").as_deref(),
        Some("waf: newest")
    );
    assert!(cache.blocked_ips.len() <= 3);

    // A CIDR range evicted by capacity leaves no stale index rows:
    // covered addresses stop matching once the range is gone. Separate
    // cache so the eviction targets the range as the oldest entry.
    let dir2 = tempfile::tempdir().unwrap();
    let cache2 =
        RuleCache::new(dir2.path().to_path_buf(), "test".to_string()).unwrap();
    cache2.block_ip("site-1", "10.9.0.0/16", None, "waf: old range");
    std::thread::sleep(Duration::from_millis(10));
    cache2.block_ip("site-1", "10.9.1.1", None, "waf: newest");
    assert!(cache2.is_ip_blocked("site-1", "10.9.0.5"));
    // limit=2, headroom=1 → target=1: the oldest entry (the range) goes.
    cache2.enforce_blocked_capacity_inner(2, 1);
    assert!(!cache2.is_ip_blocked("site-1", "10.9.0.5"));
    assert!(cache2.is_ip_blocked("site-1", "10.9.1.1"));
}

#[test]
fn unblock_removes_exactly_the_address_or_range_requested() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    cache.block_ip("site-1", "10.0.0.0/24", None, "manual: range");
    cache.block_ip("site-1", "10.0.0.7", None, "manual: single");

    // Unblocking the range must not lift the single-IP block it covers.
    cache.unblock_ip("site-1", "10.0.0.0/24");
    assert_eq!(
        cache.blocked_reason("site-1", "10.0.0.7").as_deref(),
        Some("manual: single")
    );

    // Unblocking the single IP leaves an identical range untouched
    // (re-add the range first).
    cache.block_ip("site-1", "10.0.0.0/24", None, "manual: range");
    cache.unblock_ip("site-1", "10.0.0.7");
    assert_eq!(
        cache.blocked_reason("site-1", "10.0.0.9").as_deref(),
        Some("manual: range")
    );
}

#[test]
fn cidr_index_stays_consistent_across_block_unblock_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    cache.block_ip("site-1", "10.1.0.0/16", None, "manual: range");
    assert!(cache.is_ip_blocked("site-1", "10.1.2.3"));
    // The slow path reads the index, not the main map: an unrelated
    // non-CIDR entry in another site must not influence the result.
    cache.block_ip("site-2", "10.1.9.9", None, "single");
    assert!(!cache.is_ip_blocked("site-2", "10.1.2.3"));

    // Unblock removes the indexed net — the covered address is free.
    cache.unblock_ip("site-1", "10.1.0.0/16");
    assert!(!cache.is_ip_blocked("site-1", "10.1.2.3"));

    // Expired CIDR entries do not match and are dropped from the index.
    cache.block_ip(
        "site-1",
        "10.2.0.0/16",
        Some(Duration::from_millis(200)),
        "temporary",
    );
    assert!(cache.is_ip_blocked("site-1", "10.2.5.5"));
    std::thread::sleep(Duration::from_millis(400));
    assert!(!cache.is_ip_blocked("site-1", "10.2.5.5"));
    cache.cleanup_expired_blocks();
    assert!(!cache.is_ip_blocked("site-1", "10.2.5.5"));
}

#[test]
fn cidr_index_is_rebuilt_from_the_persisted_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    cache.block_ip("site-1", "10.3.0.0/16", None, "manual: range");
    cache.persist_to_disk().unwrap();

    // A fresh cache loads the snapshot and rebuilds the index.
    let reloaded =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();
    assert!(reloaded.is_ip_blocked("site-1", "10.3.44.5"));
    assert_eq!(
        reloaded.blocked_reason("site-1", "10.3.44.5").as_deref(),
        Some("manual: range")
    );
    assert!(!reloaded.is_ip_blocked("site-1", "10.4.44.5"));

    // Unblocking the reloaded range removes it for good.
    reloaded.unblock_ip("site-1", "10.3.0.0/16");
    assert!(!reloaded.is_ip_blocked("site-1", "10.3.44.5"));
}

#[test]
fn mapped_ipv6_clients_match_ipv4_entries() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    cache.block_ip("site-1", "203.0.113.5", None, "single");
    cache.block_ip("site-1", "203.0.114.0/24", None, "range");
    assert!(cache.is_ip_blocked("site-1", "::ffff:203.0.113.5"));
    assert!(cache.is_ip_blocked("site-1", "::ffff:203.0.114.9"));
    assert!(!cache.is_ip_blocked("site-1", "::ffff:203.0.115.1"));
}

#[test]
fn parse_entry_net_keeps_short_mapped_prefixes_as_ipv6() {
    // A mapped prefix shorter than 96 also covers non-mapped addresses;
    // collapsing it would underflow `prefix_len - 96` (panic in debug,
    // silently dropped block in release). It stays IPv6.
    let net: ipnet::IpNet = "::ffff:0:0/95".parse().unwrap();
    assert_eq!(Some(net), parse_entry_net("::ffff:0:0/95"));
    // /96 and longer still collapse to the IPv4 network.
    assert_eq!(
        Some("192.168.1.0/24".parse().unwrap()),
        parse_entry_net("::ffff:192.168.1.0/120")
    );
}

#[test]
fn unknown_failover_modes_degrade_to_inherit() {
    assert_eq!(FailoverMode::from(0), FailoverMode::Inherit);
    assert_eq!(FailoverMode::from(1), FailoverMode::Open);
    assert_eq!(FailoverMode::from(2), FailoverMode::Closed);
    assert_eq!(FailoverMode::from(99), FailoverMode::Inherit);
}

#[test]
fn clear_waf_auto_blocks_removes_only_waf_reasons() {
    let dir = tempfile::tempdir().unwrap();
    let cache =
        RuleCache::new(dir.path().to_path_buf(), "test".to_string()).unwrap();

    cache.block_ip("site-1", "203.0.113.1", None, "waf: sqli probe");
    cache.block_ip("site-1", "203.0.113.2", None, "rate limit: login");
    cache.block_ip("site-1", "203.0.113.3", None, "manual abuse");
    cache.block_ip("site-2", "203.0.113.1", None, "waf: other site");

    let removed = cache.clear_waf_auto_blocks("site-1");
    assert_eq!(removed, 1);
    assert_eq!(cache.blocked_reason("site-1", "203.0.113.1"), None);
    assert_eq!(
        cache.blocked_reason("site-1", "203.0.113.2").as_deref(),
        Some("rate limit: login")
    );
    assert_eq!(
        cache.blocked_reason("site-1", "203.0.113.3").as_deref(),
        Some("manual abuse")
    );
    // Another site's WAF auto-blocks are untouched.
    assert_eq!(
        cache.blocked_reason("site-2", "203.0.113.1").as_deref(),
        Some("waf: other site")
    );

    // Clearing again is a no-op.
    assert_eq!(cache.clear_waf_auto_blocks("site-1"), 0);
}
