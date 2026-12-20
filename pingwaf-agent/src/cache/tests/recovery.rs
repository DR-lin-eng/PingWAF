use super::*;

// ─── Crash injection: torn writes, tampering, backup fallback ───

/// A torn `sites.json` (crash in the middle of a direct write) must fall
/// back to the rolled backup, and the restore must show up in health.
#[test]
fn torn_primary_falls_back_to_backup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap(); // first snapshot, no backup yet
    cache.persist_to_disk().unwrap(); // rolls snapshot #1 to .bak

    // Tear the primary the way a mid-write power cut would.
    let sites = root.join("sites.json");
    let bytes = std::fs::read(&sites).unwrap();
    std::fs::write(&sites, &bytes[..bytes.len() / 2]).unwrap();

    let reloaded = RuleCache::new(root, "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert_eq!(health.source, LoadSource::Backup);
    assert!(health.healthy, "backup restore keeps the agent functional");
    let reason = health.reason.unwrap_or_default();
    assert!(reason.contains("backup"), "unexpected reason: {reason}");
}

/// Valid JSON whose content differs from the metadata CRC stamp must be
/// rejected — parse success alone is not integrity.
#[test]
fn tampered_primary_fails_crc_check() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap();
    cache.persist_to_disk().unwrap(); // ensure a backup exists

    let sites = root.join("sites.json");
    let bytes = std::fs::read(&sites).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["config_hash"] = serde_json::Value::String("tampered".into());
    std::fs::write(&sites, serde_json::to_string(&value).unwrap()).unwrap();

    let reloaded = RuleCache::new(root, "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert_eq!(health.source, LoadSource::Backup);
    let reason = health.reason.unwrap_or_default();
    assert!(reason.contains("integrity"), "unexpected reason: {reason}");
}

/// Corrupt primary with no backup → the agent starts on empty rules,
/// reports unhealthy with a reason, and keeps working (fail-open).
#[test]
fn corrupt_primary_without_backup_degrades_to_unhealthy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap(); // single snapshot, no backup

    std::fs::write(root.join("sites.json"), b"{not json").unwrap();

    let reloaded = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert!(!health.healthy);
    assert_eq!(health.source, LoadSource::Fresh);
    assert!(health.reason.is_some());

    // Fail-open: the degraded cache still persists and serves.
    reloaded.persist_to_disk().unwrap();
    assert!(root.join("sites.json").exists());

    // The persist fixed the disk, but the load failure stays sticky:
    // health only clears on an actual successful load, never on a
    // successful persist.
    assert!(!reloaded.health_status().healthy);

    // The next process loads the freshly written snapshot cleanly.
    let third = RuleCache::new(root, "test".to_string()).unwrap();
    let health = third.health_status();
    assert_eq!(health.source, LoadSource::Disk);
    assert!(health.healthy);
}

/// A backup whose bytes still match its `metadata.json.bak` CRC stamp
/// loads normally (DR32-06): the restore path must accept the good
/// backup, not just reject the bad one.
#[test]
fn valid_crc_backup_restores_on_primary_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap(); // first snapshot, no backup yet
    cache.persist_to_disk().unwrap(); // rolls snapshot #1 to .bak

    // Corrupt the primary with still-valid JSON so only the CRC check
    // can tell it apart from a good snapshot.
    let sites = root.join("sites.json");
    let bytes = std::fs::read(&sites).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["config_hash"] = serde_json::Value::String("tampered".into());
    std::fs::write(&sites, serde_json::to_string(&value).unwrap()).unwrap();

    let reloaded = RuleCache::new(root, "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert_eq!(health.source, LoadSource::Backup);
    assert!(health.healthy, "good backup keeps the agent functional");
    // The restored rules come from the backup, not the tampered primary.
    assert_eq!(
        reloaded.all_sites().config_hash.to_string(),
        "",
        "restored snapshot must be the rolled backup, not the tampered primary"
    );
}

/// A tampered backup (valid JSON, wrong CRC against `metadata.json.bak`)
/// must be discarded, not loaded (DR32-06): the agent falls back to the
/// no-cache path (empty rules + unhealthy) and re-pulls from the control
/// plane instead of trusting an unverified snapshot.
#[test]
fn tampered_backup_is_rejected_and_degrades_to_no_cache() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap();
    cache.persist_to_disk().unwrap(); // ensure a stamped backup exists

    // Flip one logical byte in the backup while keeping it valid JSON:
    // under parse-only validation this tampered snapshot would load.
    let backup = root.join("sites.json.bak");
    let bytes = std::fs::read(&backup).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["config_hash"] = serde_json::Value::String("tampered-backup".into());
    std::fs::write(&backup, serde_json::to_string(&value).unwrap()).unwrap();

    // Tear the primary too, so the load path actually reaches the
    // (now-tampered) backup fallback.
    let sites = root.join("sites.json");
    let bytes = std::fs::read(&sites).unwrap();
    std::fs::write(&sites, &bytes[..bytes.len() / 2]).unwrap();

    let reloaded = RuleCache::new(root, "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert!(
        !health.healthy,
        "a backup failing its CRC check must not be loaded"
    );
    assert_eq!(health.source, LoadSource::Fresh, "no-cache fallback path");
    let reason = health.reason.unwrap_or_default();
    assert!(
        reason.contains("sites.json.bak") && reason.contains("crc32"),
        "reason must name the backup and the expected/actual crc32: {reason}"
    );
}

/// A tampered (valid JSON, wrong CRC) primary must not be rolled into
/// the backup: the persist keeps the previous good backup and writes a
/// fresh primary over the tampered one.
#[test]
fn tampered_primary_does_not_evict_good_backup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap();
    cache.persist_to_disk().unwrap(); // backup now holds a good snapshot

    let bak_before = std::fs::read(root.join("sites.json.bak")).unwrap();

    let sites = root.join("sites.json");
    let bytes = std::fs::read(&sites).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["config_hash"] = serde_json::Value::String("tampered".into());
    std::fs::write(&sites, serde_json::to_string(&value).unwrap()).unwrap();

    // In-process: the roll skips the tampered snapshot, then writes a
    // fresh primary over it.
    cache.persist_to_disk().unwrap();

    assert_eq!(
        std::fs::read(root.join("sites.json.bak")).unwrap(),
        bak_before,
        "the good backup must survive the tampered roll"
    );

    let reloaded = RuleCache::new(root, "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert_eq!(health.source, LoadSource::Disk);
    assert!(health.healthy);
}

/// A metadata stamped with an unknown *higher* format version is treated
/// as incompatible and rejected rather than misread.
#[test]
fn future_format_version_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap();

    let meta_path = root.join("metadata.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    meta["version"] = serde_json::Value::from(CACHE_FORMAT_VERSION + 1);
    std::fs::write(&meta_path, serde_json::to_string(&meta).unwrap()).unwrap();

    let reloaded = RuleCache::new(root, "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert!(!health.healthy);
    let reason = health.reason.unwrap_or_default();
    assert!(reason.contains("version"), "unexpected reason: {reason}");
}

/// Snapshots written before integrity stamping (no CRC fields in
/// metadata) still load, with parse validation only.
#[test]
fn legacy_metadata_without_crc_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    cache.persist_to_disk().unwrap();

    let meta_path = root.join("metadata.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    if let Some(obj) = meta.as_object_mut() {
        obj.remove("sites_crc32");
        obj.remove("sites_len");
    }
    std::fs::write(&meta_path, serde_json::to_string(&meta).unwrap()).unwrap();

    let reloaded = RuleCache::new(root, "test".to_string()).unwrap();
    let health = reloaded.health_status();
    assert_eq!(health.source, LoadSource::Disk);
    assert!(health.healthy);
}

/// Concurrent persist calls must not interleave: the lock serializes
/// them and the final on-disk pair stays consistent.
#[test]
fn concurrent_persists_stay_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    let cache = RuleCache::new(root.clone(), "test".to_string()).unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let cache = cache.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..5 {
                cache.persist_to_disk().unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    // The last persist must leave sites.json parseable and stamped by
    // the metadata currently on disk.
    let bytes = std::fs::read(root.join("sites.json")).unwrap();
    let meta: CacheMetadata = serde_json::from_slice(
        &std::fs::read(root.join("metadata.json")).unwrap(),
    )
    .unwrap();
    assert!(persist::content_matches(
        &bytes,
        meta.sites_crc32.unwrap(),
        meta.sites_len.unwrap()
    ));
    serde_json::from_slice::<CachedRules>(&bytes).unwrap();
}

/// The cache directory and every snapshot file are owner-only: the
/// snapshot carries site TLS private keys, OIDC client secrets, ACME DNS
/// credentials and basic-auth passwords.
#[cfg(unix)]
#[test]
fn cache_directory_and_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    let cache = RuleCache::new(cache_dir.clone(), "test".to_string()).unwrap();

    let dir_mode =
        std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "cache directory must be owner-only");

    // Two persists: the second rolls the first snapshot to `sites.json.bak`.
    cache.persist_to_disk().unwrap();
    cache.persist_to_disk().unwrap();
    assert!(
        cache_dir.join("sites.json.bak").exists(),
        "the roll-over backup must exist for the permission check"
    );

    for name in [
        "sites.json",
        "sites.json.bak",
        "metadata.json",
        "metadata.json.bak",
        "blocked_ips.json",
    ] {
        let path = cache_dir.join(name);
        if !path.exists() {
            continue;
        }
        let mode =
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name} must be owner-only, got {mode:o}");
    }
}

/// A cache written by an older build (directory `0755`, files `0644`) is
/// tightened the next time it is loaded.
#[cfg(unix)]
#[test]
fn legacy_world_readable_cache_is_hardened_on_load() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    {
        let cache =
            RuleCache::new(cache_dir.clone(), "test".to_string()).unwrap();
        cache.persist_to_disk().unwrap();
        cache.persist_to_disk().unwrap();
    }

    // Simulate a snapshot produced by the previous build: the directory
    // and every file were created with the process default (umask 022).
    std::fs::set_permissions(
        &cache_dir,
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    for name in [
        "sites.json",
        "sites.json.bak",
        "metadata.json",
        "metadata.json.bak",
        "blocked_ips.json",
    ] {
        let path = cache_dir.join(name);
        if path.exists() {
            std::fs::set_permissions(
                &path,
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
    }

    let reloaded =
        RuleCache::new(cache_dir.clone(), "test".to_string()).unwrap();
    assert_eq!(
        reloaded.health.status().source,
        LoadSource::Disk,
        "the hardened cache must still load"
    );

    let dir_mode =
        std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "an existing cache dir must be tightened");
    for name in [
        "sites.json",
        "sites.json.bak",
        "metadata.json",
        "metadata.json.bak",
        "blocked_ips.json",
    ] {
        let path = cache_dir.join(name);
        if !path.exists() {
            continue;
        }
        let mode =
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "{name} must be tightened from 0644, got {mode:o}"
        );
    }
}
