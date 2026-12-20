//! Disk persistence, recovery and last-known cache health.

use super::*;

impl RuleCache {
    /// Outcome of the latest cache load, for the heartbeat report.
    pub fn health_status(&self) -> persist::CacheHealthStatus {
        self.health.status()
    }

    /// Rule-cache disk health for the heartbeat.
    pub fn cache_persist_healthy(&self) -> bool {
        self.health.status().healthy
    }

    /// Degraded-state detail for the heartbeat; empty when all is well.
    /// Truncated to keep heartbeat frames and control-plane logs bounded.
    pub fn cache_status_reason(&self) -> String {
        bounded_reason(self.health.status().reason.unwrap_or_default())
    }

    /// Records the outcome of the data plane's latest reload: the failure
    /// detail, or `None` once a reload applied in full.
    pub fn set_config_apply_error(&self, error: Option<String>) {
        *self
            .config_apply_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = error;
    }

    /// Why the data plane is not running this cache's configuration; empty
    /// when the last reload applied in full. Bounded like
    /// [`Self::cache_status_reason`].
    pub fn config_apply_error(&self) -> String {
        let error = self
            .config_apply_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        bounded_reason(error.unwrap_or_default())
    }

    /// Persist current rules to disk, feeding the outcome back into the
    /// health signal. A failure marks the cache unhealthy; a success only
    /// clears the reason when the cache is already healthy — a load failure
    /// stays sticky until an actual successful *load* (next startup) clears
    /// it, so a persist that happens to work cannot mask the fact that the
    /// agent once came up on empty rules.
    pub fn persist_to_disk(&self) -> anyhow::Result<()> {
        let outcome = self.persist_to_disk_inner();
        let status = self.health.status();
        match &outcome {
            Ok(()) => {
                if status.healthy {
                    self.health.record(true, status.source, None);
                }
            },
            Err(err) => self.health.record(
                false,
                status.source,
                Some(format!("persist failed: {err:#}")),
            ),
        }
        outcome
    }

    /// Persist after a control-plane update, debounced: synchronous writes
    /// are spaced at least [`RULE_FLUSH_DEBOUNCE_MS`] apart, and an update
    /// inside that window only marks the cache dirty. The dirty state is
    /// flushed by the background loop, which ticks every 5s — so the
    /// worst-case durability delay for a debounced update is ~5s, not the
    /// 1s debounce window.
    ///
    /// A full sync sends one bundle per site. Persisting each one rewrites
    /// and fsyncs the entire snapshot (O(S²) bytes for S sites), so a burst
    /// only marks the cache dirty; the first update after the window writes
    /// synchronously, and the background flush loop (plus shutdown) covers
    /// the rest. The 5s loop period is a deliberate write-amplification
    /// trade-off: it caps persist frequency well below the bundle rate while
    /// keeping crash-loss of a debounced update bounded to a few seconds of
    /// state that the control plane re-pushes on reconnect anyway.
    pub(super) fn persist_after_update(&self) -> anyhow::Result<()> {
        let now = now_unix_ms();
        let last = self.last_rules_persist_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < RULE_FLUSH_DEBOUNCE_MS {
            self.rules_dirty.store(true, Ordering::Release);
            return Ok(());
        }
        self.rules_dirty.store(false, Ordering::Release);
        let outcome = self.persist_to_disk();
        match &outcome {
            Ok(()) => {
                self.last_rules_persist_ms.store(now, Ordering::Relaxed);
            },
            // Leave the flag set so the flush loop retries the write.
            Err(_) => self.rules_dirty.store(true, Ordering::Release),
        }
        outcome
    }

    /// Write the rule snapshot if an update was applied since the last write.
    /// Called by the background flush loop and on shutdown; a failed write
    /// leaves the flag set so the next tick retries.
    pub fn flush_rule_cache_if_dirty(&self) {
        if !self.rules_dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        match self.persist_to_disk() {
            Ok(()) => {
                self.last_rules_persist_ms
                    .store(now_unix_ms(), Ordering::Relaxed);
            },
            Err(err) => {
                self.rules_dirty.store(true, Ordering::Release);
                warn!(error = %err, "Failed to flush rule cache to disk");
            },
        }
    }

    /// The current snapshot is rolled to `sites.json.bak` before the
    /// overwrite — but only when it still parses, so a corrupt file can never
    /// evict the last known-good backup. Every file lands atomically (same-
    /// directory temp + fsync + rename), and metadata is stamped with the
    /// CRC32 of the exact sites payload written just before it, so the load
    /// path can detect a torn or partially applied persist. Caller holds
    /// `persist_lock` via the wrapper.
    fn persist_to_disk_inner(&self) -> anyhow::Result<()> {
        if !self.cache_dir.exists() {
            return Ok(());
        }
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let rules = self.inner.load();
        let sites_path = self.cache_dir.join("sites.json");
        let metadata_path = self.cache_dir.join("metadata.json");

        // Compact JSON: the snapshot is machine-read only, and the whitespace
        // cost ~25% of its size on every write (and every backup roll).
        let sites_json = serde_json::to_string(&**rules)?;
        self.roll_backup_if_valid(&sites_path)?;

        write_atomic(&sites_path, sites_json.as_bytes())?;

        let metadata = CacheMetadata {
            config_hash: rules.config_hash.to_string(),
            updated_at: rules.updated_at,
            agent_id: self.agent_id.clone(),
            version: CACHE_FORMAT_VERSION,
            sites_crc32: Some(content_crc32(sites_json.as_bytes())),
            sites_len: Some(sites_json.len() as u64),
        };
        let meta_json = serde_json::to_string(&metadata)?;
        write_atomic(&metadata_path, meta_json.as_bytes())?;

        // Rewrite blocked_ips.json when the map changed since the last
        // successful write (dirty), OR when the snapshot file is missing so a
        // deleted/lost file is still rebuilt on rule persist (preserving the
        // old unconditional behavior). Only unchanged persists with an intact
        // snapshot skip the full-table clone + pretty-JSON serialization. The
        // 5s `flush_blocked_ips` loop and the shutdown path gate on the same
        // flag. Caller holds the lock; the inner variant must not re-lock.
        let blocked_path = self.cache_dir.join("blocked_ips.json");
        if self.blocked_dirty.swap(false, Ordering::AcqRel)
            || !blocked_path.exists()
        {
            if let Err(e) = self.persist_blocked_ips_inner() {
                // Restore the flag so the next flush retries the pending
                // write instead of silently dropping it.
                self.blocked_dirty.store(true, Ordering::Release);
                return Err(e);
            }
        }

        debug!("Persisted rule cache to disk");
        Ok(())
    }

    /// Copies `sites.json` and `metadata.json` to their `.bak` siblings
    /// before an overwrite, keeping the roll-over only when the current
    /// snapshot still validates — a corrupt primary must never destroy the
    /// last known-good backup.
    ///
    /// Validation uses the metadata stamp (CRC32 + length over the exact
    /// bytes) instead of deserializing the whole snapshot: the old shape
    /// parsed every site on every persist, which is the same O(S) work as the
    /// write it was guarding. A snapshot written before the stamp existed
    /// falls back to the full parse.
    fn roll_backup_if_valid(&self, sites_path: &Path) -> anyhow::Result<()> {
        if !sites_path.exists() {
            return Ok(());
        }
        let metadata_path = self.cache_dir.join("metadata.json");
        // Read the primary once; the backup is written from these bytes.
        let bytes = std::fs::read(sites_path)?;
        let valid = match std::fs::read(&metadata_path) {
            Ok(meta_bytes) => {
                match serde_json::from_slice::<CacheMetadata>(&meta_bytes) {
                    Ok(meta) => {
                        if meta.version != CACHE_FORMAT_VERSION {
                            // The load path rejects this snapshot too, so it
                            // must not evict the last known-good backup.
                            false
                        } else {
                            match (meta.sites_crc32, meta.sites_len) {
                                (Some(crc), Some(len)) => {
                                    content_matches(&bytes, crc, len)
                                },
                                // Pre-stamp snapshot: keep the old, stronger
                                // check for the one-time migration.
                                _ => serde_json::from_slice::<CachedRules>(
                                    &bytes,
                                )
                                .is_ok(),
                            }
                        }
                    },
                    Err(_) => {
                        serde_json::from_slice::<CachedRules>(&bytes).is_ok()
                    },
                }
            },
            Err(_) => serde_json::from_slice::<CachedRules>(&bytes).is_ok(),
        };
        if !valid {
            debug!(
                file = %sites_path.display(),
                "current snapshot fails validation; keeping the previous backup instead of rolling it"
            );
            return Ok(());
        }
        write_atomic(&sites_path.with_extension("json.bak"), &bytes)?;
        if metadata_path.exists() {
            let meta_bytes = std::fs::read(&metadata_path)?;
            write_atomic(
                &metadata_path.with_extension("json.bak"),
                &meta_bytes,
            )?;
        }
        Ok(())
    }

    /// Best-effort tightening of the on-disk snapshot files to owner-only
    /// (`0600` on Unix).
    ///
    /// `sites.json` (and its roll-over backup) carry site TLS private keys,
    /// OIDC client secrets, ACME DNS credentials and basic-auth passwords;
    /// `blocked_ips.json`/`metadata.json` are written next to them. Files
    /// written by this build are already `0600`, but a cache written by an
    /// older build is not, and the agent must not leave that exposure in place
    /// across an upgrade. Failures only warn — a read-only or unusual
    /// filesystem must not turn a usable cache into a startup failure.
    fn harden_cache_file_permissions(&self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            for name in [
                "sites.json",
                "sites.json.bak",
                "metadata.json",
                "metadata.json.bak",
                "blocked_ips.json",
            ] {
                let path = self.cache_dir.join(name);
                if !path.exists() {
                    continue;
                }
                if let Err(err) = std::fs::set_permissions(
                    &path,
                    std::fs::Permissions::from_mode(0o600),
                ) {
                    warn!(
                        file = %path.display(),
                        error = %err,
                        "could not restrict cache file permissions to 0600"
                    );
                }
            }
        }
    }

    /// Load rules from disk, falling back to the `.bak` snapshot when the
    /// primary fails validation.
    ///
    /// Every outcome is recorded in `health` and logged at a level matching
    /// its severity: a fresh node stays quiet, a backup restore warns, and a
    /// total failure warns loudly because the agent then runs on empty rules
    /// until the control plane re-pushes.
    pub fn load_from_disk(&self) -> anyhow::Result<()> {
        // A cache written by an older build (or by hand) can be
        // world-readable. Tighten every snapshot file before it is read so the
        // secrets it carries are never exposed even if validation fails below.
        self.harden_cache_file_permissions();

        let sites_path = self.cache_dir.join("sites.json");
        let metadata_path = self.cache_dir.join("metadata.json");

        if !sites_path.exists() {
            self.health.record(true, LoadSource::Fresh, None);
            anyhow::bail!(
                "no cache file found at {:?} (fresh node)",
                sites_path
            );
        }

        match self.read_snapshot(&sites_path, &metadata_path) {
            Ok(cached) => {
                self.inner.store(Arc::new(cached));
                self.health.record(true, LoadSource::Disk, None);
                self.load_blocked_ips(&self.cache_dir.join("blocked_ips.json"));
                info!("Loaded rule cache from disk");
                Ok(())
            },
            Err(primary_err) => {
                let backup = sites_path.with_extension("json.bak");
                let backup_metadata = metadata_path.with_extension("json.bak");
                if backup.exists() {
                    // The backup is validated with the exact same check as
                    // the primary: its `metadata.json.bak` stamp carries the
                    // CRC32/length of the snapshot that was rolled, so a
                    // half-written or bit-rotted backup is discarded instead
                    // of loaded. A pre-stamp cache has no stamped backup
                    // metadata, which downgrades to parse validation (the
                    // legacy behaviour inside `read_snapshot`).
                    match self.read_snapshot(&backup, &backup_metadata) {
                        Ok(cached) => {
                            self.inner.store(Arc::new(cached));
                            let reason = format!(
                                "primary snapshot failed validation ({primary_err:#}); restored previous snapshot from backup"
                            );
                            warn!(reason = %reason, "Rule cache restored from sites.json.bak");
                            self.health.record(
                                true,
                                LoadSource::Backup,
                                Some(reason),
                            );
                            self.load_blocked_ips(
                                &self.cache_dir.join("blocked_ips.json"),
                            );
                            Ok(())
                        },
                        Err(backup_err) => {
                            let reason = format!(
                                "primary: {primary_err:#}; backup: {backup_err:#}"
                            );
                            warn!(
                                reason = %reason,
                                "Rule cache unusable; running with empty rules until the control plane re-pushes"
                            );
                            self.health.record(
                                false,
                                LoadSource::Fresh,
                                Some(reason),
                            );
                            Err(anyhow::anyhow!(
                                "cache snapshot and backup both failed validation"
                            ))
                        },
                    }
                } else {
                    warn!(
                        reason = %primary_err,
                        "Rule cache failed validation and no backup exists; running with empty rules until the control plane re-pushes"
                    );
                    self.health.record(
                        false,
                        LoadSource::Fresh,
                        Some(format!("{primary_err:#}")),
                    );
                    Err(primary_err)
                }
            },
        }
    }

    /// Reads and validates a snapshot: JSON parse, format version, and —
    /// when the paired metadata stamps them — the CRC32 + length of the
    /// payload. Shared by the primary (`sites.json` + `metadata.json`) and
    /// the backup (`sites.json.bak` + `metadata.json.bak`) fallback, so a
    /// backup can never load with less scrutiny than the file it replaces.
    /// A missing or unreadable metadata file downgrades to parse validation
    /// only and says so, so pre-integrity snapshots still load.
    fn read_snapshot(
        &self,
        sites_path: &Path,
        metadata_path: &Path,
    ) -> anyhow::Result<CachedRules> {
        let bytes = std::fs::read(sites_path)?;
        if let Ok(meta_bytes) = std::fs::read(metadata_path) {
            match serde_json::from_slice::<CacheMetadata>(&meta_bytes) {
                Ok(metadata) => {
                    check_format_version(metadata.version)
                        .map_err(anyhow::Error::msg)?;
                    if let (Some(expected_crc), Some(expected_len)) =
                        (metadata.sites_crc32, metadata.sites_len)
                    {
                        if !content_matches(&bytes, expected_crc, expected_len)
                        {
                            let actual_crc = content_crc32(&bytes);
                            anyhow::bail!(
                                "{} failed its integrity check (crc32/length mismatch against {}: expected crc32 {expected_crc:#010x}/{} bytes, got crc32 {actual_crc:#010x}/{} bytes)",
                                sites_path.display(),
                                metadata_path.display(),
                                expected_len,
                                bytes.len()
                            );
                        }
                    }
                },
                Err(e) => {
                    debug!(
                        error = %e,
                        "metadata.json unreadable; loading sites.json with parse validation only"
                    );
                },
            }
        }
        serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing {:?}", sites_path))
    }

    /// Loads blocked IPs, dropping entries that expired while persisted.
    fn load_blocked_ips(&self, blocked_path: &Path) {
        if !blocked_path.exists() {
            return;
        }
        let blocked_json = match std::fs::read_to_string(blocked_path) {
            Ok(json) => json,
            Err(e) => {
                warn!(error = %e, file = %blocked_path.display(), "Failed to read blocked IPs from disk");
                return;
            },
        };
        match serde_json::from_str::<Vec<BlockedIpEntry>>(&blocked_json) {
            Ok(blocked) => {
                let mut loaded = 0;
                for entry in blocked {
                    if !entry.is_expired() && self.defense_block_active(&entry)
                    {
                        let key = format!("{}:{}", entry.site_id, entry.ip);
                        self.index_insert(&entry.site_id, &key, &entry);
                        self.blocked_ips.insert(key, entry);
                        loaded += 1;
                    }
                }
                debug!(count = loaded, "Loaded blocked IPs from disk");
            },
            Err(e) => {
                warn!(
                    error = %e,
                    file = %blocked_path.display(),
                    "Blocked IPs snapshot unreadable; dropping it and re-syncing from the control plane"
                );
            },
        }
    }

    /// Persist blocked IPs to disk (serialized with the other persist paths).
    pub(super) fn persist_blocked_ips(&self) -> anyhow::Result<()> {
        if !self.cache_dir.exists() {
            return Ok(());
        }
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.persist_blocked_ips_inner()
    }

    /// Persist blocked IPs; the caller must hold `persist_lock`.
    fn persist_blocked_ips_inner(&self) -> anyhow::Result<()> {
        let blocked_path = self.cache_dir.join("blocked_ips.json");
        let entries: Vec<BlockedIpEntry> = self
            .blocked_ips
            .iter()
            .filter(|e| !e.value().is_expired())
            .map(|e| e.value().clone())
            .collect();

        let json = serde_json::to_string_pretty(&entries)?;
        write_atomic(&blocked_path, json.as_bytes())?;
        Ok(())
    }
}
