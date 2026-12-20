//! Dynamic address blocks, expiry, and the per-site CIDR index.

use super::*;

impl RuleCache {
    /// Check if an IP is dynamically blocked for a given site.
    pub fn is_ip_blocked(&self, site_id: &str, ip: &str) -> bool {
        self.blocked_lookup(site_id, ip, |entry| entry.is_expired())
            .is_some()
    }

    /// The reason an IP is dynamically blocked for a site, or `None`. The
    /// reason prefix (`"waf: "` / `"rate limit: "`) identifies which policy
    /// produced the block so callers can downgrade WAF-originated blocks
    /// without touching rate-limit or control-plane-issued ones.
    pub fn blocked_reason(&self, site_id: &str, ip: &str) -> Option<String> {
        self.blocked_lookup(site_id, ip, |entry| entry.reason.clone())
    }

    /// The expiry of the dynamic block covering `ip` for a site. The outer
    /// `None` means not blocked; the inner `None` means permanent.
    pub fn blocked_expires_at(
        &self,
        site_id: &str,
        ip: &str,
    ) -> Option<Option<DateTime<Utc>>> {
        self.blocked_lookup(site_id, ip, |entry| entry.expires_at)
    }

    /// Resolve the dynamic block covering `ip` for a site.
    ///
    /// A block entry is either a single address (legacy and still the common
    /// case: WAF/rate-limit auto-blocks) or a CIDR range pushed by a
    /// control-plane block command. The exact `"site:ip"` key is probed first
    /// — O(1) and unchanged behaviour for single addresses — and only on a
    /// miss does the per-site CIDR index run: pre-parsed nets, no scan of the
    /// main map, so a never-blocked client pays nothing extra even while
    /// thousands of auto-blocks accumulate. Expired entries are evicted on
    /// sight.
    pub(super) fn blocked_lookup<T>(
        &self,
        site_id: &str,
        ip: &str,
        extract: impl Fn(&BlockedIpEntry) -> T,
    ) -> Option<T> {
        use std::cell::RefCell;
        use std::fmt::Write as _;
        thread_local! {
            /// Per-thread key buffer reused across block lookups, eliminating
            /// the per-request `format!` heap allocation on the hot path.
            static BLOCK_LOOKUP_KEY: RefCell<String> =
                RefCell::new(String::with_capacity(96));
        }
        // `try_borrow_mut` keeps this re-entrant-safe: if an `extract` closure
        // (or any nested lookup) already holds the buffer, fall back to an
        // owned buffer instead of panicking on the `RefCell` borrow.
        BLOCK_LOOKUP_KEY.with(|cell| match cell.try_borrow_mut() {
            Ok(mut key) => {
                key.clear();
                let _ = write!(key, "{}:{}", site_id, ip);
                self.blocked_lookup_with_key(site_id, ip, key, extract)
            },
            Err(_) => {
                let owned = RefCell::new(String::with_capacity(96));
                let mut key = owned.borrow_mut();
                let _ = write!(key, "{}:{}", site_id, ip);
                self.blocked_lookup_with_key(site_id, ip, key, extract)
            },
        })
    }

    fn blocked_lookup_with_key<T>(
        &self,
        site_id: &str,
        ip: &str,
        mut key: std::cell::RefMut<'_, String>,
        extract: impl Fn(&BlockedIpEntry) -> T,
    ) -> Option<T> {
        use std::fmt::Write as _;
        // Fast path: an exact single-address (or exact CIDR-string) entry. The
        // key was written by the caller into the shared buffer.
        if let Some(entry) = self.blocked_ips.get(key.as_str()) {
            if entry.is_expired() {
                drop(entry);
                self.blocked_ips.remove(key.as_str());
                self.index_remove_key(key.as_str());
            } else if self.defense_block_active(&entry) {
                return Some(extract(&entry));
            }
        }

        // The control plane stores mapped-v6 client addresses collapsed to
        // their IPv4 form; probe that spelling too, reusing the same buffer,
        // so `::ffff:203.0.113.5` hits the entry stored as `203.0.113.5`.
        let parsed = ip.parse::<std::net::IpAddr>().ok();
        if let Some(addr) = parsed.map(normalize_mapped) {
            let normalized = addr.to_string();
            if normalized != ip {
                key.clear();
                let _ = write!(key, "{}:{}", site_id, normalized);
                if let Some(entry) = self.blocked_ips.get(key.as_str()) {
                    if entry.is_expired() {
                        drop(entry);
                        self.blocked_ips.remove(key.as_str());
                        self.index_remove_key(key.as_str());
                    } else if self.defense_block_active(&entry) {
                        return Some(extract(&entry));
                    }
                }
            }
        }

        // Slow path: any CIDR entry of this site covering the address. Uses
        // each entry's stored `key` String, so the shared buffer is untouched
        // here and cannot be clobbered mid-iteration. The current time is read
        // once for the whole scan instead of once per entry.
        let addr = normalize_mapped(parsed?);
        let index = self.cidr_index.get(site_id)?;
        let now = Utc::now();
        for entry in index.iter() {
            if let Some(exp) = entry.expires_at {
                if now >= exp {
                    continue;
                }
            }
            if entry.net.contains(&addr) {
                let blocked = self.blocked_ips.get(&entry.key)?;
                return Some(extract(&blocked));
            }
        }
        None
    }

    /// Maintains the CIDR index for a blocked-IP insert: CIDR-shaped entries
    /// are indexed with their pre-parsed net (mapped-v6 collapsed to v4);
    /// single addresses are simply absent from the index.
    pub(super) fn index_insert(
        &self,
        site_id: &str,
        key: &str,
        entry: &BlockedIpEntry,
    ) {
        let Some(net) = parse_entry_net(&entry.ip) else {
            return;
        };
        let mut index = self.cidr_index.entry(site_id.to_string()).or_default();
        if let Some(existing) = index.iter_mut().find(|e| e.key == key) {
            existing.net = net;
            existing.expires_at = entry.expires_at;
        } else {
            index.push(CidrEntry {
                key: key.to_string(),
                net,
                expires_at: entry.expires_at,
            });
        }
    }

    /// Removes one entry (given as its full `"site_id:ip"` key) from the
    /// CIDR index; a no-op for single-address entries.
    fn index_remove_key(&self, key: &str) {
        let Some((site_id, _)) = key.split_once(':') else {
            return;
        };
        if let Some(mut index) = self.cidr_index.get_mut(site_id) {
            index.retain(|e| e.key != key);
        }
    }

    /// Removes a whole site from the CIDR index.
    fn index_remove_site(&self, site_id: &str) {
        self.cidr_index.remove(site_id);
    }

    /// Block an IP for a site, optionally with a duration.
    pub fn block_ip(
        &self,
        site_id: &str,
        ip: &str,
        duration: Option<Duration>,
        reason: &str,
    ) {
        let key = format!("{}:{}", site_id, ip);
        let expires_at = duration.map(|d| {
            Utc::now()
                + chrono::Duration::from_std(d)
                    .unwrap_or(chrono::Duration::hours(1))
        });

        let entry = BlockedIpEntry {
            defense: None,
            ip: ip.to_string(),
            site_id: site_id.to_string(),
            reason: reason.to_string(),
            blocked_at: Utc::now(),
            expires_at,
        };

        // Enforce the capacity ceiling before inserting: sweep expired
        // entries first, then evict the oldest blocks (D3).
        if self.blocked_ips.len() >= MAX_BLOCKED_IP_ENTRIES {
            self.enforce_blocked_capacity();
        }

        self.blocked_ips.insert(key.clone(), entry.clone());
        self.index_insert(site_id, &key, &entry);
        info!(site_id = %site_id, ip = %ip, reason = %reason, "Blocked IP");

        // Persistence is debounced off the hot path (D2): N rapid blocks
        // cost one fsync, not N × O(N).
        self.mark_blocked_dirty();
    }

    /// Record a final WAF block using the latest synced policy. An existing
    /// ban keeps its reason and expiration, including other policy sources.
    pub fn record_waf_block(
        &self,
        site_id: &str,
        ip: &str,
        rule: &str,
    ) -> Option<String> {
        let ip = normalize_mapped(ip.parse().ok()?).to_string();
        let key = format!("{site_id}:{ip}");
        let mut counters = self.waf_auto_ban_counters.lock().ok()?;
        let site = self.get_site_rules_by_id(site_id)?;
        let policy = effective_auto_ban(&site)?;
        if self.blocked_reason(site_id, &ip).is_some()
            || !counters.record(&key, policy, Instant::now())
        {
            return None;
        }

        if self.blocked_ips.len() >= MAX_BLOCKED_IP_ENTRIES {
            self.enforce_blocked_capacity();
        }
        let dashmap::mapref::entry::Entry::Vacant(slot) =
            self.blocked_ips.entry(key)
        else {
            return None;
        };
        let now = Utc::now();
        let expiry =
            now + chrono::Duration::seconds(policy.duration_secs.into());
        let detail = format!(
            "hits={} window_secs={} duration_secs={}",
            policy.threshold, policy.window_secs, policy.duration_secs,
        );
        slot.insert(BlockedIpEntry {
            defense: None,
            ip: ip.clone(),
            site_id: site_id.to_string(),
            reason: format!("waf: {rule} ({detail})"),
            blocked_at: now,
            expires_at: Some(expiry),
        });
        self.mark_blocked_dirty();
        info!(site_id, ip, rule, detail, "WAF automatic IP ban created");
        Some(format!("{detail} unblocks_at={}", expiry.to_rfc3339()))
    }

    pub(super) fn reconcile_auto_ban(
        &self,
        site_id: &str,
        previous: Option<proto::WafAutoBan>,
        current: Option<proto::WafAutoBan>,
    ) {
        if previous == current {
            return;
        }
        // Any policy change invalidates the bans it produced: a ban created
        // under a one-hit/600s policy must not outlive a switch to a higher
        // threshold or a shorter duration. `clear_waf_auto_blocks` also
        // drops the counters, so the next hit starts from the new policy.
        self.clear_waf_auto_blocks(site_id);
    }

    /// Unblock an IP for a site.
    pub fn unblock_ip(&self, site_id: &str, ip: &str) {
        let canonical = ip.parse().ok().map(normalize_mapped);
        if let Some(addr) = canonical {
            self.defense_counters.forget(site_id, addr);
        }
        let key = format!("{}:{}", site_id, ip);
        let mut counters = self.waf_auto_ban_counters.lock().ok();
        if let (Some(counters), Ok(addr)) = (counters.as_mut(), ip.parse()) {
            counters.forget(&format!("{site_id}:{}", normalize_mapped(addr)));
        }
        let mut removed = self.blocked_ips.remove(&key).is_some();
        if let Some(addr) = canonical {
            let canonical_key = format!("{site_id}:{addr}");
            if canonical_key != key {
                removed |= self.blocked_ips.remove(&canonical_key).is_some();
            }
        }
        self.index_remove_key(&key);
        if removed {
            info!(site_id = %site_id, ip = %ip, "Unblocked IP");
            self.mark_blocked_dirty();
        }
    }

    /// Drop every WAF auto-block (`"waf: "` reason) for a site, keeping
    /// rate-limit and control-plane-issued blocks. Returns the number of
    /// entries removed. Used when a site leaves enforcing mode (block →
    /// monitor/off, or observation mode switched on): the stale auto-blocks
    /// would otherwise keep refusing clients for up to the full window even
    /// though the engine no longer produces block verdicts.
    pub fn clear_waf_auto_blocks(&self, site_id: &str) -> usize {
        let mut counters = self.waf_auto_ban_counters.lock().ok();
        if let Some(counters) = counters.as_mut() {
            counters.clear_site(site_id);
        }
        let prefix = format!("{site_id}:");
        let stale: Vec<String> = self
            .blocked_ips
            .iter()
            .filter(|e| {
                e.key().starts_with(&prefix)
                    && !e.value().is_expired()
                    && e.value().reason.starts_with("waf: ")
            })
            .map(|e| e.key().clone())
            .collect();
        let mut removed = 0;
        for key in &stale {
            if self
                .blocked_ips
                .remove_if(key, |_, entry| entry.reason.starts_with("waf: "))
                .is_some()
            {
                self.index_remove_key(key);
                removed += 1;
            }
        }
        if removed > 0 {
            info!(
                site_id = %site_id,
                removed,
                "cleared WAF auto-blocks after leaving enforcing mode"
            );
            self.mark_blocked_dirty();
        }
        removed
    }

    /// Drop every dynamic block for a site, regardless of origin. Used when
    /// the site itself is deleted: its entries would otherwise linger until
    /// their expiry (and be re-loaded from disk on restart).
    pub fn clear_site_blocks(&self, site_id: &str) -> usize {
        self.defense_counters.clear_site(site_id, None);
        let mut counters = self.waf_auto_ban_counters.lock().ok();
        if let Some(counters) = counters.as_mut() {
            counters.clear_site(site_id);
        }
        let prefix = format!("{site_id}:");
        let stale: Vec<String> = self
            .blocked_ips
            .iter()
            .filter(|e| e.key().starts_with(&prefix))
            .map(|e| e.key().clone())
            .collect();
        let removed = stale.len();
        for key in &stale {
            self.blocked_ips.remove(key);
        }
        self.index_remove_site(site_id);
        if removed > 0 {
            debug!(
                site_id = %site_id,
                removed,
                "cleared blocks for removed site"
            );
            self.mark_blocked_dirty();
        }
        removed
    }

    /// Clean up expired IP blocks.
    pub fn cleanup_expired_blocks(&self) {
        let mut expired_keys = Vec::new();
        for entry in self.blocked_ips.iter() {
            if entry.value().is_expired() {
                expired_keys.push(entry.key().clone());
            }
        }
        for key in &expired_keys {
            self.blocked_ips.remove(key);
            self.index_remove_key(key);
        }
        if !expired_keys.is_empty() {
            debug!(count = expired_keys.len(), "Cleaned up expired IP blocks");
            self.mark_blocked_dirty();
        }
    }

    /// Marks the blocked-IP map as changed. The disk write itself is
    /// debounced to a background flush (see [`RuleCache::flush_blocked_ips`]):
    /// a crash may lose the most recent few seconds of blocks, which is
    /// acceptable — blocks are transient defense state, re-propagated by the
    /// control plane on restart.
    pub(super) fn mark_blocked_dirty(&self) {
        self.blocked_dirty.store(true, Ordering::Release);
    }

    /// Persists the blocked-IP map if it changed since the last flush.
    /// Called from a low-frequency background loop, which is what bounds the
    /// fsync rate; rule syncs and shutdown still write through directly.
    pub fn flush_blocked_ips(&self) {
        if !self.blocked_dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        if let Err(e) = self.persist_blocked_ips() {
            // Keep the map marked so the next pass retries instead of
            // silently dropping the pending write.
            self.blocked_dirty.store(true, Ordering::Release);
            warn!(error = %e, "Failed to persist blocked IPs");
        }
    }

    /// Brings `blocked_ips` back under [`MAX_BLOCKED_IP_ENTRIES`]: expired
    /// entries are swept first, then the oldest blocks are evicted down to
    /// the headroom line. Under a rotating-source-IP attack the oldest
    /// blocks are the least valuable (they would have expired anyway).
    fn enforce_blocked_capacity(&self) {
        self.enforce_blocked_capacity_inner(
            MAX_BLOCKED_IP_ENTRIES,
            BLOCKED_CAPACITY_HEADROOM,
        );
    }

    /// Parameterized twin of [`RuleCache::enforce_blocked_capacity`] so tests
    /// can exercise the eviction policy without inserting six-figure entry
    /// counts. `limit` is the hard ceiling, `headroom` the post-eviction size.
    pub(super) fn enforce_blocked_capacity_inner(
        &self,
        limit: usize,
        headroom: usize,
    ) {
        let expired: Vec<String> = self
            .blocked_ips
            .iter()
            .filter(|e| e.value().is_expired())
            .map(|e| e.key().clone())
            .collect();
        for key in &expired {
            self.blocked_ips.remove(key);
            self.index_remove_key(key);
        }

        let target = limit.saturating_sub(headroom).max(1);
        let remaining = self.blocked_ips.len();
        if remaining <= target {
            if !expired.is_empty() {
                debug!(
                    expired = expired.len(),
                    remaining,
                    "swept expired blocks after hitting the blocked-IP capacity ceiling"
                );
            }
            return;
        }

        let mut by_age: Vec<(String, DateTime<Utc>)> = self
            .blocked_ips
            .iter()
            .map(|e| (e.key().clone(), e.value().blocked_at))
            .collect();
        by_age.sort_by_key(|(_, blocked_at)| *blocked_at);
        let evict = remaining - target;
        for (key, _) in by_age.into_iter().take(evict) {
            self.blocked_ips.remove(&key);
            self.index_remove_key(&key);
        }
        warn!(
            expired = expired.len(),
            evicted = evict,
            remaining = target,
            limit,
            "blocked-IP map hit its capacity ceiling; swept expired and \
             evicted the oldest entries"
        );
    }

    /// Snapshot of every block currently in force, for the heartbeat report.
    /// Expired entries are dropped on read so a lapsed block is never
    /// re-propagated to the control plane.
    pub fn blocked_ips_snapshot(&self) -> Vec<BlockedIpEntry> {
        self.blocked_ips
            .iter()
            .filter(|e| !e.value().is_expired())
            .map(|e| e.value().clone())
            .collect()
    }

    /// Page of at most `limit` unexpired blocks in deterministic
    /// `(site_id, ip)` order, plus whether any live block was dropped.
    ///
    /// Unlike [`Self::blocked_ips_snapshot`] (clone-everything then let the
    /// caller sort + truncate), this uses a bounded max-heap of size `limit`
    /// so only entries that can make the cut are ever cloned. The whole map is
    /// never cloned: cost is `O(B log limit)` comparisons with `O(limit)`
    /// retained keys instead of `O(B log B)` and `O(B)` clones.
    pub fn blocked_ips_page(
        &self,
        limit: usize,
    ) -> (Vec<BlockedIpEntry>, bool) {
        self.blocked_ips_after(limit, None)
    }

    /// Rotate past a full page on every heartbeat. Truncated reports are
    /// never authoritative for deletion, including the final short page.
    pub(crate) fn blocked_ips_after(
        &self,
        limit: usize,
        cursor: Option<(&str, &str)>,
    ) -> (Vec<BlockedIpEntry>, bool) {
        use std::collections::BinaryHeap;
        // Max-heap on (site_id, ip): retain the `limit` lexicographically
        // smallest live entries.
        let mut heap: BinaryHeap<(String, String)> = BinaryHeap::new();
        let mut alive = 0usize;
        for e in self.blocked_ips.iter() {
            let v = e.value();
            if v.is_expired() {
                continue;
            }
            alive += 1;
            if cursor.is_some_and(|after| {
                (v.site_id.as_str(), v.ip.as_str()) <= after
            }) {
                continue;
            }
            if heap.len() == limit {
                if let Some(max) = heap.peek() {
                    // Compare without cloning; skip entries that cannot
                    // displace the current maximum.
                    if (v.site_id.as_str(), v.ip.as_str())
                        >= (max.0.as_str(), max.1.as_str())
                    {
                        continue;
                    }
                }
            }
            heap.push((v.site_id.clone(), v.ip.clone()));
            if heap.len() > limit {
                heap.pop();
            }
        }
        let mut keys: Vec<(String, String)> = heap.into_vec();
        keys.sort();
        // Invariant: the map key is always `format!("{}:{}", site_id, ip)`
        // (every writer — `block_ip`, `load_blocked_ips` — builds it the same
        // way), so the rebuilt key resolves. An entry that vanished between
        // selection and read is skipped (concurrent unblock/expiry).
        let entries = keys
            .iter()
            .filter_map(|(site, ip)| {
                let key = format!("{}:{}", site, ip);
                self.blocked_ips.get(&key).map(|e| e.value().clone())
            })
            .collect::<Vec<_>>();
        if cursor.is_some() && (alive <= limit || entries.is_empty()) {
            return self.blocked_ips_after(limit, None);
        }
        (entries, cursor.is_some() || alive > limit)
    }
}
