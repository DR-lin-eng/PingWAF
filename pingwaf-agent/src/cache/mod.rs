//! Rule cache ownership and lookups. Keep the public cache type paths stable.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arc_swap::ArcSwap;
use chrono::{DateTime, TimeZone, Utc};
use dashmap::DashMap;
use pingap_cache::quota;
use pingap_core::{normalize_host, ForwardedHeadersMode};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use pingwaf_proto::control_plane as proto;

pub mod adaptive;
pub mod assets;
mod auto_ban;
mod defense;
pub use defense::{DefenseHit, DefenseKind, DefenseSignal};
pub use proto::{HttpDefense, HttpHeaderRule};
mod persist;
pub mod random_path;
pub mod url_cc;

mod blocks;
mod conversion;
mod routing;
mod security;
mod sites;
mod snapshot;
mod status;
mod sync;
#[cfg(test)]
mod tests;

use auto_ban::AutoBanCounters;
pub use routing::*;
pub use security::*;
pub use sites::*;

use persist::{
    check_format_version, content_crc32, content_matches, write_atomic,
    CacheHealth, LoadSource, CACHE_FORMAT_VERSION,
};

/// Caps a status detail shipped in the heartbeat, so one long error cannot
/// bloat every frame and every control-plane log line.
fn bounded_reason(reason: String) -> String {
    const MAX_CHARS: usize = 300;
    if reason.chars().count() <= MAX_CHARS {
        reason
    } else {
        let cut: String = reason.chars().take(MAX_CHARS).collect();
        format!("{cut}…")
    }
}

/// Creates the rule-cache directory owner-only (`0700`) on Unix.
///
/// The snapshot under it carries site TLS private keys, OIDC client secrets,
/// ACME DNS credentials and basic-auth passwords, so the directory must not be
/// listable or traversable by another local user. `DirBuilder::mode` only
/// applies to directories it creates, so an existing cache directory (created
/// by an older build with the process default, typically `0755`) is tightened
/// explicitly. Permission failures only warn: an unusual filesystem must not
/// stop the agent from running with a cache.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if let Err(err) = std::fs::set_permissions(
            dir,
            std::fs::Permissions::from_mode(0o700),
        ) {
            warn!(
                dir = %dir.display(),
                error = %err,
                "could not restrict cache directory permissions to 0700"
            );
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Folds the per-site policy registry of one bundle into a domain-keyed map,
/// covering primary and alternate domains alike. Keys are normalised
/// (lowercase) to match what `pingap_core::get_host` produces on the lookup
/// side, so a `EXAMPLE.com` entry in the control plane still resolves.
fn failover_registry_from(
    policies: &[proto::SitePolicy],
) -> HashMap<String, FailoverMode> {
    let mut registry = HashMap::with_capacity(policies.len());
    for policy in policies {
        let mode = FailoverMode::from(policy.mode);
        registry.insert(normalize_host(&policy.domain), mode);
        for alt in &policy.alternate_domains {
            registry.insert(normalize_host(alt), mode);
        }
    }
    registry
}

/// Exact lookup with wildcard fallback, mirroring the routing layer's
/// `HostSelector::Suffix` semantics: `*.example.com` covers strict
/// subdomains only, never the apex itself. `www.a.example.com` tries the
/// exact key first, then `*.a.example.com`, `*.example.com`, … — most
/// specific wildcard wins, so a wildcard site never shadows an exact one
/// and a longer wildcard beats a shorter one.
///
/// Exact hits cost a single lookup and no allocation; the wildcard walk
/// only runs on a miss and reuses one buffer.
fn lookup_with_wildcard<'a, K, V>(
    map: &'a HashMap<K, V>,
    domain: &str,
) -> Option<&'a V>
where
    K: std::borrow::Borrow<str> + std::hash::Hash + Eq,
{
    if let Some(value) = map.get(domain) {
        return Some(value);
    }
    let mut buf = String::with_capacity(domain.len() + 2);
    let mut rest = domain;
    while let Some((_, suffix)) = rest.split_once('.') {
        if suffix.is_empty() {
            break;
        }
        buf.clear();
        buf.push_str("*.");
        buf.push_str(suffix);
        if let Some(value) = map.get(&buf) {
            return Some(value);
        }
        rest = suffix;
    }
    None
}

/// Only an enforcing site with automatic bans enabled can accumulate hits.
fn effective_auto_ban(site: &SiteRules) -> Option<proto::WafAutoBan> {
    let waf = site.waf_config.as_ref()?;
    if site.observation_mode || !waf.enabled || waf.mode != WafMode::Block {
        return None;
    }
    let policy = waf.auto_ban.unwrap_or(proto::WafAutoBan::LEGACY);
    (policy.enabled && policy.is_valid()).then_some(policy)
}

// ─────────────────────────────────────────────────────────────
// Blocked IP tracking (with TTL)
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedIpEntry {
    /// Machine-readable ownership. A manual reason can look like a rule name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defense: Option<DefenseKind>,
    pub ip: String,
    pub site_id: String,
    pub reason: String,
    /// When the block was recorded; drives the control plane's list order.
    /// Files written before this field existed load with the epoch default.
    #[serde(default = "default_blocked_at")]
    pub blocked_at: DateTime<Utc>,
    /// None = permanent block
    pub expires_at: Option<DateTime<Utc>>,
}

fn default_blocked_at() -> DateTime<Utc> {
    DateTime::from_timestamp(0, 0).expect("epoch is a valid timestamp")
}

impl BlockedIpEntry {
    pub fn is_expired(&self) -> bool {
        match self.expires_at {
            Some(exp) => Utc::now() >= exp,
            None => false,
        }
    }
}

/// One CIDR block entry in the per-site secondary index: the net is parsed
/// once at insert time so the lookup slow path never re-parses strings, and
/// `expires_at` is mirrored so expired entries can be skipped — and evicted
/// — without touching the main map.
#[derive(Debug, Clone)]
struct CidrEntry {
    /// The full `"site_id:ip"` key into `blocked_ips`.
    key: String,
    net: ipnet::IpNet,
    expires_at: Option<DateTime<Utc>>,
}

/// Collapses an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to its IPv4
/// form so client addresses and stored CIDR entries are always compared in
/// one family, matching the control plane's normalised storage.
fn normalize_mapped(addr: std::net::IpAddr) -> std::net::IpAddr {
    match addr {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(addr),
        v4 => v4,
    }
}

/// Parses a stored block entry into its covering net, collapsing
/// IPv4-mapped IPv6 CIDRs (written before the control plane normalised
/// them) into the equivalent IPv4 net.
fn parse_entry_net(ip: &str) -> Option<ipnet::IpNet> {
    let net = ip.parse::<ipnet::IpNet>().ok()?;
    match net {
        ipnet::IpNet::V6(v6) => match v6.addr().to_ipv4_mapped() {
            // A mapped prefix shorter than 96 also covers non-mapped
            // addresses; it cannot be collapsed, and `prefix_len - 96`
            // would underflow. Keep the IPv6 net.
            Some(v4) if v6.prefix_len() >= 96 => ipnet::IpNet::new(
                std::net::IpAddr::V4(v4),
                v6.prefix_len() - 96,
            )
            .ok(),
            // A real IPv6 range: keep it as-is.
            _ => Some(net),
        },
        v4 => Some(v4),
    }
}

// ─────────────────────────────────────────────────────────────
// Disk persistence metadata
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheMetadata {
    config_hash: String,
    updated_at: DateTime<Utc>,
    agent_id: String,
    version: u32,
    /// CRC32 of the exact `sites.json` bytes this metadata stamps. Absent in
    /// snapshots written before integrity checking existed; `None` means the
    /// load skips the CRC check but records why.
    #[serde(default)]
    sites_crc32: Option<u32>,
    /// Byte length of the stamped `sites.json` payload.
    #[serde(default)]
    sites_len: Option<u64>,
}

/// Unix milliseconds, used only for the persist debounce (monotonicity is
/// not required: a backwards clock step just allows an extra write).
fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

// ─────────────────────────────────────────────────────────────
// RuleCache — the main public interface
// ─────────────────────────────────────────────────────────────

/// Minimum spacing between two synchronous rule-snapshot writes caused by
/// control-plane updates. A full sync pushes one bundle per site; rewriting
/// (and fsyncing) the whole snapshot per bundle is O(S²) bytes for S sites.
/// The first update after this window still writes synchronously, so a single
/// change is durable immediately; a burst marks the cache dirty and the
/// background flush loop (ticking every 5s, see `BLOCK_FLUSH_INTERVAL_SECS`
/// in the gRPC client) writes the pending state once.
const RULE_FLUSH_DEBOUNCE_MS: u64 = 1000;

/// Upper bound on dynamically blocked addresses and ranges (single IPs and
/// CIDR nets share the `blocked_ips` map). An attacker rotating unique source
/// IPs must not be able to grow this map — and the heartbeat snapshot that
/// clones all of it — without limit inside a memory-capped edge container.
const MAX_BLOCKED_IP_ENTRIES: usize = 100_000;

/// Headroom left below [`MAX_BLOCKED_IP_ENTRIES`] when eviction runs, so one
/// pass buys room for thousands of new blocks instead of firing per insert.
const BLOCKED_CAPACITY_HEADROOM: usize = 10_000;

/// Thread-safe local rule cache with disk persistence.
///
/// Uses `ArcSwap` for lock-free reads on the hot path and a separate
/// `DashMap` for dynamically-blocked IPs (which change more frequently
/// than rule bundles).
pub struct RuleCache {
    /// In-memory rule storage (fast, lock-free reads via ArcSwap)
    inner: ArcSwap<CachedRules>,
    adaptive: DashMap<String, Arc<adaptive::Meter>>,
    url_cc: DashMap<String, Arc<url_cc::Policies>>,
    random_paths: DashMap<String, Arc<random_path::Guard>>,
    pub assets: assets::Assets,
    hello: DashMap<String, Arc<arc_swap::ArcSwapOption<[u8; 32]>>>,
    /// Dynamically blocked IPs: key = "site_id:ip"
    blocked_ips: DashMap<String, BlockedIpEntry>,
    waf_auto_ban_counters: Mutex<AutoBanCounters>,
    defense_counters: defense::Counters,
    /// Secondary index over the CIDR entries of `blocked_ips`, keyed by site
    /// id, with the nets pre-parsed. The lookup slow path walks only this —
    /// per-site and parse-free — instead of scanning the whole map.
    cidr_index: DashMap<String, Vec<CidrEntry>>,
    /// Disk persistence directory
    cache_dir: PathBuf,
    /// Agent ID for metadata
    agent_id: String,
    /// Domains this agent currently holds a ceiling for.
    ///
    /// The ledger is shared with the `cache` plugins built from the static
    /// config, which set their own `disk_quota_mb`. Sweeping only what is
    /// recorded here is what keeps a bundle naming no site at all - the first
    /// one, before the control plane has answered - from wiping those.
    quota_domains: Mutex<HashSet<String>>,
    /// Unix seconds of the last successful full-config application; 0 = never.
    last_config_sync_at: AtomicI64,
    /// Unix seconds of the last successful single-site rule bundle
    /// application; 0 = never.
    last_policy_sync_at: AtomicI64,
    /// Serializes every persist path. Rule syncs, blocked-IP flushes and the
    /// shutdown hook can all fire concurrently; interleaved writes would
    /// stamp a sites.json whose CRC no longer matches metadata.json.
    persist_lock: Mutex<()>,
    /// Set whenever `blocked_ips` mutates. Block/unblock are request hot-path
    /// operations and each persist is a full serialize + fsync, so the write
    /// is debounced: mutation only sets this flag, a low-frequency background
    /// task flushes it to disk (see `flush_blocked_ips`), and shutdown
    /// persists through `persist_to_disk` as before.
    blocked_dirty: AtomicBool,
    /// Set when a control-plane update has been applied but its snapshot
    /// write was skipped by the debounce; the background flush loop (and
    /// shutdown) writes it once.
    rules_dirty: AtomicBool,
    /// Unix milliseconds of the last rule-snapshot write (0 = never).
    last_rules_persist_ms: AtomicU64,
    /// Outcome of the latest disk load / persist cycle, reported by the
    /// heartbeat so a silently degraded cache is visible to the operator.
    health: CacheHealth,
    /// Why the data plane's last reload of this cache did not apply in full;
    /// `None` when it did. Written by the hot-reload watcher, read by the
    /// heartbeat: `config_hash` alone only says what was received.
    config_apply_error: Mutex<Option<String>>,
}

impl RuleCache {
    /// Create a new rule cache, loading from disk if a previous cache exists.
    pub fn new(
        cache_dir: PathBuf,
        agent_id: String,
    ) -> anyhow::Result<Arc<Self>> {
        let cache = Arc::new(Self {
            inner: ArcSwap::new(Arc::new(CachedRules::default())),
            adaptive: DashMap::new(),
            url_cc: DashMap::new(),
            random_paths: DashMap::new(),
            assets: assets::Assets::default(),
            hello: DashMap::new(),
            blocked_ips: DashMap::new(),
            waf_auto_ban_counters: Mutex::new(AutoBanCounters::default()),
            defense_counters: defense::Counters::default(),
            cidr_index: DashMap::new(),
            cache_dir: cache_dir.clone(),
            agent_id,
            quota_domains: Mutex::new(HashSet::new()),
            last_config_sync_at: AtomicI64::new(0),
            last_policy_sync_at: AtomicI64::new(0),
            persist_lock: Mutex::new(()),
            health: CacheHealth::new(),
            config_apply_error: Mutex::new(None),
            blocked_dirty: AtomicBool::new(false),
            rules_dirty: AtomicBool::new(false),
            last_rules_persist_ms: AtomicU64::new(0),
        });

        // Ensure the cache directory exists and is private to the agent's
        // user: the snapshot it holds contains site TLS private keys.
        if let Err(e) = create_private_dir(&cache_dir) {
            warn!(error = %e, "Failed to create cache directory, running without persistence");
        } else if let Err(e) = cache.load_from_disk() {
            // load_from_disk already logged the specific failure at the
            // right level and recorded the health outcome; this is just the
            // "keep going" note.
            debug!(error = %e, "Continuing without a disk-loaded rule cache");
        }

        // Quotas persisted with the rules take effect before the first push
        // from the control plane arrives.
        cache.load_baselines();
        cache.refresh_random_paths();
        cache.load_assets();
        cache.apply_cache_quotas();

        Ok(cache)
    }

    /// Directory where the agent persists its state (rules, blocked IPs,
    /// and the ACME account/certificate store used by the data plane).
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Look up site rules by domain name.
    ///
    /// Hot path: only the `Arc` is cloned, the rules themselves are shared
    /// with the cache.
    ///
    /// An exact-miss falls back to wildcard sites: `www.a.example.com`
    /// tries `*.a.example.com`, then `*.example.com`, and so on — the same
    /// semantics `pingap_location`'s `HostSelector::Suffix` uses for
    /// routing, so a wildcard site routed to a location no longer loses
    /// its WAF rules, cache policy, challenge and error pages.
    pub fn get_site_rules(&self, domain: &str) -> Option<Arc<SiteRules>> {
        let rules = self.inner.load();
        let site_id = lookup_with_wildcard(&rules.domain_index, domain)?;
        // The index values are `Arc<str>` site ids; the sites map keys are
        // `String`s, so borrow the id as a `str` for the lookup.
        rules.sites.get(site_id.as_ref()).cloned()
    }

    /// The site's disconnected policy for `domain`, when the control plane
    /// has one registered (primary or alternate domain match, including a
    /// wildcard match with the same fallback as [`Self::get_site_rules`]).
    pub fn failover_for_domain(&self, domain: &str) -> Option<FailoverMode> {
        let rules = self.inner.load();
        lookup_with_wildcard(&rules.failover_registry, domain).copied()
    }

    /// The control-plane-wide fail-open default, when it has ever been
    /// synced. `None` means the agent must fall back to its local setting.
    pub fn global_fail_open(&self) -> Option<bool> {
        self.inner.load().global_fail_open
    }

    /// Deployment-wide static-asset access-log filtering; `None` when the
    /// control plane never sent it (nothing is then skipped).
    pub fn log_settings(&self) -> Option<Arc<LogSettings>> {
        self.inner.load().log_settings.clone()
    }

    /// Look up site rules by site ID.
    pub fn get_site_rules_by_id(
        &self,
        site_id: &str,
    ) -> Option<Arc<SiteRules>> {
        let rules = self.inner.load();
        rules.sites.get(site_id).cloned()
    }

    /// Get all cached site rules (snapshot).
    pub fn all_sites(&self) -> Arc<CachedRules> {
        self.inner.load_full()
    }

    /// Current deployment-wide Server header policy; `None` means the
    /// built-in `pingwaf` stamp. Read per response by the data plane, so a
    /// bundle update applies without a restart.
    pub fn server_header(&self) -> Option<ServerHeaderPolicy> {
        self.inner.load().server_header.clone()
    }

    /// Get current config hash for delta sync. Cheap: clones the `Arc`, not
    /// the string.
    pub fn config_hash(&self) -> Arc<str> {
        self.inner.load().config_hash.clone()
    }

    /// When a full site config was last applied successfully, for the
    /// heartbeat's sync report.
    pub fn config_synced_at(&self) -> Option<DateTime<Utc>> {
        self.sync_marker(&self.last_config_sync_at)
    }

    /// When a single-site rule bundle was last applied successfully.
    pub fn policy_synced_at(&self) -> Option<DateTime<Utc>> {
        self.sync_marker(&self.last_policy_sync_at)
    }

    fn sync_marker(&self, cell: &AtomicI64) -> Option<DateTime<Utc>> {
        let secs = cell.load(Ordering::Relaxed);
        if secs <= 0 {
            None
        } else {
            Utc.timestamp_opt(secs, 0).single()
        }
    }
}
