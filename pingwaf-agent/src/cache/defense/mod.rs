//! A site's enforced HTTP controls share the existing temporary block list
//! and unban flow. Changing one control only clears the blocks it created.

use super::*;
use std::net::IpAddr;

mod counters;
pub(super) use counters::Counters;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseKind {
    Challenge,
    Directory,
}

#[derive(Clone, Copy)]
pub enum DefenseSignal {
    Issued,
    IssueLimited,
    Failed,
    Solved,
    Missing(u64),
}

impl DefenseSignal {
    fn kind(self) -> DefenseKind {
        match self {
            Self::Missing(_) => DefenseKind::Directory,
            _ => DefenseKind::Challenge,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Policy<'a> {
    Challenge(&'a proto::ChallengeAbuse),
    Directory(&'a proto::DirectoryScan),
}

impl Policy<'_> {
    fn limits(&self) -> (u32, u32) {
        match self {
            Self::Challenge(c) => (c.threshold, c.window_secs),
            Self::Directory(c) => (c.threshold, c.window_secs),
        }
    }

    fn duration(&self) -> u32 {
        match self {
            Self::Challenge(c) => c.duration_secs,
            Self::Directory(c) => c.duration_secs,
        }
    }
}

impl SiteRules {
    pub fn http_defense(&self) -> Option<(&HttpDefense, bool)> {
        let waf = self
            .waf_config
            .as_ref()
            .filter(|w| w.enabled && w.mode != WafMode::Off)?;
        Some((
            waf.http_defense.as_ref()?,
            self.observation_mode || waf.mode != WafMode::Block,
        ))
    }

    fn policy(&self, kind: DefenseKind) -> Option<(Policy<'_>, bool)> {
        let (config, observe) = self.http_defense()?;
        let (policy, mode) = match kind {
            DefenseKind::Directory => {
                let d = config.directory.as_ref()?;
                (Policy::Directory(d), &d.mode)
            },
            DefenseKind::Challenge => {
                let c = config.challenge.as_ref()?;
                (Policy::Challenge(c), &c.mode)
            },
        };
        matches!(mode.as_str(), "monitor" | "block")
            .then_some((policy, observe || mode != "block"))
    }
}

/// Contains only policy metadata, never raw failed proofs or response data.
pub struct DefenseHit {
    pub blocked: bool,
    pub seconds: u32,
    pub detail: String,
}

impl RuleCache {
    /// Verification is handled before the normal request pipeline. Refuse
    /// active HTTP-defense bans there too, without changing older sites.
    pub fn has_defense_ban(&self, site_id: &str, ip: &str) -> bool {
        self.blocked_lookup(site_id, ip, |entry| entry.defense.is_some())
            .unwrap_or(false)
    }

    pub(super) fn defense_block_active(&self, entry: &BlockedIpEntry) -> bool {
        let Some(kind) = entry.defense else {
            return true;
        };
        self.get_site_rules_by_id(&entry.site_id)
            .and_then(|site| {
                site.policy(kind).map(|(policy, observe)| {
                    !observe
                        && entry.expires_at.is_some_and(|at| {
                            (at - entry.blocked_at).num_seconds()
                                == i64::from(policy.duration())
                        })
                })
            })
            .unwrap_or(false)
    }

    /// Read the latest policy under the counter lock. A delayed origin
    /// response belonging to a previous configuration never supplies a hit
    /// to a freshly enabled rule.
    pub fn record_defense(
        &self,
        site: &SiteRules,
        client_ip: &str,
        signal: DefenseSignal,
    ) -> Option<DefenseHit> {
        let kind = signal.kind();
        let (policy, observe) = site.policy(kind)?;
        if matches!(signal, DefenseSignal::Issued | DefenseSignal::IssueLimited)
            && matches!(policy,Policy::Challenge(c) if c.unanswered_threshold==0)
        {
            return None;
        }
        let ip: IpAddr = normalize_mapped(client_ip.parse().ok()?);
        let id = &site.site_id;
        let mut shard = self.defense_counters.shard(id, ip);
        let current = self.get_site_rules_by_id(id)?;
        if current.policy(kind) != Some((policy, observe)) {
            return None;
        }
        let reached = shard.update(id, ip, signal, policy, Instant::now())?;
        let seconds = policy.duration();
        let distinct = match policy {
            Policy::Directory(d) => {
                format!(" distinct_paths={}", d.distinct_paths)
            },
            _ => String::new(),
        };
        let mut detail = format!(
            "{} hits={}{} window_secs={} duration_secs={}",
            reached.reason,
            reached.threshold,
            distinct,
            policy.limits().1,
            seconds
        );
        if observe {
            return Some(DefenseHit {
                blocked: false,
                seconds,
                detail,
            });
        }
        let ip = ip.to_string();
        if self.blocked_reason(id, &ip).is_some() {
            return None;
        }
        // Never evict an administrator's rule to admit an automatic ban.
        if self.blocked_ips.len() >= MAX_BLOCKED_IP_ENTRIES {
            detail.push_str(" skipped=block_capacity");
            return Some(DefenseHit {
                blocked: false,
                seconds,
                detail,
            });
        }
        let dashmap::mapref::entry::Entry::Vacant(slot) =
            self.blocked_ips.entry(format!("{id}:{ip}"))
        else {
            return None;
        };
        let now = Utc::now();
        let expiry = now + chrono::Duration::seconds(i64::from(seconds));
        slot.insert(BlockedIpEntry {
            defense: Some(kind),
            site_id: id.to_string(),
            ip,
            reason: format!("http: {detail}"),
            blocked_at: now,
            expires_at: Some(expiry),
        });
        self.mark_blocked_dirty();
        detail.push_str(&format!(
            " auto_ban_created=true unblocks_at={}",
            expiry.to_rfc3339()
        ));
        Some(DefenseHit {
            blocked: true,
            seconds,
            detail,
        })
    }

    pub(super) fn reconcile_defense(
        &self,
        site_id: &str,
        previous: Option<&SiteRules>,
    ) {
        let site = self.get_site_rules_by_id(site_id);
        for kind in [DefenseKind::Challenge, DefenseKind::Directory] {
            if previous.and_then(|s| s.policy(kind))
                == site.as_deref().and_then(|s| s.policy(kind))
            {
                continue;
            }
            self.defense_counters.clear_site(site_id, Some(kind));
            let mut removed = false;
            self.blocked_ips.retain(|_, entry| {
                let matches =
                    entry.defense == Some(kind) && entry.site_id == site_id;
                removed |= matches;
                !matches
            });
            if removed {
                self.mark_blocked_dirty();
            }
        }
    }
}

#[cfg(test)]
mod tests;
