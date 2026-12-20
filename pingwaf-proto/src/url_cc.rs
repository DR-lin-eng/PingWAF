//! Compatibility and shared bounds for per-URL admission policies.
use super::{
    UrlCcBurst, UrlCcErrors, UrlCcPolicy, UrlCcRule, UrlCcWaitingRoom,
};

impl UrlCcErrors {
    pub fn valid(&self) -> bool {
        (1..=16).contains(&self.status_codes.len())
            && self.status_codes.iter().enumerate().all(|(i, code)| {
                (400..=499).contains(code)
                    && !self.status_codes[..i].contains(code)
            })
            && (!self.include_basic_auth || self.status_codes.contains(&401))
            && (1..=100_000).contains(&self.threshold)
            && (1..=600).contains(&self.window_secs)
            && (1..=3600).contains(&self.cooldown_secs)
    }
}

impl UrlCcBurst {
    pub fn valid(&self) -> bool {
        (1..=100_000).contains(&self.requests)
            && (1..=60).contains(&self.window_secs)
            && self.cooldown_secs <= 3600
    }
}

impl UrlCcWaitingRoom {
    pub fn valid(&self) -> bool {
        (1..=4096).contains(&self.active_ips)
            && (5..=3600).contains(&self.idle_secs)
            && (1..=8192).contains(&self.queue_size)
    }
}

impl UrlCcRule {
    pub fn has_base_limits(&self) -> bool {
        self.ip_rpm | self.max_rps | self.max_inflight | self.min_rps != 0
    }

    pub fn has_admission(&self) -> bool {
        self.ip_burst.is_some()
            || self.waiting_room.is_some()
            || self.error_limit.is_some()
    }
}

impl UrlCcPolicy {
    /// Older edges select a single matching rule, even when all four
    /// original limits are zero. Disable such rows in the fallback so
    /// they cannot shadow a broader prefix rule on a mixed fleet.
    /// Keep indices stable for URL status and history bootstrap.
    pub fn for_transport(mut self) -> Self {
        if self.admission_rules.is_empty()
            && self.rules.iter().any(UrlCcRule::has_admission)
        {
            self.admission_rules = self.rules.clone();
            for rule in &mut self.rules {
                rule.ip_burst = None;
                rule.error_limit = None;
                rule.waiting_room = None;
                rule.enabled &= rule.has_base_limits();
            }
        }
        self
    }

    pub fn effective_rules(&self) -> &[UrlCcRule] {
        if self.admission_rules.is_empty() {
            &self.rules
        } else {
            &self.admission_rules
        }
    }
}
