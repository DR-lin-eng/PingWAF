/// Upper bound for one gRPC message on the control-plane channel.
///
/// A full `SiteConfig` carries every site's rules; a deployment with a large
/// global IP group (hundreds of thousands of CIDRs) used to exceed tonic's
/// 4 MiB default and the agent could never sync. Both the server and the
/// agent client must raise their limits to this value.
pub const MAX_GRPC_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Generated gRPC code for PingWAF control plane protocol
#[allow(clippy::all)]
#[allow(warnings)]
pub mod control_plane {
    tonic::include_proto!("pingwaf");
}

// Re-export commonly used types at crate root for convenience
pub use control_plane::*;

impl WafAutoBan {
    pub const RECOMMENDED: Self = Self {
        enabled: false,
        window_secs: 60,
        threshold: 5,
        duration_secs: 300,
    };

    pub const LEGACY: Self = Self {
        enabled: true,
        window_secs: 60,
        threshold: 1,
        duration_secs: 600,
    };

    pub fn is_valid(&self) -> bool {
        (1..=600).contains(&self.window_secs)
            && (1..=100).contains(&self.threshold)
            && (1..=86400).contains(&self.duration_secs)
    }

    pub fn is_legacy_behavior(&self) -> bool {
        self.enabled && self.threshold == 1 && self.duration_secs == 600
    }
}

/// Stable audit names for the compact flags in AdaptiveCcStatus. Keep
/// unknown bits forward-compatible when the edge is newer than the console.
pub mod cc_signal {
    pub const SURGE: u32 = 1;
    pub const REPEATS: u32 = 1 << 1;
    pub const DISTRIBUTED: u32 = 1 << 2;
    pub const QUERY_CHURN: u32 = 1 << 3;
    pub const PATH_SCAN: u32 = 1 << 4;
    pub const AUTH_REJECTS: u32 = 1 << 5;
    pub const SLOW: u32 = 1 << 6;
    pub const ERRORS: u32 = 1 << 7;
    pub const QUEUED: u32 = 1 << 8;
    pub const UPSTREAM_LIMIT: u32 = 1 << 9;
    pub const SLOW_TAIL: u32 = 1 << 10;

    pub fn labels(bits: u32) -> Vec<&'static str> {
        [
            (SURGE, "surge"),
            (REPEATS, "repeats"),
            (DISTRIBUTED, "distributed"),
            (QUERY_CHURN, "query_churn"),
            (PATH_SCAN, "path_scan"),
            (AUTH_REJECTS, "auth_rejects"),
            (SLOW, "slow"),
            (ERRORS, "errors"),
            (QUEUED, "queued"),
            (UPSTREAM_LIMIT, "upstream_limit"),
            (SLOW_TAIL, "slow_tail"),
        ]
        .into_iter()
        .filter_map(|(flag, name)| (bits & flag != 0).then_some(name))
        .collect()
    }
}

pub const MAX_URL_CC_RULES: usize = 32;

impl UrlCcRule {
    /// Same ordering for the edge and the historical baseline query.
    pub fn precedence(&self) -> (usize, bool, bool) {
        (
            self.path.len(),
            self.match_type == "exact",
            self.method != "*",
        )
    }
}

mod http_defense;
pub mod random_path;
mod url_cc;
