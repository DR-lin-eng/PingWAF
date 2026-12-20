//! Shared configuration limits and the vocabulary reported by edge nodes.

use super::{RandomPathConfig, RandomPathPolicy};

pub const SURGE: u32 = 1;
pub const DISTRIBUTED: u32 = 1 << 1;
pub const RANDOM: u32 = 1 << 2;
pub const MISS: u32 = 1 << 3;
pub const SLOW: u32 = 1 << 4;
pub const ERRORS: u32 = 1 << 5;
pub const BACKLOG: u32 = 1 << 6;
pub const MISSING: u32 = 1 << 7;
pub const DIVERSE: u32 = 1 << 8;
pub const NOVEL: u32 = 1 << 9;

pub fn labels(bits: u32) -> Vec<&'static str> {
    [
        (SURGE, "surge"),
        (DISTRIBUTED, "distributed"),
        (RANDOM, "random"),
        (MISS, "miss"),
        (SLOW, "slow"),
        (ERRORS, "errors"),
        (BACKLOG, "backlog"),
        (MISSING, "missing"),
        (DIVERSE, "diverse"),
        (NOVEL, "novel"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (bits & bit != 0).then_some(name))
    .collect()
}

impl RandomPathConfig {
    pub fn disabled() -> Self {
        Self {
            mode: "off".into(),
            min_rps: 30,
            new_percent: 70,
            min_sources: 12,
            max_rps: 30,
            max_inflight: 16,
            latency_ms: 800,
            challenge_browsers: true,
            normal_paths: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !matches!(self.mode.as_str(), "off" | "monitor" | "block") {
            return Err("random_path_cc.mode must be off, monitor or block");
        }
        if !(1..=1_000_000).contains(&self.min_rps)
            || !(30..=100).contains(&self.new_percent)
            || !(2..=64).contains(&self.min_sources)
            || !(1..=1_000_000).contains(&self.max_rps)
            || !(1..=100_000).contains(&self.max_inflight)
            || !(20..=60_000).contains(&self.latency_ms)
        {
            return Err("random_path_cc requires min_rps and max_rps 1–1000000, new_percent 30–100, min_sources 2–64, max_inflight 1–100000, latency_ms 20–60000");
        }
        if self.normal_paths.len() > 32
            || self.normal_paths.iter().enumerate().any(|(i, p)| {
                self.normal_paths[..i].contains(p) || !valid_path(p)
            })
        {
            return Err("normal_paths accepts up to 32 unique absolute paths with at most 256 bytes each. Use exact paths, /prefix/*, {id}, {uuid} or {hash}");
        }
        Ok(())
    }
}

impl RandomPathPolicy {
    pub fn valid(&self) -> bool {
        self.revision > 0
            && self.config.as_ref().is_some_and(|c| c.validate().is_ok())
    }
}

/// Only typed, whole-segment captures are allowed. A hash can also occur
/// between fixed pieces of the last file name, e.g. /assets/app.{hash}.js.
fn valid_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    if !path.starts_with('/')
        || path.len() > 256
        || path.ends_with('/')
        || path.contains(['?', '#', '\\', '%'])
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if let Some(prefix) = path.strip_suffix("/*") {
        return !prefix.is_empty()
            && !prefix.contains(['*', '{', '}'])
            && prefix[1..].split('/').all(valid_segment);
    }
    if path.contains('*') {
        return false;
    }
    let mut parts = path[1..].split('/').peekable();
    while let Some(part) = parts.next() {
        if !valid_segment(part) {
            return false;
        }
        if matches!(part, "{id}" | "{uuid}" | "{hash}") {
            continue;
        }
        if let Some((left, right)) = part.split_once("{hash}") {
            if parts.peek().is_some()
                || left.contains(['{', '}'])
                || right.contains(['{', '}'])
            {
                return false;
            }
        } else if part.contains(['{', '}']) {
            return false;
        }
    }
    true
}

fn valid_segment(value: &str) -> bool {
    !matches!(value, "" | "." | "..") && !value.contains("..;")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_route_templates_and_finite_limits() {
        let mut c = RandomPathConfig::disabled();
        assert!(c.validate().is_ok());
        for route in [
            "/",
            "/article/{id}",
            "/user/{uuid}/avatar",
            "/assets/app.{hash}.js",
            "/assets/*",
        ] {
            assert!(valid_path(route), "{}", route);
        }
        for route in [
            "",
            "/*",
            "/a*",
            "//",
            "/a/../b",
            "/public//css",
            "/a/%2e",
            "/a/",
            "/a?b",
            "/user/{id}x",
            "/{free}",
            "/{id}/*",
            "/a/{hash}{hash}.js",
            "/a/*/b",
            "/a#b",
        ] {
            assert!(!valid_path(route), "{}", route);
        }
        c.normal_paths = vec!["/x".into(), "/x".into()];
        assert!(c.validate().is_err());
        c.normal_paths.clear();
        c.min_sources = 65;
        assert!(c.validate().is_err());
        c.min_sources = 2;
        c.max_rps = 0;
        assert!(c.validate().is_err());
    }
}
