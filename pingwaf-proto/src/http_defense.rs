//! Shared limits for the control plane, restored backups and edge snapshots.
//! Invalid or empty lists must never be interpreted as a deny-all policy.

use super::{HttpDefense, HttpHeaderRule};

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b"!#$%&'*+-.^_|~".contains(&b)
                || b == b'`'
        })
}

fn mode(value: &str) -> Result<(), &'static str> {
    if matches!(value, "off" | "monitor" | "block") {
        Ok(())
    } else {
        Err("mode must be off, monitor or block")
    }
}

fn valid_list(
    items: &[String],
    limit: usize,
    check: impl Fn(&str) -> bool,
) -> bool {
    items.len() <= limit
        && items.iter().enumerate().all(|(i, s)| {
            check(s)
                && !items[..i].iter().any(|old| old.eq_ignore_ascii_case(s))
        })
}

fn media_type(s: &str) -> bool {
    s.len() <= 127
        && !s.contains('*')
        && s.split_once('/').is_some_and(|(a, b)| token(a) && token(b))
}

impl HttpHeaderRule {
    fn valid(&self) -> bool {
        if !token(&self.name) || self.name.len() > 96 {
            return false;
        }
        match self.operator.as_str() {
            "present" | "missing" => self.value.is_empty(),
            "equals" | "prefix" | "contains" => {
                // A comparison value is stored, exported and shown to site
                // operators. Never make credentials part of the policy.
                !matches!(
                    self.name.to_ascii_lowercase().as_str(),
                    "authorization"
                        | "proxy-authorization"
                        | "cookie"
                        | "x-api-key"
                        | "api-key"
                        | "x-auth-token"
                        | "x-access-token"
                ) && !self.value.trim().is_empty()
                    && self.value.len() <= 256
                    && self.value.bytes().all(|b| (0x20..=0x7e).contains(&b))
            },
            _ => false,
        }
    }
}

impl HttpDefense {
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(r) = &self.requests {
            mode(&r.mode)?;
            if !matches!(r.method_policy.as_str(), "deny" | "allow")
                || !valid_list(&r.methods, 32, |s| {
                    s.len() <= 32
                        && token(s)
                        && !s.contains('*')
                        && !s.bytes().any(|b| b.is_ascii_lowercase())
                })
                || (r.mode != "off"
                    && r.methods.is_empty()
                    && (r.method_policy == "allow"
                        || r.content_types.is_empty()))
            {
                return Err("requests requires allow or deny and up to 32 unique uppercase HTTP methods; an allow list cannot be empty");
            }
            if !valid_list(&r.content_types, 24, media_type) {
                return Err("content_types accepts up to 24 distinct type/subtype values without parameters or wildcards");
            }
        }
        if let Some(h) = &self.headers {
            mode(&h.mode)?;
            if h.rules.len() > 32
                || (h.mode != "off" && h.rules.is_empty())
                || h.rules.iter().any(|r| !r.valid())
            {
                return Err("headers accepts up to 32 rules with a valid header name. Use present/missing without a value for credentials, or equals/contains/prefix with 1–256 printable ASCII bytes for other headers");
            }
        }
        if let Some(c) = &self.challenge {
            mode(&c.mode)?;
            if !(1..=100).contains(&c.threshold)
                || !(1..=600).contains(&c.window_secs)
                || !(1..=86400).contains(&c.duration_secs)
                || (c.unanswered_threshold != 0
                    && (!(3..=200).contains(&c.unanswered_threshold)
                        || c.window_secs < 15))
            {
                return Err("challenge requires threshold 1–100, window_secs 1–600, duration_secs 1–86400; unanswered_threshold may be 0 or 3–200 in a window of at least 15s");
            }
        }
        if let Some(d) = &self.directory {
            mode(&d.mode)?;
            if !(2..=256).contains(&d.threshold)
                || !(2..=d.threshold).contains(&d.distinct_paths)
                || !(1..=600).contains(&d.window_secs)
                || !(1..=86400).contains(&d.duration_secs)
                || !valid_list(&d.exclude_prefixes, 32, |s| {
                    s.starts_with('/')
                        && s.len() <= 256
                        && !s.ends_with('/')
                        && !s.contains(['?', '#', '\\', '*', '%'])
                        && !s
                            .chars()
                            .any(|c| c.is_control() || c.is_whitespace())
                        && !s[1..]
                            .split('/')
                            .any(|part| matches!(part, "" | "." | ".."))
                })
            {
                return Err("directory requires 2–256 hits, 2..threshold distinct paths, a 1–600s window, a 1–86400s ban and at most 32 canonical path prefixes without a trailing slash");
            }
        }
        if let Some(e) = &self.errors {
            mode(&e.mode)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ChallengeAbuse, DirectoryScan, HttpHeaderFilter, HttpRequestFilter,
    };

    #[test]
    fn absent_controls_and_invalid_allow_lists() {
        let mut d = HttpDefense::default();
        assert!(d.validate().is_ok());
        d.requests = Some(HttpRequestFilter {
            mode: "block".into(),
            method_policy: "allow".into(),
            methods: vec![],
            content_types: vec!["application/json".into()],
        });
        assert!(d.validate().is_err());
        d.requests.as_mut().unwrap().methods.push("PROPFIND".into());
        assert!(d.validate().is_ok());
        for bad in
            ["application/json; charset=utf-8", "*/json", "json", "a/b/c"]
        {
            d.requests.as_mut().unwrap().content_types = vec![bad.into()];
            assert!(d.validate().is_err());
        }
    }

    #[test]
    fn request_header_policies_are_bounded_and_do_not_store_credentials() {
        for (name, op, value, expected) in [
            ("Authorization", "present", "", true),
            ("Cookie", "equals", "id", false),
            ("X-API-KEY", "contains", "abc", false),
            ("User-Agent", "prefix", "Scanner", true),
            ("Bad Header", "missing", "", false),
            ("x-id", "contains", "", false),
            ("x-id", "equals", "hello\r\n", false),
            ("x-id", "present", "oops", false),
        ] {
            let d = HttpDefense {
                headers: Some(HttpHeaderFilter {
                    mode: "monitor".into(),
                    rules: vec![HttpHeaderRule {
                        name: name.into(),
                        operator: op.into(),
                        value: value.into(),
                    }],
                }),
                ..Default::default()
            };
            assert_eq!(d.validate().is_ok(), expected);
        }
    }

    #[test]
    fn directory_and_challenge_settings_have_strict_bounds() {
        let mut d = HttpDefense {
            directory: Some(DirectoryScan {
                mode: "monitor".into(),
                threshold: 20,
                distinct_paths: 10,
                window_secs: 60,
                duration_secs: 300,
                ignore_static: true,
                exclude_prefixes: vec!["/assets".into()],
            }),
            challenge: Some(ChallengeAbuse {
                mode: "block".into(),
                threshold: 5,
                window_secs: 60,
                duration_secs: 300,
                unanswered_threshold: 20,
            }),
            ..Default::default()
        };
        assert!(d.validate().is_ok());
        d.challenge.as_mut().unwrap().window_secs = 10;
        assert!(d.validate().is_err());
        d.challenge.as_mut().unwrap().unanswered_threshold = 0;
        assert!(d.validate().is_ok());
        for bad in ["/", "/a/", "/a/../b", "/a?x", "/b%2fc", "//a", "a"] {
            d.directory.as_mut().unwrap().exclude_prefixes = vec![bad.into()];
            assert!(d.validate().is_err());
        }
    }
}
