//! Classify a path before entering the site lock. Only explicit operator
//! templates may exempt arbitrary dynamic IDs. A suffix alone grants nothing.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::LazyLock;

static HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[derive(Debug, Clone, Copy)]
pub struct Path {
    pub(super) key: u64,
    pub(super) irregular: bool,
}

/// The input is the original URI path without a query. An ambiguous path
/// cannot qualify for a normal-path exception. All names share the budget.
pub(super) fn classify(path: &str, normal: &[String]) -> Option<Path> {
    let canonical = pingwaf_waf::normalize::canonical_scope_path(path);
    let Some(path) = canonical else {
        return Some(Path {
            key: HASH.hash_one(path),
            irregular: true,
        });
    };
    if normal.iter().any(|p| matches_normal(p, &path)) {
        return None;
    }
    Some(Path {
        key: HASH.hash_one(path.as_ref()),
        irregular: path.len() > 256 || path.split('/').any(irregular_segment),
    })
}

fn matches_normal(pattern: &str, path: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return path
            .strip_prefix(prefix)
            .is_some_and(|tail| tail.starts_with('/') && tail.len() > 1);
    }
    if !pattern.contains('{') {
        return path == pattern;
    }
    let mut input = path.split('/');
    for template in pattern.split('/') {
        let Some(value) = input.next() else {
            return false;
        };
        let ok = match template {
            "{id}" => {
                (1..=20).contains(&value.len())
                    && value.bytes().all(|b| b.is_ascii_digit())
            },
            "{uuid}" => {
                value.len() == 36
                    && value.bytes().enumerate().all(|(i, b)| {
                        if matches!(i, 8 | 13 | 18 | 23) {
                            b == b'-'
                        } else {
                            b.is_ascii_hexdigit()
                        }
                    })
            },
            _ => {
                if let Some((prefix, suffix)) = template.split_once("{hash}") {
                    value
                        .strip_prefix(prefix)
                        .and_then(|s| s.strip_suffix(suffix))
                        .is_some_and(|s| {
                            (8..=64).contains(&s.len())
                                && s.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                } else {
                    template == value
                }
            },
        };
        if !ok {
            return false;
        }
    }
    input.next().is_none()
}

/// A cheap lexical hint, never a decision by itself. Recognize long opaque
/// tokens and mixed random labels without spending a regex or decoding a
/// second time. A readable slug or a typed dynamic ID is weak evidence.
fn irregular_segment(segment: &str) -> bool {
    if segment.len() < 6 {
        return false;
    }
    let mut unique = 0u64;
    let (mut letters, mut digits, mut separators) = (0, 0, 0);
    for b in segment.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' => {
                letters += 1;
                unique |= 1 << (b.to_ascii_lowercase() - b'a');
            },
            b'0'..=b'9' => {
                digits += 1;
                unique |= 1 << (26 + b - b'0');
            },
            b'-' | b'_' | b'.' => separators += 1,
            _ => return false,
        }
    }
    let length = digits + letters;
    if length > 48 {
        return true;
    }
    if separators > 1 || unique.count_ones() < 5 {
        return false;
    }
    (letters >= 2 && digits >= 2 && length >= 7)
        || (length >= 14 && digits == 0 && unique.count_ones() >= 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_exact_and_structured_templates_do_not_grant_a_prefix() {
        let normal = [
            "/",
            "/article/{id}",
            "/users/{uuid}/photo",
            "/assets/app.{hash}.js",
            "/style/*",
            "/health",
        ]
        .map(String::from);
        for path in [
            "/",
            "/article/134567",
            "/article/%31",
            "/users/6352e120-3064-49bb-bfda-7ceb63278712/photo",
            "/assets/app.0f122abc.js",
            "/style/file.css",
            "/health",
        ] {
            assert!(classify(path, &normal).is_none(), "{path}");
        }
        for path in [
            "/123",
            "/article/",
            "/article/1/tail",
            "/users/not-a-uuid/photo",
            "/article/123456789012345678901",
            "/article/10abc",
            "/assets/app.random.js",
            "/app.js",
            "/style",
            "/stylesheet/icon.png",
            "/style/../other",
            "/health/private",
        ] {
            assert!(classify(path, &normal).is_some(), "{path}");
        }
        assert_eq!(
            classify("/a//b", &[]).unwrap().key,
            classify("/a/%62", &[]).unwrap().key
        );
    }

    #[test]
    fn lexical_hint_alone_exempts_neither_numbers_nor_file_suffixes() {
        assert!(classify("/a8f3kd92", &[]).unwrap().irregular);
        assert!(classify("/api/49ab66f2", &[]).unwrap().irregular);
        for p in [
            "/article/123456789",
            "/api/products",
            "/hello-world",
            "/新文章",
            "/xxxxxxx",
        ] {
            assert!(!classify(p, &[]).unwrap().irregular, "{p}");
        }
        assert!(classify("/a8f3kd92.jpg", &[]).is_some());
    }
}
