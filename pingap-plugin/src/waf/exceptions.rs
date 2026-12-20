//! Compile and resolve path exceptions for each independent protection layer.

use super::*;

/// The protection layers an operator-curated path exception skips. `*`
/// expands to the detection/dispatch layers only; authentication layers
/// (`mtls`, `basic_auth`) must be named explicitly, so one click cannot
/// silently disable client certificates or the login gate.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct BypassLayers {
    all: bool,
    named: Vec<String>,
}

impl BypassLayers {
    /// Compiles the wire list. Unknown layer names are kept (the control
    /// plane defines the vocabulary) but can never match a check below.
    pub(super) fn build(raw: &[String]) -> Self {
        // `*` is the explicit "skip every detection layer" spelling. An empty
        // list is a malformed rule (the control plane rejects it), and
        // compiling it to "skip everything" would turn a corrupt row into a
        // total bypass.
        if raw.iter().any(|layer| layer == "*") {
            return Self {
                all: true,
                named: Vec::new(),
            };
        }
        Self {
            all: false,
            named: raw.to_vec(),
        }
    }

    /// Whether the named protection layer is skipped for this request.
    ///
    /// `*` deliberately excludes `mtls` and `basic_auth`: an exception that
    /// bypasses detection must not also remove authentication unless the
    /// operator named that layer explicitly.
    pub(super) fn skips(&self, layer: &str) -> bool {
        if self.all {
            return matches!(
                layer,
                "waf"
                    | "bot"
                    | "access"
                    | "ai_bot"
                    | "rate_limit"
                    | "challenge"
            );
        }
        self.named.iter().any(|name| name == layer)
    }

    /// Whether every challenge flavour is skipped, including the standalone
    /// challenge plugin's gate (which consults the pending-access registry).
    pub(super) fn skips_challenge(&self) -> bool {
        self.skips("challenge")
    }

    pub(super) fn describe(&self) -> String {
        if self.all {
            "*".to_string()
        } else {
            self.named.join(",")
        }
    }
}

/// One compiled path exception: which layers it bypasses and how the hit is
/// labelled in the event log.
#[derive(Debug, Clone)]
pub(super) struct PathBypass {
    pub(super) id: String,
    /// The operator's note, falling back to the path itself.
    pub(super) name: String,
    pub(super) layers: BypassLayers,
    pub(super) log_hits: bool,
}

/// The site's enabled path exceptions, precompiled per config fingerprint
/// into the three match groups. Honoured in every WAF mode: an operator
/// exception is explicit configuration, not something block mode overrides.
#[derive(Debug, Default)]
pub(super) struct PathExceptions {
    exact: Vec<(PathFilter, PathBypass)>,
    /// `path` itself or anything below it (`/api` matches `/api/x` but
    /// never `/apix`).
    prefix: Vec<(PathFilter, PathBypass)>,
    /// Single trailing `*`: a segment prefix of the pattern with the `*`
    /// removed (`/api/*` matches `/api/x`, not `/api`).
    wildcard: Vec<(PathFilter, PathBypass)>,
    /// Operator-written `regex`, unanchored and case-sensitive. Consulted
    /// last so the older match types keep their precedence.
    regex: Vec<(PathFilter, PathBypass)>,
}

impl PathExceptions {
    /// Compiles the site's exception list; `None` when nothing is enabled.
    pub(super) fn build(rules: &[CachePathException]) -> Option<Self> {
        let mut compiled = Self::default();
        // Longest pattern first: `/api/admin` must beat `/api` for an
        // operator who wrote both. The control plane only de-duplicates
        // identical paths, so overlapping prefixes are a normal case.
        let mut ordered: Vec<&CachePathException> =
            rules.iter().filter(|rule| rule.enabled).collect();
        ordered.sort_by_key(|rule| std::cmp::Reverse(rule.path.len()));
        for rule in ordered {
            let filter = match PathFilter::compile(&rule.path, &rule.match_type)
            {
                Ok(Some(filter)) => filter,
                Ok(None) => continue,
                Err(err) => {
                    // The control plane refuses these on save; this is the
                    // defence for a bundle written by another version. The
                    // exception simply stops applying, never widens.
                    warn!(
                        path = %rule.path,
                        error = %err,
                        "path exception regex failed to compile; rule ignored"
                    );
                    continue;
                },
            };
            let bypass = PathBypass {
                id: rule.id.clone(),
                name: if rule.note.is_empty() {
                    rule.path.clone()
                } else {
                    rule.note.clone()
                },
                layers: BypassLayers::build(&rule.skip_layers),
                log_hits: rule.log_hits,
            };
            // Query strings are ignored by construction (only `path` is
            // matched); `PathFilter::matches` canonicalises the path before
            // comparing, so traversal forms cannot satisfy a broader scope.
            match filter.match_type() {
                MatchType::Exact => compiled.exact.push((filter, bypass)),
                MatchType::Wildcard => compiled.wildcard.push((filter, bypass)),
                MatchType::Regex => compiled.regex.push((filter, bypass)),
                MatchType::Prefix => compiled.prefix.push((filter, bypass)),
            }
        }
        if compiled.exact.is_empty()
            && compiled.prefix.is_empty()
            && compiled.wildcard.is_empty()
            && compiled.regex.is_empty()
        {
            None
        } else {
            Some(compiled)
        }
    }

    /// First exception matching the request path, exact before prefix
    /// before wildcard.
    pub(super) fn match_path(&self, path: &str) -> Option<&PathBypass> {
        self.exact
            .iter()
            .find(|(filter, _)| filter.matches(path))
            .map(|(_, bypass)| bypass)
            .or_else(|| {
                self.prefix
                    .iter()
                    .find(|(filter, _)| filter.matches(path))
                    .map(|(_, bypass)| bypass)
            })
            .or_else(|| {
                self.wildcard
                    .iter()
                    .find(|(filter, _)| filter.matches(path))
                    .map(|(_, bypass)| bypass)
            })
            .or_else(|| {
                self.regex
                    .iter()
                    .find(|(filter, _)| filter.matches(path))
                    .map(|(_, bypass)| bypass)
            })
    }
}

/// Resolves the path exception in force for a request, if any. Exceptions are
/// honoured in every WAF mode; the access log still records the request, and
/// the hard gates (paused site, fail-closed, IP ban, mTLS) are evaluated before
/// this bypass is consulted.
pub(super) fn resolve_path_bypass(
    site: &SiteContext,
    path: &str,
) -> Option<PathBypass> {
    site.path_exceptions.as_ref()?.match_path(path).cloned()
}

/// Compiled path exceptions per host, keyed by the exact `SiteRules` value
/// they were built from. The WAF keeps the same compilation in `SiteContext`;
/// the challenge plugin is a sibling plugin and cannot reach it, so it keeps
/// its own copy and rebuilds only when the agent swaps the rules Arc. Without
/// this cache a site with a `regex` exception paid up to 64 regex compilations
/// on every request (each with a 4 MiB automaton budget).
type PathExceptionCacheEntry =
    (Arc<CacheSiteRules>, Option<Arc<PathExceptions>>);

static PATH_EXCEPTION_CACHE: LazyLock<
    DashMap<String, PathExceptionCacheEntry>,
> = LazyLock::new(DashMap::new);

/// Whether the site's path exceptions skip the challenge layer for `path`.
///
/// The standalone challenge plugin has no site-rule context of its own and
/// must not rely on the WAF having registered a pending-access entry: that
/// handshake is absent when the WAF is not in the chain or the pending table
/// is full. It reads the same site rules the WAF uses; the compiled result is
/// cached by the rules Arc so a config change rebuilds it once.
///
/// `rate_limit` is part of the answer because the standalone challenge plugin
/// shares its rate window with CC: skipping that layer must also suppress the
/// plugin's own rate challenge, exactly like the WAF's pending flag does.
pub(crate) fn path_exception_skips_challenge(host: &str, path: &str) -> bool {
    let Some(agent) = PingWafAgent::instance() else {
        return false;
    };
    let Some(site_rules) = agent.get_rules_for_domain(host) else {
        return false;
    };
    if site_rules.path_exceptions.is_empty() {
        return false;
    }
    let cached = PATH_EXCEPTION_CACHE
        .get(host)
        .filter(|entry| Arc::ptr_eq(&entry.0, &site_rules))
        .map(|entry| entry.1.clone());
    let compiled = match cached {
        Some(compiled) => compiled,
        None => {
            let compiled = PathExceptions::build(&site_rules.path_exceptions)
                .map(Arc::new);
            if PATH_EXCEPTION_CACHE.len() > 256 {
                PATH_EXCEPTION_CACHE.clear();
            }
            PATH_EXCEPTION_CACHE.insert(
                host.to_string(),
                (Arc::clone(&site_rules), compiled.clone()),
            );
            compiled
        },
    };
    compiled.is_some_and(|compiled| {
        compiled.match_path(path).is_some_and(|bypass| {
            bypass.layers.skips_challenge() || bypass.layers.skips("rate_limit")
        })
    })
}
