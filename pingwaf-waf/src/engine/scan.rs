//! Stage 1. Scan decoded fields and the canonical path. Return the
//! evidence by reference so the caller materializes only reported hits.
use super::*;

pub(super) struct Scan<'a> {
    pub(super) breakdown: ScoreBreakdown,
    pub(super) recs: Vec<HitRec<'a>>,
    pub(super) surfaces: Vec<Surface>,
    pub(super) critical_hit: bool,
    pub(super) deadline_hit: bool,
}

impl WafEngine {
    pub(super) fn scan<'a>(
        &self,
        normalized: &'a NormalizedRequest<'_>,
    ) -> Scan<'a> {
        let mut breakdown = ScoreBreakdown::clean();
        let mut recs: Vec<HitRec> = Vec::new();
        // Every surface a recorded hit came from, in first-seen order; the
        // verdict details name the first one and aggregate the rest (D17).
        let mut surfaces: Vec<Surface> = Vec::new();
        let mut critical_hit = false;
        // Soft per-request deadline: a safety valve for pathological inputs
        // that still fit the per-request caps. Exceeding it stops deep
        // detection and marks the verdict, never silently passes.
        let inspection_deadline = (!self.inspection_deadline.is_zero())
            .then(|| Instant::now() + self.inspection_deadline);
        let mut deadline_hit = false;

        // Reused scan buffers: a full request costs one allocation here
        // instead of one per inspected value.
        let mut hits: Vec<SignatureHit> = Vec::new();
        let mut seen: Vec<u32> = Vec::new();

        // ----- Stage 1: signatures + libinjection over every decoded value -----
        for (index, value) in normalized.decoded_values.iter().enumerate() {
            // Checking every 16 values keeps the clock read off the hot path
            // while still bounding the overrun to a few values.
            if index % 16 == 0
                && inspection_deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
            {
                deadline_hit = true;
                break;
            }
            let needle = value.decoded.as_ref();
            if needle.is_empty() {
                continue;
            }
            // Reflected display metadata (Referer / User-Agent) is not an
            // execution surface the way query/body/cookie values are: real
            // SQLi lands in fields the backend feeds to an interpreter,
            // while a Referer quoting "union select" is overwhelmingly
            // search-result noise. Demote those two headers to weak signals
            // for the reflected families — structural backend-parsing
            // families (Log4Shell, XXE, deserialization) keep full severity
            // because a JVM parses *every* header it receives.
            let is_meta_header = value.source == ValueSource::Header
                && (value.name.eq_ignore_ascii_case("referer")
                    || value.name.eq_ignore_ascii_case("user-agent"))
                && !xss_markup_shaped(needle);

            self.signatures.scan_into(needle, &mut hits, &mut seen);
            // A CRLF hit is only response-splitting material on its own
            // surface shape; on strict it also escalates when the same value
            // carries an injection-family companion — that combination is
            // real CRLF-injection traffic (command / traversal / SSRF
            // payload smuggled past the line break), while multi-line log
            // or telemetry text has none.
            let injection_company = self.level.is_strict()
                && hits.iter().any(|h| {
                    matches!(
                        h.category,
                        AttackCategory::CommandInjection
                            | AttackCategory::PathTraversal
                            | AttackCategory::Deserialization
                            | AttackCategory::Ssrf
                    )
                });
            for hit in &hits {
                let mut severity = hit.severity;
                let mut critical = severity >= 5;
                // Per-site monitor downgrade: hits in monitored categories /
                // stacks keep scoring into the aggregate but never into the
                // blocking subset, and never trip the critical fast path.
                let monitored = self.hit_monitored(
                    hit.category,
                    self.signatures.pattern(hit.pattern).stack,
                );
                let reflected_family = matches!(
                    hit.category,
                    AttackCategory::SqlInjection
                        | AttackCategory::Xss
                        | AttackCategory::CommandInjection
                );
                // Weak signals still feed the family sub-scores (three
                // distinct weak features crossing a gate is the P0-tested
                // blocking path for payloads reflected into Referer/UA),
                // but at demoted severity so a single value cannot one-shot.
                let pid = self.signatures.pattern_id(hit.pattern);
                // A script-URI inside a body value without tag structure is
                // collected markup — beacons re-serialize DOM attributes
                // ("javascript: void(0)") verbatim as JSON, and the JSON
                // unpacking surfaces them as plain `href` members. It is
                // skipped entirely (zero score, like the SQL search-phrase
                // rule): mirrors across blob and unpacked members must not
                // pile weak features onto the XSS family gate. On
                // URL-facing surfaces (query / cookie / headers) a bare
                // script URI stays critical: `?url=javascript:…` is a real
                // reflected-XSS shape. Same gate on every level — a
                // body-borne `javascript:` without tag context cannot
                // execute in any of the shapes it actually appears in. An
                // unclosed `<script` (search prose quoting the word) is
                // likewise zero value on every surface.
                let collected_js_uri = (pid == "XSS-007"
                    && value.source == ValueSource::Body
                    && !xss_script_uri_html_shaped(needle))
                    || (pid == "XSS-001"
                        && !xss_script_tag_shaped(
                            needle,
                            value.source != ValueSource::Body,
                        ));
                // A typed body field is never demoted by length: filler is
                // free, so "long enough" was a zero-cost bypass (2026-11-13
                // audit, P1). Only unstructured body blobs are weak.
                let weak = (is_meta_header && reflected_family)
                    || (value.source == ValueSource::Body
                        && !value.field
                        && reflected_family);
                // A bare "union select" without statement structure is a
                // search phrase: the needle and its libinjection twin
                // describe the same string, so neither scores — zero value,
                // mirrored across query/Referer/body or not. Level-
                // independent: `?bq=union select …` search phrases exist on
                // every tier and are not injections on any of them.
                let search_phrase = (matches!(pid, "SQL-001" | "SQL-002")
                    && !sqli_union_statement_shaped(needle))
                    || (matches!(pid, "SQL-008" | "SQL-009")
                        && !sqli_into_file_statement_shaped(needle))
                    || collected_js_uri;
                if weak {
                    severity = severity.min(2);
                    critical = false;
                } else if hit.category == AttackCategory::CrlfInjection
                    && ((value.source != ValueSource::Body
                        && crlf_header_injection_shaped(needle))
                        || injection_company)
                {
                    // `…\r\nX-Foo:` is response-splitting material on any
                    // surface except a body blob; bare multi-line text (a
                    // multi-line form input echoed into a query, prose) is
                    // not — CRLF-003/004 carry their own header shape at
                    // sev5 and stay critical via `severity >= 5` above.
                    // On strict, a same-value injection-family companion
                    // (command / traversal / SSRF / deser payload smuggled
                    // past the line break) restores the critical call that
                    // the blanket-body demotion gave up.
                    critical = true;
                } else if self.level.is_strict()
                    && value.source != ValueSource::Path
                    && matches!(
                        hit.category,
                        AttackCategory::CommandInjection
                            | AttackCategory::Deserialization
                    )
                {
                    // High-confidence injection families block outright at
                    // the Strict level instead of waiting for the scorer —
                    // but only off the path surface. Bare multi-line text
                    // in a body (`…\r\n` in log payloads) is far too common
                    // for a blanket CRLF escalation, and path matrix
                    // parameters (`/foo;cat=…`) are storage URL grammar,
                    // not a shell; the path-source hits also stay out of
                    // the RCE sub-score below.
                    critical = true;
                }
                if critical && !search_phrase && !monitored {
                    self.note_critical_hit(
                        hit.category,
                        monitored,
                        &mut critical_hit,
                    );
                }
                if !search_phrase {
                    if value.source == ValueSource::Path
                        && matches!(
                            hit.category,
                            AttackCategory::CommandInjection
                                | AttackCategory::Deserialization
                        )
                    {
                        // A command shape inside the path itself never
                        // reaches a shell — `;cat` is matrix-parameter
                        // grammar on storage URLs. The hit keeps its
                        // aggregate score but stays out of the RCE
                        // sub-score, or PINGWAF-1061 blocks benign
                        // storage-style paths at Strict.
                        self.scorer.add_severity_hit_ex(
                            &mut breakdown,
                            severity,
                            monitored,
                        );
                        recs.push(HitRec::Sig {
                            pattern: hit.pattern,
                            severity,
                            source: value.source.as_str(),
                            name: &value.name,
                            monitored,
                        });
                        surfaces.push(Surface::of(value.source));
                        continue;
                    }
                    self.scorer.add_category_hit_ex(
                        &mut breakdown,
                        hit.category,
                        severity,
                        monitored,
                    );
                    recs.push(HitRec::Sig {
                        pattern: hit.pattern,
                        severity,
                        source: value.source.as_str(),
                        name: &value.name,
                        monitored,
                    });
                    surfaces.push(Surface::of(value.source));
                }
            }

            // libinjection-style detectors on user-controlled values only.
            // Path/method/header-name are not attacker-typed strings the same
            // way query / body / cookie values are.
            if value.source == ValueSource::Path
                && path_tautology_segment(needle)
            {
                let monitored = self.hit_monitored(
                    AttackCategory::SqlInjection,
                    StackSet::GENERIC,
                );
                if !monitored {
                    self.note_critical_hit(
                        AttackCategory::SqlInjection,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::SqlInjection,
                    5,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "libinjection-sqli",
                    fingerprint: "path-segment-tautology".to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }
            // Raw backticks inside the path (`/ax--exec=`id`--remote`): URL
            // content never carries them unescaped, so a pair of them frames
            // a command substitution written by an attack tool.
            if value.source == ValueSource::Path
                && needle.matches('`').count() >= 2
            {
                let monitored = self.hit_monitored(
                    AttackCategory::CommandInjection,
                    StackSet::GENERIC,
                );
                if !monitored {
                    self.note_critical_hit(
                        AttackCategory::CommandInjection,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::CommandInjection,
                    5,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "ci-shape",
                    fingerprint: "path-backticks".to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }
            // Double executable extension at the path tail
            // (`/uploadfiles/apache.php.jpeg`): multi-extension parser abuse
            // prepping a webshell — the image suffix is camouflage.
            if value.source == ValueSource::Path
                && pt_double_exec_extension(&value.decoded)
            {
                let monitored = self.hit_monitored(
                    AttackCategory::PathTraversal,
                    StackSet::GENERIC,
                );
                if !monitored {
                    self.note_critical_hit(
                        AttackCategory::PathTraversal,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::PathTraversal,
                    5,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "pt-shape",
                    fingerprint: "double-exec-extension".to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }
            if !matches!(
                value.source,
                ValueSource::QueryParam
                    | ValueSource::Cookie
                    | ValueSource::Body
                    | ValueSource::Header
            ) {
                continue;
            }
            let (is_sqli, sqli_fp) = detect_sqli(needle);
            if is_sqli {
                let weak = is_meta_header
                    || (value.source == ValueSource::Body
                        && !value.field
                        && !value.text);
                // Same zero-score rule as the needle gate: a union-select
                // or into-file fingerprint without statement structure is
                // a search phrase, and the needle hit for it is skipped
                // as well. For tautology the discriminator is prose rather
                // than length: a long value that breaks a quote in front of
                // the operator, or carries SQL punctuation a sentence does
                // not use, is a probe however long it is. Length alone used
                // to decide, and padding `1' OR '1'='1` past 32 bytes — which
                // costs an attacker nothing — turned it into a "search
                // phrase" that scored zero. Long quote-keyword attacks carry
                // a UNION clause that has its own gate.
                let search_phrase = (sqli_fp.contains("union-select")
                    && !sqli_union_statement_shaped(needle))
                    || (sqli_fp.contains("into-file")
                        && !sqli_into_file_statement_shaped(needle))
                    || (sqli_fp.contains("tautology")
                        && needle.len() > 32
                        && !sqli_fp.contains("comment-terminator")
                        && !sqli_tautology_statement_shaped(needle)
                        && tautology_sits_in_prose(needle))
                    || (sqli_fp.contains("quote-keyword")
                        && needle.len() > 256);
                let (severity, critical) =
                    if weak { (2, false) } else { (5, true) };
                let monitored = self.hit_monitored(
                    AttackCategory::SqlInjection,
                    StackSet::GENERIC,
                );
                if critical && !search_phrase && !monitored {
                    self.note_critical_hit(
                        AttackCategory::SqlInjection,
                        monitored,
                        &mut critical_hit,
                    );
                }
                if !search_phrase {
                    self.scorer.add_category_hit_ex(
                        &mut breakdown,
                        AttackCategory::SqlInjection,
                        severity,
                        monitored,
                    );
                    recs.push(HitRec::Lib {
                        kind: "libinjection-sqli",
                        fingerprint: sqli_fp,
                        source: value.source.as_str(),
                        name: &value.name,
                        monitored,
                    });
                    surfaces.push(Surface::of(value.source));
                }
            }
            let (is_xss, xss_fp) = detect_xss(needle);
            if is_xss {
                // Mirrors the needle gate: a js-uri fingerprint on body
                // markup without tag structure is collected data — skipped
                // entirely, and the needle hit for it is skipped as well.
                // A script-tag fingerprint over an unclosed `<script` is
                // prose quoting the word.
                let collected_js_uri = (xss_fp.contains("js-uri")
                    && value.source == ValueSource::Body
                    && !xss_script_uri_html_shaped(needle))
                    || (xss_fp.contains("script-tag")
                        && !xss_script_tag_shaped(
                            needle,
                            value.source != ValueSource::Body,
                        ));
                let weak = is_meta_header
                    || (value.source == ValueSource::Body
                        && !value.field
                        && !value.text);
                let (severity, critical) =
                    if weak { (2, false) } else { (5, true) };
                let monitored =
                    self.hit_monitored(AttackCategory::Xss, StackSet::GENERIC);
                if critical && !collected_js_uri && !monitored {
                    self.note_critical_hit(
                        AttackCategory::Xss,
                        monitored,
                        &mut critical_hit,
                    );
                }
                if !collected_js_uri {
                    self.scorer.add_category_hit_ex(
                        &mut breakdown,
                        AttackCategory::Xss,
                        severity,
                        monitored,
                    );
                    recs.push(HitRec::Lib {
                        kind: "libinjection-xss",
                        fingerprint: xss_fp,
                        source: value.source.as_str(),
                        name: &value.name,
                        monitored,
                    });
                    surfaces.push(Surface::of(value.source));
                }
            }

            // Structural PHP-serialization / OGNL shapes: no single literal,
            // so they live beside the libinjection detectors. Weak signals
            // (meta headers, body blobs, oversized values) score instead of
            // blocking; Strict treats any such shape as a critical hit —
            // these shapes are only produced by serializers and expression
            // interpreters, which are exactly the surfaces being attacked.
            if let Some(shape) = detect_deser_shape(needle) {
                let weak = is_meta_header
                    || (value.source == ValueSource::Body
                        && !value.field
                        && !self.level.is_strict());
                let (severity, critical) = if weak {
                    (2, false)
                } else if self.level.is_strict() {
                    (5, true)
                } else {
                    (4, false)
                };
                let monitored = self.hit_monitored(
                    AttackCategory::Deserialization,
                    StackSet::GENERIC,
                );
                if critical && !monitored {
                    self.note_critical_hit(
                        AttackCategory::Deserialization,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::Deserialization,
                    severity,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "deser-shape",
                    fingerprint: shape.to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }

            // Exploit-only shape compositions, each a critical with no
            // honest counterpart: a shell command interleaved with an empty
            // backtick pair (`;wh``oami`), an SSRF-exploit scheme carrying a
            // framed newline (`ldap://…%0astats`), and a scheme prefix glued
            // to backslash traversal (`dir=http\..\admin\…`).
            if ci_backtick_interleaved(needle) {
                let monitored = self.hit_monitored(
                    AttackCategory::CommandInjection,
                    StackSet::GENERIC,
                );
                if !monitored {
                    self.note_critical_hit(
                        AttackCategory::CommandInjection,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::CommandInjection,
                    5,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "ci-shape",
                    fingerprint: "backtick-interleaved".to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }
            if ci_chr_chain(needle) {
                let monitored = self.hit_monitored(
                    AttackCategory::CommandInjection,
                    StackSet::GENERIC,
                );
                if !monitored {
                    self.note_critical_hit(
                        AttackCategory::CommandInjection,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::CommandInjection,
                    5,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "ci-shape",
                    fingerprint: "chr-codepoint-chain".to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }
            if ssrf_protocol_smuggling(needle) {
                let monitored =
                    self.hit_monitored(AttackCategory::Ssrf, StackSet::GENERIC);
                if !monitored {
                    self.note_critical_hit(
                        AttackCategory::Ssrf,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::Ssrf,
                    5,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "ssrf-shape",
                    fingerprint: "protocol-smuggling".to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }
            if pt_remote_backslash_include(needle) {
                let monitored = self.hit_monitored(
                    AttackCategory::PathTraversal,
                    StackSet::GENERIC,
                );
                if !monitored {
                    self.note_critical_hit(
                        AttackCategory::PathTraversal,
                        monitored,
                        &mut critical_hit,
                    );
                }
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    AttackCategory::PathTraversal,
                    5,
                    monitored,
                );
                recs.push(HitRec::Lib {
                    kind: "pt-shape",
                    fingerprint: "remote-backslash-include".to_string(),
                    source: value.source.as_str(),
                    name: &value.name,
                    monitored,
                });
                surfaces.push(Surface::of(value.source));
            }

            // Strict level: structural EL / SSTI detection over the decoded
            // value. A container with interpreter-facing shape is treated as
            // a critical hit; Normal only scores template openers.
            if self.level.is_strict() {
                let expr_monitored = self.hit_monitored(
                    AttackCategory::TemplateInjection,
                    StackSet::GENERIC,
                );
                if let Some(container) = detect_expr_injection(needle) {
                    self.scorer.add_expr_hit_ex(&mut breakdown, expr_monitored);
                    if !expr_monitored {
                        self.note_critical_hit(
                            AttackCategory::TemplateInjection,
                            expr_monitored,
                            &mut critical_hit,
                        );
                    }
                    recs.push(HitRec::Expr {
                        container,
                        source: value.source.as_str(),
                        name: &value.name,
                        monitored: expr_monitored,
                    });
                    surfaces.push(Surface::of(value.source));
                } else if detect_js_call(needle)
                    && (value.field || value.source != ValueSource::Body)
                {
                    // A bracket-call in a real member field or on a
                    // URL-facing surface is structural attack material and
                    // scores into the RCE gate. The same shape inside an
                    // unstructured body blob (collected page text, log
                    // dumps) is prose — skipped entirely, like the
                    // search-phrase rule, or the RCE sub-score alone would
                    // re-block what the critical gate let through.
                    self.scorer.add_expr_hit_ex(&mut breakdown, expr_monitored);
                    if !expr_monitored {
                        self.note_critical_hit(
                            AttackCategory::TemplateInjection,
                            expr_monitored,
                            &mut critical_hit,
                        );
                    }
                    recs.push(HitRec::Expr {
                        container: "js-call",
                        source: value.source.as_str(),
                        name: &value.name,
                        monitored: expr_monitored,
                    });
                    surfaces.push(Surface::of(value.source));
                }
            }
        }

        // Also scan the normalized path itself — traversal patterns commonly
        // appear after `..` resolution rather than in raw query params.
        self.signatures
            .scan_into(&normalized.path, &mut hits, &mut seen);
        for hit in &hits {
            // Mirror of the decoded-value search-phrase gate: the path is a
            // reflected surface, so a compact or attribute `<script>` tag is
            // real attack material, while prose quoting the word
            // (`…binary<script is incorrect` as a URL slug) must not
            // one-shot through the sev-5 fast path. The gate also skips the
            // score: the family sub-score alone would re-block through
            // PINGWAF-1003 what the critical gate let through.
            let pid = self.signatures.pattern_id(hit.pattern);
            let search_phrase = pid == "XSS-001"
                && !xss_script_tag_shaped(&normalized.path, true);
            if search_phrase {
                continue;
            }
            let critical = (hit.severity >= 5)
                || (self.level.is_strict()
                    && hit.category == AttackCategory::CrlfInjection);
            let monitored = self.hit_monitored(
                hit.category,
                self.signatures.pattern(hit.pattern).stack,
            );
            if critical && !monitored {
                self.note_critical_hit(
                    hit.category,
                    monitored,
                    &mut critical_hit,
                );
            }
            // Mirror of the decoded-value gate: CI/Deser shapes found on the
            // resolved path keep their aggregate score but stay out of the
            // RCE sub-score.
            if matches!(
                hit.category,
                AttackCategory::CommandInjection
                    | AttackCategory::Deserialization
            ) {
                self.scorer.add_severity_hit_ex(
                    &mut breakdown,
                    hit.severity,
                    monitored,
                );
            } else {
                self.scorer.add_category_hit_ex(
                    &mut breakdown,
                    hit.category,
                    hit.severity,
                    monitored,
                );
            }
            recs.push(HitRec::Sig {
                pattern: hit.pattern,
                severity: hit.severity,
                source: "path",
                name: "",
                monitored,
            });
            surfaces.push(Surface::Path);
        }

        Scan {
            breakdown,
            recs,
            surfaces,
            critical_hit,
            deadline_hit,
        }
    }
}
