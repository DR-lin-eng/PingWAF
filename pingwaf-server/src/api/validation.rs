//! Write-path validators shared by every create/update handler.
//!
//! The data plane is deliberately forgiving: a rule whose expression fails to
//! parse is dropped, a certificate whose PEM does not load takes the site's
//! HTTPS down, and an mTLS trust anchor that is not a PEM chain leaves every
//! client unauthenticated. Forgiving there means silent, so the API has to be
//! strict here — and strict exactly once. Keeping these checks in one place is
//! what stops an update path from drifting away from its create counterpart
//! (2026-10-18/19 audit: `update_rule`, `rate_limiting` create+update,
//! `update_certificate` and the TLS posture all accepted what create rejected).

use crate::api::error::ApiError;
use crate::api::path_exceptions::{
    validate_match_type, validate_path, validate_skip_layers,
};
use crate::api::rules::validate_rule;
use crate::models::{action, mode};
use crate::pki::{mtls::CertMeta, tls};

/// Upper bound on a rule expression (bytes).
///
/// Expressions are compiled per site on the data plane and the parser is
/// recursive descent, so an unbounded input is both a parse-time cost and a
/// memory lever. 8 KiB is far above anything a hand-written rule needs.
pub(crate) const MAX_EXPRESSION_LEN: usize = 8 * 1024;

/// Specific machine-readable code for an expression the data plane cannot
/// compile (empty, oversized or unparsable).
///
/// The console keys its localised hint on it; every other validation failure
/// keeps the default `bad_request` code. Shared with the callers that surface
/// the error unchanged (`rules`, `rate_limiting`, `cache`).
pub(crate) const EXPRESSION_INVALID_CODE: &str =
    "validation.expression_invalid";

/// Upper bound on a PEM bundle handed to the API (bytes, 1 MiB).
///
/// A certificate chain plus key is a few KiB; the cap keeps a pathological
/// upload from turning the X.509 parser into a DoS vector.
pub(crate) const MAX_PEM_LEN: usize = 1024 * 1024;

/// Validates a rule expression with the same parser the data plane uses.
///
/// Rejects an empty expression, anything over [`MAX_EXPRESSION_LEN`], any
/// expression that does not parse and any that references a field the engine
/// does not know. The data plane drops a rule whose
/// expression fails to parse, so without this check a rule looks enabled in
/// the console while enforcing nothing.
pub(crate) fn validate_expression(expression: &str) -> Result<(), ApiError> {
    validate_waf_expression(expression, "")
}

/// Upload predicates run in the WAF body stage. A positive match can
/// enforce a block or be observed with mode=monitor. It cannot grant a
/// bypass, trigger a redirect for an upload or run in a headers-only plugin.
pub(crate) fn validate_waf_expression(
    expression: &str,
    rule_action: &str,
) -> Result<(), ApiError> {
    // Every rejection below is the same client-facing failure — this
    // expression cannot be compiled — so they all carry the specific code the
    // console renders its localised hint from. Status (`400`) and message are
    // unchanged.
    if expression.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "expression must not be empty".to_string(),
        )
        .with_code(EXPRESSION_INVALID_CODE));
    }
    if expression.len() > MAX_EXPRESSION_LEN {
        return Err(ApiError::BadRequest(format!(
            "expression must be at most {MAX_EXPRESSION_LEN} bytes"
        ))
        .with_code(EXPRESSION_INVALID_CODE));
    }
    let parsed = pingwaf_waf::rules::expression::parse_expression(expression)
        .map_err(|err| {
        ApiError::BadRequest(format!("expression is not valid: {err}"))
            .with_code(EXPRESSION_INVALID_CODE)
    })?;
    // The parser keeps unknown field names so the edge still loads old rows,
    // but a comparison on one is constant — never true, or always true under
    // a negated operator. Neither is what the operator wrote.
    if parsed.uses_upload_extension() && rule_action != action::BLOCK {
        return Err(ApiError::BadRequest("http.request.body.file_ext requires a custom WAF block action. Use monitor mode to observe.".into()).with_code(EXPRESSION_INVALID_CODE));
    }
    let unknown = parsed.unknown_fields();
    if !unknown.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "expression is not valid: unknown field {}",
            unknown.join(", ")
        ))
        .with_code(EXPRESSION_INVALID_CODE));
    }
    Ok(())
}

/// Validates a rate-limit expression, where an empty value is meaningful.
///
/// Unlike a WAF rule, a rate limit without a condition applies to every
/// request for the site (the data plane's `pingap-plugin` maps a blank
/// expression to "no filter"), so blank stays legal; anything present must
/// still parse and respect the same length ceiling.
pub(crate) fn validate_optional_expression(
    expression: &str,
) -> Result<(), ApiError> {
    if expression.trim().is_empty() {
        return Ok(());
    }
    validate_expression(expression)
}

/// The outcome of validating one restored or cloned rule row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleRowFix {
    /// The row is valid exactly as stored.
    Keep,
    /// `action=allow` paired with `mode=off`: the mode must be rewritten to
    /// `monitor`. The same normalisation is applied by migration 000096 and
    /// the restore transaction, so a snapshot or source site carrying the
    /// pre-fix combination is repaired instead of silently dropping a rule
    /// the operator configured.
    AllowOffMonitor,
}

/// Validates one rule row against the same checks the create/update API
/// applies, shared by the restore planner and the site clone so neither can
/// persist what the API rejects.
///
/// `Err` carries the reason the row must be skipped (never silently kept);
/// `Ok` may carry the `allow`+`off` normalisation. The allow+off pair is
/// repaired here rather than rejected because it is a known historical state,
/// not operator garbage.
pub(crate) fn check_rule_fields(
    name: &str,
    expression: &str,
    rule_action: &str,
    rule_mode: &str,
    severity: i32,
) -> Result<RuleRowFix, String> {
    let allow_off = rule_action == action::ALLOW && rule_mode == mode::OFF;
    let effective_mode = if allow_off { mode::MONITOR } else { rule_mode };
    validate_rule(name, expression, rule_action, effective_mode, severity)
        .map_err(|err| err.to_string())?;
    Ok(if allow_off {
        RuleRowFix::AllowOffMonitor
    } else {
        RuleRowFix::Keep
    })
}

/// Validates one restored or cloned path-exception row against the same
/// checks the create/update API applies. `Err` = skip the row, `Ok` returns
/// the normalised `(path, match_type, skip_layers)`.
pub(crate) fn check_path_exception_fields(
    path: &str,
    match_type: Option<&str>,
    skip_layers: &[String],
) -> Result<(String, String, Vec<String>), String> {
    let match_type =
        validate_match_type(match_type).map_err(|err| err.to_string())?;
    let path =
        validate_path(path, &match_type).map_err(|err| err.to_string())?;
    let layers =
        validate_skip_layers(skip_layers).map_err(|err| err.to_string())?;
    Ok((path, match_type, layers))
}

/// Validates one PEM bundle and returns metadata for its first certificate.
///
/// Every certificate in the bundle is parsed, not just the leaf: an agent
/// verifies against the whole anchor, so a broken second block fails every
/// handshake while the first one still looks fine here.
pub(crate) fn validate_pem_bundle(
    cert_pem: &str,
    what: &str,
) -> Result<CertMeta, ApiError> {
    if cert_pem.trim().is_empty() {
        return Err(ApiError::BadRequest(format!("{what} must not be empty")));
    }
    if cert_pem.len() > MAX_PEM_LEN {
        return Err(ApiError::BadRequest(format!(
            "{what} must be at most {MAX_PEM_LEN} bytes"
        )));
    }
    // The blocks are counted and parsed by hand rather than through
    // `parse_chain`: that helper stops at the first block it cannot read, so a
    // bundle holding a valid leaf followed by garbage reads as "one
    // certificate, fine". An anchor the agent cannot fully load would then be
    // stored and fail every handshake.
    let blocks = pem_blocks(cert_pem)?;
    let Some((leaf, rest)) = blocks.split_first() else {
        return Err(ApiError::BadRequest(format!(
            "{what} contains no certificate"
        )));
    };
    // `parse_chain` is still run so the acceptance criterion is the reader the
    // edge actually uses, and its result must account for every block.
    let chain = tls::parse_chain(cert_pem).map_err(|err| {
        ApiError::BadRequest(format!("{what} is not valid: {err}"))
    })?;
    if chain.len() != blocks.len() {
        return Err(ApiError::BadRequest(format!(
            "{what} contains {} PEM block(s) but only {} certificate(s) could be parsed",
            blocks.len(),
            chain.len()
        )));
    }
    let describe = |block: &str| {
        tls::describe(block).map_err(|err| {
            ApiError::BadRequest(format!("{what} is not valid: {err}"))
        })
    };
    let (meta, _) = describe(leaf)?;
    for block in rest {
        describe(block)?;
    }
    Ok(meta)
}

/// Splits a concatenated PEM bundle into its individual certificate blocks.
///
/// Deliberately strict: unterminated blocks are an error rather than being
/// skipped, because both readers below happily ignore trailing junk and would
/// otherwise turn a truncated upload into a silently weaker anchor.
fn pem_blocks(cert_pem: &str) -> Result<Vec<String>, ApiError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut current = String::new();
    let mut inside = false;
    for line in cert_pem.lines() {
        let line = line.trim();
        if line == BEGIN {
            current.clear();
            inside = true;
            current.push_str(BEGIN);
            current.push('\n');
            continue;
        }
        if line == END {
            if !inside {
                return Err(ApiError::BadRequest(
                    "the PEM bundle has a certificate footer without a header"
                        .to_string(),
                ));
            }
            current.push_str(END);
            current.push('\n');
            blocks.push(std::mem::take(&mut current));
            inside = false;
            continue;
        }
        if inside {
            current.push_str(line);
            current.push('\n');
        }
    }
    if inside {
        return Err(ApiError::BadRequest(
            "the PEM bundle ends inside a certificate block".to_string(),
        ));
    }
    Ok(blocks)
}

/// Validates that `cert_pem` is a usable certificate and, when a key is
/// supplied, that the two belong together.
///
/// An update that replaces only one half validates against the stored half.
pub(crate) fn validate_pem_pair(
    cert_pem: &str,
    key_pem: Option<&str>,
) -> Result<CertMeta, ApiError> {
    let meta = validate_pem_bundle(cert_pem, "cert_pem")?;
    let Some(key_pem) = key_pem.filter(|pem| !pem.trim().is_empty()) else {
        return Ok(meta);
    };
    if key_pem.len() > MAX_PEM_LEN {
        return Err(ApiError::BadRequest(format!(
            "key_pem must be at most {MAX_PEM_LEN} bytes"
        )));
    }
    tls::certified_key(cert_pem, key_pem).map_err(|err| {
        ApiError::BadRequest(format!(
            "cert_pem and key_pem cannot be used together: {err}"
        ))
    })?;
    Ok(meta)
}

/// Validates a PEM pair for an import that requires the private key.
pub(crate) fn validate_certificate_and_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), ApiError> {
    if key_pem.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "key_pem must not be empty".to_string(),
        ));
    }
    validate_pem_pair(cert_pem, Some(key_pem)).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed(cn: &str) -> crate::pki::mtls::KeyMaterial {
        crate::pki::tls::generate_self_signed(
            cn,
            &["localhost".to_string()],
            30,
        )
        .expect("the test certificate must generate")
    }

    #[test]
    fn expressions_must_parse() {
        assert!(validate_expression(r#"http.request.method eq "POST""#).is_ok());
        // `==` is not part of the grammar; the data plane would drop the rule.
        assert!(validate_expression("ip.src == 1.2.3.4").is_err());
        assert!(validate_expression("").is_err());
        assert!(validate_expression("   ").is_err());
        assert!(validate_expression("(http.host eq \"x\"").is_err());
    }

    /// A field the engine does not know parses, but compares as a constant:
    /// the response status is not available to a request-phase rule, and a
    /// misspelt path field never matches (or, negated, always does).
    #[test]
    fn expressions_must_only_reference_known_fields() {
        for bad in [
            r#"http.response.status eq "404""#,
            r#"http.request.path contains "/admin""#,
            r#"http.host eq "a" and http.response.status ne "200""#,
        ] {
            let err = validate_expression(bad).expect_err("must be rejected");
            assert_eq!(err.code(), EXPRESSION_INVALID_CODE, "{bad:?}");
            assert!(err.to_string().contains("unknown field"), "{err}");
        }
        // The console's header aliases are fields, not unknowns.
        assert!(validate_expression(r#"http.referer contains "x""#).is_ok());
        assert!(validate_expression(r#"http.cookie contains "x""#).is_ok());
        assert!(validate_optional_expression(r#"bogus eq "x""#).is_err());
    }

    /// The console maps this specific code to its localised hint; status and
    /// message stay what they were (`400`, the parser/limit text).
    #[test]
    fn invalid_expressions_carry_their_specific_code() {
        for bad in ["", "   ", "ip.src == 1.2.3.4"] {
            let err = validate_expression(bad).expect_err("must be rejected");
            assert_eq!(err.code(), EXPRESSION_INVALID_CODE, "{bad:?}");
            assert_eq!(
                err.status(),
                axum::http::StatusCode::BAD_REQUEST,
                "{bad:?}"
            );
            assert!(!err.to_string().is_empty(), "{bad:?}");
        }
        // A blank *optional* expression stays legal (rate limits treat it as
        // "every request") and never carries the code.
        assert!(validate_optional_expression("").is_ok());
    }

    #[test]
    fn expressions_are_capped_at_eight_kibibytes() {
        let base = r#"http.host eq "a""#;
        let mut padded = String::with_capacity(MAX_EXPRESSION_LEN);
        padded.push_str(base);
        while padded.len() <= MAX_EXPRESSION_LEN {
            padded.push(' ');
        }
        assert!(validate_expression(&padded)
            .unwrap_err()
            .to_string()
            .contains("at most 8192 bytes"));
        // The cap is on bytes, so a multi-byte expression is measured in
        // bytes, not chars.
        let wide = "http.host eq \"".to_string()
            + &"é".repeat(MAX_EXPRESSION_LEN)
            + "\"";
        assert!(validate_expression(&wide).is_err());
        assert!(validate_expression(base).is_ok());
    }

    #[test]
    fn optional_expressions_allow_blank_but_not_garbage() {
        assert!(validate_optional_expression("").is_ok());
        assert!(validate_optional_expression("   ").is_ok());
        assert!(validate_optional_expression(r#"http.host eq "a""#).is_ok());
        assert!(validate_optional_expression("http.host ==").is_err());
        assert!(validate_optional_expression(
            &"x".repeat(MAX_EXPRESSION_LEN + 1)
        )
        .is_err());
    }

    /// The shared rule-row check: valid rows keep, the historical allow+off
    /// pair is repaired to monitor, everything the write API rejects is a
    /// skip. Restore and clone both route through this, so neither can
    /// persist what `create_rule` would refuse.
    #[test]
    fn rule_row_checks_mirror_the_write_api() {
        let expr = r#"http.request.method eq "POST""#;
        assert_eq!(
            Ok(RuleRowFix::Keep),
            check_rule_fields("block posts", expr, "block", "block", 3)
        );
        assert_eq!(
            Ok(RuleRowFix::AllowOffMonitor),
            check_rule_fields("whitelist", expr, "allow", "off", 3)
        );
        // allow cannot pair with block.
        assert!(check_rule_fields("allow", expr, "allow", "block", 3).is_err());
        // Unknown mode and action.
        assert!(check_rule_fields("r", expr, "block", "enforce", 3).is_err());
        assert!(check_rule_fields("r", expr, "quarantine", "block", 3).is_err());
        // Expression the data plane would drop.
        assert!(check_rule_fields("r", "and and", "block", "block", 3).is_err());
        // Severity outside 1..=5.
        assert!(check_rule_fields("r", expr, "block", "block", 9).is_err());
    }

    /// The shared path-exception-row check used by restore and clone.
    #[test]
    fn path_exception_row_checks_mirror_the_write_api() {
        let layers = vec!["waf".to_string()];
        let (path, match_type, _) =
            check_path_exception_fields("/health", None, &layers)
                .expect("a valid row");
        assert_eq!(("/health", "prefix"), (path.as_str(), match_type.as_str()));
        // Empty skip_layers is rejected — it would restore a bypass-shaped
        // row that skips nothing.
        assert!(check_path_exception_fields("/health", None, &[]).is_err());
        // Unknown layer names.
        assert!(check_path_exception_fields(
            "/health",
            None,
            &["everything".to_string()]
        )
        .is_err());
        // A regex that does not compile.
        assert!(
            check_path_exception_fields("(", Some("regex"), &layers).is_err()
        );
    }

    #[test]
    fn pem_pairs_must_be_usable_together() {
        let first = self_signed("one");
        let second = self_signed("two");
        let first_key = first.key_pem.as_deref().unwrap();
        let second_key = second.key_pem.as_deref().unwrap();

        validate_pem_pair(&first.cert_pem, Some(first_key))
            .expect("a matching pair must validate");
        assert!(
            validate_pem_pair(&first.cert_pem, Some(second_key)).is_err(),
            "a certificate and a key from another pair must be rejected"
        );
        assert!(validate_pem_pair("not a pem", Some(first_key)).is_err());
        assert!(validate_certificate_and_key(&first.cert_pem, "").is_err());
        // A private key is not a certificate.
        assert!(validate_pem_pair(first_key, Some(first_key)).is_err());
    }

    #[test]
    fn pem_pair_checks_the_certificate_even_without_a_key() {
        let material = self_signed("one");
        validate_pem_pair(&material.cert_pem, None)
            .expect("a lone certificate is valid on its own");
        assert!(validate_pem_pair("garbage", None).is_err());
        assert!(validate_pem_pair("", None).is_err());
        assert!(
            validate_pem_pair(&material.cert_pem, Some("not a key")).is_err()
        );
    }

    #[test]
    fn pem_bundles_are_checked_block_by_block() {
        let first = self_signed("one");
        let second = self_signed("two");
        let bundle = format!("{}\n{}", first.cert_pem, second.cert_pem);
        let meta = validate_pem_bundle(&bundle, "mtls_client_ca")
            .expect("a two-certificate bundle must validate");
        assert_eq!(meta, first.meta);
        assert_ne!(meta.issuer_dn, second.meta.issuer_dn);
        // A valid leaf followed by a truncated block is the case rustls reads
        // as "one certificate, fine"; the block count catches it.
        let truncated = format!(
            "{}\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            first.cert_pem
        );
        let err = validate_pem_bundle(&truncated, "mtls_client_ca")
            .expect_err("a truncated second block must be rejected");
        assert!(
            err.to_string().contains("PEM block")
                || err.to_string().contains("not valid"),
            "a truncated block must be rejected with a PEM error: {err}"
        );
        assert_eq!(
            pem_blocks(&bundle).expect("the bundle must split").len(),
            2
        );
        // Trailing text outside a block is ignored by the edge and by us: it
        // cannot weaken the anchor, so rejecting it would only refuse uploads
        // with a stray line in them.
        let with_note =
            format!("{}\n# exported from the CA console", first.cert_pem);
        validate_pem_bundle(&with_note, "mtls_client_ca")
            .expect("trailing non-PEM text must not invalidate the anchor");
        assert!(validate_pem_bundle("", "mtls_client_ca").is_err());
        assert!(validate_pem_bundle(
            "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
            "mtls_client_ca"
        )
        .is_err());
    }

    #[test]
    fn uploaded_extensions_are_only_available_to_the_body_inspection_stage() {
        let expr = r#"http.request.body.file_ext in {"jsp" "php"}"#;
        assert!(validate_expression(expr).is_err());
        assert!(validate_optional_expression(expr).is_err());
        assert!(
            check_rule_fields("uploads", expr, "allow", "monitor", 3).is_err()
        );
        assert!(check_rule_fields("uploads", expr, "challenge", "block", 3)
            .is_err());
        assert!(
            check_rule_fields("uploads", expr, "block", "monitor", 3).is_ok()
        );
        assert!(check_rule_fields("uploads", expr, "block", "block", 3).is_ok());
    }
}
