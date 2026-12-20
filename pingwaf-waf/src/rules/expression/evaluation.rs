//! Resolve the current request and evaluate compiled expressions.
use super::*;
use std::cell::OnceCell;
/// Per-request context for [`evaluate`]. Built once by the engine after
/// normalization and Stage 1 scoring.
///
/// Every string borrows the normalized request, so building the context
/// allocates nothing on the hot path.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub full_uri: &'a str,
    pub host: &'a str,
    pub user_agent: &'a str,
    pub body: Option<&'a str>,
    /// Lower-cased header names paired with original-cased values.
    pub headers: &'a [(String, String)],
    pub cookies: &'a [(Cow<'a, str>, Cow<'a, str>)],
    pub client_ip: &'a str,
    pub parsed_ip: Option<IpAddr>,
    pub country_code: Option<&'a str>,
    pub ssl: bool,
    pub waf_score: u32,
    pub waf_score_sqli: u8,
    pub waf_score_xss: u8,
    pub waf_score_rce: u8,
}

impl EvalContext<'_> {
    /// Case-insensitive header lookup. Header names arrive lower-cased from
    /// `http::HeaderName`, but the needle comes from a rule expression that
    /// may be written in any case, so the comparison stays case-insensitive
    /// without allocating a lowercased copy per evaluation.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| &**v)
    }
}

/// Resolved value of a field at evaluation time.
#[derive(Debug, Clone)]
enum FieldValue<'a> {
    Str(&'a str),
    /// A value assembled for this evaluation (the joined `Cookie` jar).
    StrOwned(String),
    Num(i64),
    Bool(bool),
    Ip(Option<IpAddr>),
    Missing,
}

fn resolve_field<'a>(field: &Field, ctx: &'a EvalContext) -> FieldValue<'a> {
    match &field.kind {
        FieldKind::RequestPath => FieldValue::Str(ctx.path),
        FieldKind::RequestUriFull => FieldValue::Str(ctx.full_uri),
        FieldKind::RequestQuery => match ctx.full_uri.split_once('?') {
            Some((_, q)) => FieldValue::Str(q),
            None => FieldValue::Missing,
        },
        FieldKind::RequestMethod => FieldValue::Str(ctx.method),
        FieldKind::RequestBody => match ctx.body {
            Some(b) => FieldValue::Str(b),
            None => FieldValue::Missing,
        },
        FieldKind::Host => FieldValue::Str(ctx.host),
        FieldKind::UserAgent => FieldValue::Str(ctx.user_agent),
        FieldKind::IpSrc => FieldValue::Ip(ctx.parsed_ip),
        FieldKind::IpSrcCountry => match ctx.country_code {
            Some(c) => FieldValue::Str(c),
            None => FieldValue::Missing,
        },
        FieldKind::Ssl => FieldValue::Bool(ctx.ssl),
        FieldKind::WafScore => FieldValue::Num(ctx.waf_score as i64),
        FieldKind::WafScoreSqli => FieldValue::Num(ctx.waf_score_sqli as i64),
        FieldKind::WafScoreXss => FieldValue::Num(ctx.waf_score_xss as i64),
        FieldKind::WafScoreRce => FieldValue::Num(ctx.waf_score_rce as i64),
        FieldKind::RequestHeader => {
            let Some(name) = field.index.as_deref() else {
                return FieldValue::Missing;
            };
            // Several `Cookie` fields are one jar (RFC 9113 §8.2.3): join them
            // exactly the way the clearance-cookie reader does, so a rule
            // written against `http.cookie` sees every field instead of only
            // the first one. A single-field request stays byte-identical.
            if name.eq_ignore_ascii_case("cookie") {
                let mut joined: Option<String> = None;
                for (_, value) in ctx
                    .headers
                    .iter()
                    .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                {
                    match joined.as_mut() {
                        Some(buffer) => {
                            buffer.push_str("; ");
                            buffer.push_str(value);
                        },
                        None => joined = Some(value.clone()),
                    }
                }
                return match joined {
                    Some(joined) => FieldValue::StrOwned(joined),
                    None => FieldValue::Missing,
                };
            }
            match ctx.header(name) {
                Some(v) => FieldValue::Str(v),
                None => FieldValue::Missing,
            }
        },
        FieldKind::RequestCookie => {
            match field.index.as_deref().and_then(|n| ctx.cookie(n)) {
                Some(v) => FieldValue::Str(v),
                None => FieldValue::Missing,
            }
        },
        FieldKind::UploadExtension | FieldKind::Unknown(_) => {
            FieldValue::Missing
        },
    }
}

/// Evaluate `expr` against `ctx`. Unknown fields evaluate to `false` for
/// positive operators and `true` for negated ones, mirroring Cloudflare's
/// "missing field never matches" semantics.
pub fn evaluate(expr: &Expression, ctx: &EvalContext) -> bool {
    evaluate_with_uploads(expr, ctx, &OnceCell::new())
}

/// A deliberately uninspected body is unknown, not an empty string.
/// A negative body test cannot grant an allow or a denial. An independent
/// true branch of an OR still applies, regardless of operand order.
pub fn evaluate_without_body(expr: &Expression, ctx: &EvalContext) -> bool {
    fn headers(expr: &Expression, ctx: &EvalContext) -> Option<bool> {
        match expr {
            Expression::Field { field, .. }
                if matches!(
                    field.kind,
                    FieldKind::RequestBody | FieldKind::UploadExtension
                ) =>
            {
                None
            },
            Expression::Field { .. } => {
                evaluate_resolved(expr, ctx, &OnceCell::new())
            },
            Expression::Not(inner) => headers(inner, ctx).map(|v| !v),
            Expression::And(a, b) => match headers(a, ctx) {
                Some(false) => Some(false),
                Some(true) => headers(b, ctx),
                None => headers(b, ctx).filter(|v| !*v),
            },
            Expression::Or(a, b) => match headers(a, ctx) {
                Some(true) => Some(true),
                Some(false) => headers(b, ctx),
                None => headers(b, ctx).filter(|v| *v),
            },
        }
    }
    headers(expr, ctx) == Some(true)
}

/// Parse file metadata only if a positive file predicate is reached. Share
/// the result across all rules and both scoring contexts for this request.
pub(crate) fn evaluate_with_uploads(
    expr: &Expression,
    ctx: &EvalContext,
    uploads: &OnceCell<Vec<String>>,
) -> bool {
    evaluate_resolved(expr, ctx, uploads).unwrap_or(false)
}

fn evaluate_resolved(
    expr: &Expression,
    ctx: &EvalContext,
    uploads: &OnceCell<Vec<String>>,
) -> Option<bool> {
    Some(match expr {
        Expression::And(a, b) => {
            evaluate_resolved(a, ctx, uploads)?
                && evaluate_resolved(b, ctx, uploads)?
        },
        Expression::Or(a, b) => {
            evaluate_resolved(a, ctx, uploads)?
                || evaluate_resolved(b, ctx, uploads)?
        },
        Expression::Not(inner) => !evaluate_resolved(inner, ctx, uploads)?,
        Expression::Field {
            value: Value::IpGroup(_),
            ..
        } => return None,
        Expression::Field {
            field:
                Field {
                    kind: FieldKind::UploadExtension,
                    ..
                },
            value,
            ..
        } => {
            let names = uploads.get_or_init(|| {
                crate::normalize::uploads::extensions(
                    ctx.header("content-type").unwrap_or_default(),
                    ctx.body.unwrap_or_default(),
                )
            });
            names.iter().any(|name| match value {
                Value::Str(v) => name.eq_ignore_ascii_case(v),
                Value::Set(items) => {
                    items.iter().any(|v| name.eq_ignore_ascii_case(v))
                },
                _ => false,
            })
        },
        Expression::Field {
            field,
            operator,
            value,
        } => {
            let fv = resolve_field(field, ctx);
            apply_operator(&fv, *operator, value)
        },
    })
}

fn apply_operator(fv: &FieldValue<'_>, op: Operator, value: &Value) -> bool {
    // Missing fields satisfy only negated operators (Cloudflare semantics).
    if matches!(fv, FieldValue::Missing) {
        return op.is_negated();
    }

    // IP fields against CidrSet or single IP literal.
    if let FieldValue::Ip(Some(ip)) = fv {
        // A dual-stack listener reports an IPv4 client as `::ffff:a.b.c.d`;
        // every configured range and literal is compared in canonical form,
        // so the lookup is collapsed once here. `CidrSet` values are built by
        // `parse_cidr` / `resolve_ip_groups`, which already canonicalise.
        let ip = ip.to_canonical();
        let positive = match value {
            Value::CidrSet(nets) => nets.iter().any(|n| n.contains(&ip)),
            Value::Str(s) => match IpAddr::from_str(s) {
                Ok(a) => a.to_canonical() == ip,
                Err(_) => IpNet::from_str(s)
                    .map(|n| canonical_net(n).contains(&ip))
                    .unwrap_or(false),
            },
            Value::Set(items) => items.iter().any(|i| {
                IpAddr::from_str(i)
                    .map(|a| a.to_canonical() == ip)
                    .or_else(|_| {
                        IpNet::from_str(i)
                            .map(|n| canonical_net(n).contains(&ip))
                    })
                    .unwrap_or(false)
            }),
            _ => false,
        };
        return negate_if(op, positive);
    }
    if matches!(fv, FieldValue::Ip(None)) {
        return op.is_negated();
    }

    // Boolean fields.
    if let FieldValue::Bool(b) = fv {
        let b = *b;
        let expected = match value {
            Value::Bool(e) => *e,
            Value::Str(s) => s.eq_ignore_ascii_case("true"),
            Value::Num(n) => *n != 0,
            _ => false,
        };
        return negate_if(op, b == expected);
    }

    // Numeric fields.
    if let FieldValue::Num(n) = fv {
        let n = *n;
        match value {
            Value::Num(m) => {
                let m = *m;
                let positive = match op {
                    Operator::Eq | Operator::Ne => n == m,
                    Operator::Lt => n < m,
                    Operator::Le => n <= m,
                    Operator::Gt => n > m,
                    Operator::Ge => n >= m,
                    Operator::In | Operator::NotIn => n == m,
                    _ => false,
                };
                return negate_if(op, positive);
            },
            Value::Str(s) => {
                if let Ok(m) = i64::from_str(s) {
                    return apply_operator(
                        &FieldValue::Num(n),
                        op,
                        &Value::Num(m),
                    );
                }
                return op.is_negated();
            },
            Value::Set(items) => {
                let ns = n.to_string();
                let positive = items.contains(&ns);
                return negate_if(op, positive);
            },
            _ => return op.is_negated(),
        }
    }

    // String fields.
    let raw = match fv {
        FieldValue::Str(s) => *s,
        FieldValue::StrOwned(s) => s.as_str(),
        _ => return op.is_negated(),
    };

    match (op, value) {
        (Operator::Eq, Value::Str(v)) => raw == v,
        (Operator::Ne, Value::Str(v)) => raw != v,
        (Operator::Contains, Value::Str(v)) => raw.contains(v.as_str()),
        (Operator::NotContains, Value::Str(v)) => !raw.contains(v.as_str()),
        (Operator::StartsWith, Value::Str(v)) => raw.starts_with(v.as_str()),
        (Operator::EndsWith, Value::Str(v)) => raw.ends_with(v.as_str()),
        (Operator::Matches, Value::Regex(re, _)) => re.is_match(raw),
        (Operator::NotMatches, Value::Regex(re, _)) => !re.is_match(raw),
        (Operator::In, Value::Set(items)) => items.iter().any(|i| i == raw),
        (Operator::NotIn, Value::Set(items)) => !items.iter().any(|i| i == raw),
        (Operator::In, Value::Str(v)) => raw == v,
        (Operator::NotIn, Value::Str(v)) => raw != v,
        (Operator::Lt, Value::Str(v)) => raw < v.as_str(),
        (Operator::Le, Value::Str(v)) => raw <= v.as_str(),
        (Operator::Gt, Value::Str(v)) => raw > v.as_str(),
        (Operator::Ge, Value::Str(v)) => raw >= v.as_str(),
        (Operator::Eq, Value::Num(n)) => {
            raw.parse::<i64>().map(|m| m == *n).unwrap_or(false)
        },
        (Operator::Ne, Value::Num(n)) => {
            raw.parse::<i64>().map(|m| m != *n).unwrap_or(true)
        },
        (Operator::Lt, Value::Num(n)) => {
            raw.parse::<i64>().map(|m| m < *n).unwrap_or(false)
        },
        (Operator::Le, Value::Num(n)) => {
            raw.parse::<i64>().map(|m| m <= *n).unwrap_or(false)
        },
        (Operator::Gt, Value::Num(n)) => {
            raw.parse::<i64>().map(|m| m > *n).unwrap_or(false)
        },
        (Operator::Ge, Value::Num(n)) => {
            raw.parse::<i64>().map(|m| m >= *n).unwrap_or(false)
        },
        (Operator::Eq, Value::Bool(b)) => {
            raw.parse::<bool>().map(|x| x == *b).unwrap_or(false)
        },
        _ => false,
    }
}

fn negate_if(op: Operator, positive: bool) -> bool {
    match op {
        Operator::Eq
        | Operator::In
        | Operator::Contains
        | Operator::Matches
        | Operator::StartsWith
        | Operator::EndsWith
        | Operator::Lt
        | Operator::Le
        | Operator::Gt
        | Operator::Ge => positive,
        Operator::Ne
        | Operator::NotIn
        | Operator::NotContains
        | Operator::NotMatches => !positive,
    }
}

impl Expression {
    /// A conservative header-only check for opting in to upload inspection.
    /// Only rule predicates on the normalized path and method can prove a
    /// scope is irrelevant. The full engine still evaluates the actual rule.
    pub fn may_match_upload(&self, method: &str, path: &str) -> bool {
        match self {
            Self::And(a, b) => {
                a.may_match_upload(method, path)
                    && b.may_match_upload(method, path)
            },
            Self::Or(a, b) => {
                a.may_match_upload(method, path)
                    || b.may_match_upload(method, path)
            },
            Self::Field {
                field,
                operator,
                value,
            } => {
                let s = match field.kind {
                    FieldKind::RequestPath => path,
                    FieldKind::RequestMethod => method,
                    _ => return true,
                };
                apply_operator(&FieldValue::Str(s), *operator, value)
            },
            Self::Not(_) => true,
        }
    }
}
