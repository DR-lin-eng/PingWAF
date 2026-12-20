//! Cloudflare-style expression parser and evaluator.
//!
//! Grammar (recursive descent):
//!
//! ```text
//! expr     := or_expr
//! or_expr  := and_expr ("or" and_expr)*
//! and_expr := unary ("and" unary)*
//! unary    := "not" unary | primary
//! primary  := "(" expr ")" | comparison
//! comparison := field op value
//! field    := IDENT ( "[" STRING "]" )?
//! op       := "eq" | "ne" | "contains" | "not contains" | "matches" | "not matches"
//!           | "in" | "not in" | "starts_with" | "ends_with"
//!           | "lt" | "gt" | "le" | "ge"
//! value    := STRING | NUMBER | BOOL | "{" (STRING|NUMBER)+ "}"
//! ```

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Configuration-controlled expressions are untrusted input: bound both the
/// source size and the AST shape before recursive descent/evaluation.
const MAX_EXPRESSION_LEN: usize = 16 * 1024;
const MAX_EXPRESSION_TOKENS: usize = 512;
const MAX_EXPRESSION_DEPTH: usize = 64;
mod evaluation;
mod parser;
#[cfg(test)]
mod tests;

pub(crate) use evaluation::evaluate_with_uploads;
pub use evaluation::{evaluate, evaluate_without_body, EvalContext};
use parser::canonical_net;
pub use parser::parse_expression;

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Expression {
    Field {
        field: Field,
        operator: Operator,
        value: Value,
    },
    And(Box<Expression>, Box<Expression>),
    Or(Box<Expression>, Box<Expression>),
    Not(Box<Expression>),
}

impl Expression {
    pub fn uses_upload_extension(&self) -> bool {
        match self {
            Self::Field { field, .. } => {
                field.kind == FieldKind::UploadExtension
            },
            Self::And(a, b) | Self::Or(a, b) => {
                a.uses_upload_extension() || b.uses_upload_extension()
            },
            Self::Not(inner) => inner.uses_upload_extension(),
        }
    }

    /// Resolve named IP group references using the enabled groups supplied by
    /// the caller. A missing key is an error so stale/disabled references
    /// cannot silently change the meaning of a rate-limit rule.
    pub fn resolve_ip_groups(
        &mut self,
        groups: &HashMap<String, Vec<String>>,
    ) -> Result<()> {
        fn resolve(
            expression: &mut Expression,
            groups: &HashMap<String, Vec<String>>,
        ) -> Result<()> {
            match expression {
                Expression::Field { value, .. } => {
                    if let Value::IpGroup(key) = value {
                        let ranges = groups.get(key).ok_or_else(|| {
                            anyhow!(
                                "referenced IP group {:?} is unavailable",
                                key
                            )
                        })?;
                        let mut nets = Vec::with_capacity(ranges.len());
                        for range in ranges {
                            // Same normalisation as `parse_cidr`: a range
                            // written in the IPv4-mapped form is the IPv4
                            // network it stands for, which is what the
                            // canonicalised client address is compared to.
                            let net = IpNet::from_str(range)
                                .map(canonical_net)
                                .or_else(|_| {
                                    IpAddr::from_str(range).map(|ip| {
                                        IpNet::from(ip.to_canonical())
                                    })
                                })
                                .map_err(|_| {
                                    anyhow!("IP group {:?} contains invalid range {:?}", key, range)
                                })?;
                            nets.push(net);
                        }
                        *value = Value::CidrSet(nets);
                    }
                },
                Expression::And(left, right) | Expression::Or(left, right) => {
                    resolve(left, groups)?;
                    resolve(right, groups)?;
                },
                Expression::Not(inner) => resolve(inner, groups)?,
            }
            Ok(())
        }

        resolve(self, groups)
    }

    /// Group keys referenced by this expression before resolution.
    pub fn ip_group_keys(&self) -> Vec<&str> {
        fn collect<'a>(expr: &'a Expression, keys: &mut Vec<&'a str>) {
            match expr {
                Expression::Field {
                    value: Value::IpGroup(key),
                    ..
                } => {
                    keys.push(key);
                },
                Expression::Field { .. } => {},
                Expression::And(left, right) | Expression::Or(left, right) => {
                    collect(left, keys);
                    collect(right, keys);
                },
                Expression::Not(inner) => collect(inner, keys),
            }
        }

        let mut keys = Vec::new();
        collect(self, &mut keys);
        keys
    }

    /// Names of the referenced fields that no request provides.
    ///
    /// Parsing accepts them so the data plane keeps loading rules stored
    /// before the control plane checked, but such a comparison is constant:
    /// false, or true under a negated operator. Writers should reject them.
    pub fn unknown_fields(&self) -> Vec<&str> {
        let mut names = Vec::new();
        self.collect_unknown_fields(&mut names);
        names
    }

    fn collect_unknown_fields<'a>(&'a self, names: &mut Vec<&'a str>) {
        match self {
            Expression::Field { field, .. } => {
                if let FieldKind::Unknown(name) = &field.kind {
                    if !names.contains(&name.as_str()) {
                        names.push(name);
                    }
                }
            },
            Expression::And(left, right) | Expression::Or(left, right) => {
                left.collect_unknown_fields(names);
                right.collect_unknown_fields(names);
            },
            Expression::Not(inner) => inner.collect_unknown_fields(names),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub kind: FieldKind,
    /// Header / cookie name when `kind` is `RequestHeader` (or similar).
    pub index: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    RequestPath,
    RequestUriFull,
    RequestQuery,
    RequestMethod,
    RequestHeader,
    RequestCookie,
    RequestBody,
    UploadExtension,
    Host,
    IpSrc,
    IpSrcCountry,
    WafScore,
    WafScoreSqli,
    WafScoreXss,
    WafScoreRce,
    Ssl,
    UserAgent,
    Unknown(String),
}

impl FieldKind {
    fn from_path(path: &str) -> Self {
        // Case-insensitive lookup against the canonical field names.
        let lower = path.to_ascii_lowercase();
        match lower.as_str() {
            "http.request.uri.path" | "request.path" | "uri.path" => {
                FieldKind::RequestPath
            },
            "http.request.uri.full" | "http.request.uri" | "request.uri" => {
                FieldKind::RequestUriFull
            },
            "http.request.uri.query"
            | "request.query"
            | "http.request.uri.args" => FieldKind::RequestQuery,
            "http.request.method" | "request.method" => {
                FieldKind::RequestMethod
            },
            "http.request.headers" | "http.request.header" => {
                FieldKind::RequestHeader
            },
            "http.request.cookies" | "http.request.cookie" => {
                FieldKind::RequestCookie
            },
            "http.request.body.file_ext" => FieldKind::UploadExtension,
            "http.request.body" | "request.body" => FieldKind::RequestBody,
            "http.host" | "host" => FieldKind::Host,
            "ip.src" | "client.ip" => FieldKind::IpSrc,
            "ip.src.country" | "geo.country" => FieldKind::IpSrcCountry,
            "cf.waf.score" | "waf.score" => FieldKind::WafScore,
            "cf.waf.score.sqli" | "waf.score.sqli" => FieldKind::WafScoreSqli,
            "cf.waf.score.xss" | "waf.score.xss" => FieldKind::WafScoreXss,
            "cf.waf.score.rce" | "waf.score.rce" => FieldKind::WafScoreRce,
            "ssl" | "https" => FieldKind::Ssl,
            "user_agent" | "http.user_agent" | "http.useragent" => {
                FieldKind::UserAgent
            },
            other => FieldKind::Unknown(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Eq,
    Ne,
    Contains,
    NotContains,
    Matches,
    NotMatches,
    In,
    NotIn,
    StartsWith,
    EndsWith,
    Lt,
    Gt,
    Le,
    Ge,
}

impl Operator {
    fn is_negated(self) -> bool {
        matches!(
            self,
            Operator::Ne
                | Operator::NotContains
                | Operator::NotMatches
                | Operator::NotIn
        )
    }
}

#[derive(Clone)]
pub enum Value {
    Str(String),
    Num(i64),
    Bool(bool),
    Set(Vec<String>),
    /// Set of CIDRs, produced when an `in {...}` value is bound to an IP field.
    CidrSet(Vec<IpNet>),
    /// Stable key of a named IP group, resolved against the active config at evaluation time.
    IpGroup(String),
    /// Compiled regex plus the original pattern (kept for Debug / logging).
    Regex(Box<Regex>, String),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Str(s) => write!(f, "Str({:?})", s),
            Value::Num(n) => write!(f, "Num({})", n),
            Value::Bool(b) => write!(f, "Bool({})", b),
            Value::Set(v) => f.debug_tuple("Set").field(v).finish(),
            Value::CidrSet(v) => f.debug_tuple("CidrSet").field(v).finish(),
            Value::IpGroup(key) => f.debug_tuple("IpGroup").field(key).finish(),
            Value::Regex(_, p) => write!(f, "Regex({:?})", p),
        }
    }
}
