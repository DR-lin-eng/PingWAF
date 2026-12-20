//! Tokenization and bounded recursive-descent parsing.
use super::*;
use regex::RegexBuilder;
use std::sync::{Mutex, OnceLock};
use tracing::warn;

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Num(i64),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Eof,
}

fn tokenize(input: &str) -> Result<Vec<Token>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(16);
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            },
            b')' => {
                out.push(Token::RParen);
                i += 1;
            },
            b'[' => {
                out.push(Token::LBracket);
                i += 1;
            },
            b']' => {
                out.push(Token::RBracket);
                i += 1;
            },
            b'{' => {
                out.push(Token::LBrace);
                i += 1;
            },
            b'}' => {
                out.push(Token::RBrace);
                i += 1;
            },
            b'"' | b'\'' => {
                let quote = c;
                let mut j = i + 1;
                let mut buf = String::new();
                let mut closed = false;
                while j < bytes.len() {
                    let b = bytes[j];
                    if b == b'\\' && j + 1 < bytes.len() {
                        let esc = bytes[j + 1];
                        match esc {
                            b'n' => buf.push('\n'),
                            b't' => buf.push('\t'),
                            b'r' => buf.push('\r'),
                            b'\\' => buf.push('\\'),
                            b'"' => buf.push('"'),
                            b'\'' => buf.push('\''),
                            // Unknown escape: preserve verbatim so users can
                            // write regex like `\.` without doubling.
                            _ => {
                                buf.push('\\');
                                let w = utf8_width(esc);
                                buf.push_str(&input[j + 1..j + 1 + w]);
                                j += 1 + w;
                                continue;
                            },
                        }
                        j += 2;
                        continue;
                    }
                    if b == quote {
                        closed = true;
                        j += 1;
                        break;
                    }
                    // Bytes may be part of a multi-byte UTF-8 char; copy via str slice.
                    let width = utf8_width(b);
                    buf.push_str(&input[j..j + width]);
                    j += width;
                }
                if !closed {
                    bail!("unterminated string literal in expression");
                }
                out.push(Token::Str(buf));
                i = j;
            },
            b'-' if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let s = &input[start..i];
                let n = i64::from_str(s)
                    .map_err(|e| anyhow!("invalid number {:?}: {}", s, e))?;
                out.push(Token::Num(n));
            },
            // Word: alphanumeric plus the punctuation that can appear inside
            // dotted field paths (`http.request.uri.path`), CIDR literals
            // (`10.0.0.0/8`) and IPv6 addresses (`2001:db8::/32`). We try to
            // parse the result as an integer first so plain numbers stay
            // `Token::Num`.
            b if b.is_ascii_alphanumeric() || b == b'_' => {
                let start = i;
                while i < bytes.len() {
                    let c2 = bytes[i];
                    if c2.is_ascii_alphanumeric()
                        || c2 == b'_'
                        || c2 == b'.'
                        || c2 == b'/'
                        || c2 == b':'
                    {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let word = &input[start..i];
                if let Ok(n) = i64::from_str(word) {
                    out.push(Token::Num(n));
                } else {
                    out.push(Token::Ident(word.to_string()));
                }
            },
            other => {
                bail!("unexpected character {:?} in expression", other as char)
            },
        }
    }
    out.push(Token::Eof);
    Ok(out)
}

fn utf8_width(b: u8) -> usize {
    match b {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_EXPRESSION_DEPTH {
            self.depth -= 1;
            bail!("expression nesting exceeds {MAX_EXPRESSION_DEPTH} levels");
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> &Token {
        self.toks.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn next(&mut self) -> Token {
        let t = self.toks.get(self.pos).cloned().unwrap_or(Token::Eof);
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn expect_ident(&mut self) -> Result<String> {
        match self.next() {
            Token::Ident(s) => Ok(s),
            other => bail!("expected identifier, got {:?}", other),
        }
    }

    fn parse_or(&mut self) -> Result<Expression> {
        let mut lhs = self.parse_and()?;
        while let Token::Ident(s) = self.peek().clone() {
            if s.eq_ignore_ascii_case("or") {
                self.next();
                let rhs = self.parse_and()?;
                lhs = Expression::Or(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expression> {
        let mut lhs = self.parse_unary()?;
        while let Token::Ident(s) = self.peek().clone() {
            if s.eq_ignore_ascii_case("and") {
                self.next();
                let rhs = self.parse_unary()?;
                lhs = Expression::And(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expression> {
        if let Token::Ident(s) = self.peek().clone() {
            if s.eq_ignore_ascii_case("not") {
                // Disambiguate `not <expr>` from `field not contains "x"`:
                // if `not` is followed by another operator keyword we leave it
                // for the comparison parser. Here we are at the start of a
                // clause, so it must be unary.
                self.next();
                self.enter()?;
                let inner = self.parse_unary()?;
                self.leave();
                if inner.uses_upload_extension() {
                    bail!("a file extension match cannot be negated before the body arrives");
                }
                return Ok(Expression::Not(Box::new(inner)));
            }
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expression> {
        match self.peek().clone() {
            Token::LParen => {
                self.next();
                self.enter()?;
                let e = self.parse_or()?;
                self.leave();
                if self.next() != Token::RParen {
                    bail!("expected ')' in expression");
                }
                Ok(e)
            },
            Token::Ident(_) => self.parse_comparison(),
            other => bail!("unexpected token {:?} in expression", other),
        }
    }

    fn parse_comparison(&mut self) -> Result<Expression> {
        let path = self.expect_ident()?;
        let mut kind = FieldKind::from_path(&path);
        let mut index = None;
        // Console field aliases that denote a specific request header.
        if let FieldKind::Unknown(name) = &kind {
            match name.as_str() {
                "http.referer" => {
                    kind = FieldKind::RequestHeader;
                    index = Some("referer".to_string());
                },
                "http.cookie" => {
                    kind = FieldKind::RequestHeader;
                    index = Some("cookie".to_string());
                },
                _ => {},
            }
        }
        if self.peek() == &Token::LBracket {
            self.next();
            match self.next() {
                Token::Str(s) => index = Some(s),
                other => bail!("expected string after '[', got {:?}", other),
            }
            if self.next() != Token::RBracket {
                bail!("expected ']' after header name");
            }
        }
        let field = Field {
            kind: kind.clone(),
            index: index.clone(),
        };

        let operator = self.parse_operator()?;
        let value = self.parse_value(&field.kind, operator)?;
        if field.kind == FieldKind::UploadExtension {
            let valid = |s: &str| {
                !s.is_empty()
                    && s.len() <= 32
                    && s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
                    })
            };
            let supported = match (operator, &value) {
                (Operator::Eq, Value::Str(v)) => valid(v),
                (Operator::In, Value::Set(items)) => {
                    (1..=64).contains(&items.len())
                        && items.iter().all(|x| valid(x))
                },
                _ => false,
            };
            if field.index.is_some() || !supported {
                bail!("http.request.body.file_ext requires eq or in with 1–64 extensions without dots");
            }
        }
        Ok(Expression::Field {
            field,
            operator,
            value,
        })
    }

    fn parse_operator(&mut self) -> Result<Operator> {
        let tok = self.next();
        let word = match tok {
            Token::Ident(s) => s,
            other => bail!("expected operator, got {:?}", other),
        };
        let lower = word.to_ascii_lowercase();
        let op = match lower.as_str() {
            "eq" | "=" | "==" => Operator::Eq,
            "ne" | "neq" | "!=" => Operator::Ne,
            "contains" => Operator::Contains,
            "not_contains" => Operator::NotContains,
            "matches" => Operator::Matches,
            "in" => Operator::In,
            "starts_with" | "startswith" => Operator::StartsWith,
            "ends_with" | "endswith" => Operator::EndsWith,
            "lt" | "<" => Operator::Lt,
            "gt" | ">" => Operator::Gt,
            "le" | "<=" => Operator::Le,
            "ge" | ">=" => Operator::Ge,
            "not" => {
                // Two-word operator: `not contains`, `not in`, `not matches`.
                let next = match self.next() {
                    Token::Ident(s) => s.to_ascii_lowercase(),
                    other => {
                        bail!("expected operator after 'not', got {:?}", other)
                    },
                };
                match next.as_str() {
                    "contains" => Operator::NotContains,
                    "in" => Operator::NotIn,
                    "matches" => Operator::NotMatches,
                    other => {
                        bail!("unsupported negated operator 'not {}'", other)
                    },
                }
            },
            other => bail!("unknown operator '{}'", other),
        };
        Ok(op)
    }

    fn parse_value(&mut self, kind: &FieldKind, op: Operator) -> Result<Value> {
        // Named IP groups are only valid as the RHS of an IP-source membership
        // comparison. Keep the key as an AST value so it can be resolved
        // against the site's IP-group snapshot during compilation.
        if let Token::Ident(name) = self.peek().clone() {
            if name.eq_ignore_ascii_case("ip.src.group") {
                if !matches!(kind, FieldKind::IpSrc)
                    || !matches!(op, Operator::In | Operator::NotIn)
                {
                    bail!("ip.src.group() is only valid with 'ip.src in' or 'ip.src not in'");
                }
                self.next();
                if self.next() != Token::LParen {
                    bail!("expected '(' after ip.src.group");
                }
                let key = match self.next() {
                    Token::Str(key) if !key.trim().is_empty() => key,
                    Token::Str(_) => bail!("IP group key must not be empty"),
                    other => {
                        bail!("expected a quoted IP group key, got {:?}", other)
                    },
                };
                if self.next() != Token::RParen {
                    bail!("expected ')' after IP group key");
                }
                return Ok(Value::IpGroup(key));
            }
        }

        match self.next() {
            Token::Str(s) => finish_scalar(kind, op, Value::Str(s)),
            Token::Num(n) => finish_scalar(kind, op, Value::Num(n)),
            Token::Ident(s) => {
                // Allow bare booleans (`ssl eq true`).
                let lower = s.to_ascii_lowercase();
                let v = match lower.as_str() {
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    _ => Value::Str(s),
                };
                finish_scalar(kind, op, v)
            },
            Token::LBrace => {
                let mut items: Vec<Value> = Vec::new();
                loop {
                    match self.peek().clone() {
                        Token::RBrace => {
                            self.next();
                            break;
                        },
                        Token::Eof => bail!(
                            "unterminated set literal (missing closing brace)"
                        ),
                        _ => {},
                    }
                    match self.next() {
                        Token::Str(s) => items.push(Value::Str(s)),
                        Token::Num(n) => items.push(Value::Num(n)),
                        Token::Ident(s) => items.push(Value::Str(s)),
                        other => {
                            bail!("unexpected token {:?} inside set", other)
                        },
                    }
                }
                let value = if matches!(kind, FieldKind::IpSrc)
                    && matches!(
                        op,
                        Operator::In
                            | Operator::NotIn
                            | Operator::Eq
                            | Operator::Ne
                    ) {
                    let mut cidrs = Vec::with_capacity(items.len());
                    for it in &items {
                        if let Value::Str(s) = it {
                            cidrs.push(parse_cidr(s)?);
                        }
                    }
                    Value::CidrSet(cidrs)
                } else {
                    let strs = items
                        .into_iter()
                        .map(|v| match v {
                            Value::Str(s) => s,
                            Value::Num(n) => n.to_string(),
                            Value::Bool(b) => b.to_string(),
                            _ => String::new(),
                        })
                        .collect();
                    Value::Set(strs)
                };
                Ok(value)
            },
            other => bail!("expected value, got {:?}", other),
        }
    }
}

fn finish_scalar(kind: &FieldKind, op: Operator, v: Value) -> Result<Value> {
    if matches!(op, Operator::Matches | Operator::NotMatches) {
        let pattern = match &v {
            Value::Str(s) => s.clone(),
            other => {
                bail!("'matches' requires a string pattern, got {:?}", other)
            },
        };
        // `regex`'s default size limit is far above what a WAF rule needs.
        // Cap the compiled automaton so one pathological operator/pattern
        // cannot pin tens of MB per profile. A pattern that genuinely needs
        // more falls back to the old constructor; this keeps existing rule
        // semantics instead of silently dropping the rule.
        const MAX_REGEX_SIZE: usize = 4 * 1024 * 1024;
        let re = match RegexBuilder::new(&pattern)
            .size_limit(MAX_REGEX_SIZE)
            .dfa_size_limit(MAX_REGEX_SIZE)
            .build()
        {
            Ok(re) => re,
            Err(err) => {
                warn!(
                    pattern = %pattern,
                    error = %err,
                    "regex exceeded the WAF size limit; using the default builder"
                );
                Regex::new(&pattern)?
            },
        };
        return Ok(Value::Regex(Box::new(re), pattern));
    }
    if matches!(kind, FieldKind::IpSrc)
        && matches!(
            op,
            Operator::Eq | Operator::Ne | Operator::In | Operator::NotIn
        )
    {
        if let Value::Str(s) = &v {
            return Ok(Value::CidrSet(vec![parse_cidr(s)?]));
        }
    }
    Ok(v)
}

fn parse_cidr(s: &str) -> Result<IpNet> {
    if let Ok(net) = IpNet::from_str(s) {
        return Ok(canonical_net(net));
    }
    if let Ok(addr) = IpAddr::from_str(s) {
        return Ok(IpNet::from(addr.to_canonical()));
    }
    bail!("invalid IP or CIDR: {:?}", s)
}

/// An IPv4-mapped prefix is the IPv4 network it stands for.
///
/// `::ffff:192.168.1.0/120` is `192.168.1.0/24`. The client address this
/// matcher compares (`ip.src`) is canonicalised the same way — see
/// [`IpAddr::to_canonical`] in [`apply_operator`] — and an [`IpNet`] never
/// contains an address of the other family, so a configured prefix written in
/// the mapped form has to be stored as the IPv4 network or it matches
/// nothing. A prefix shorter than 96 also holds addresses that are not
/// mapped, and stays IPv6. An IPv4 network is returned as it was written.
///
/// Keep this in sync with the other copies of `canonical_net` in the tree;
/// the `< 96` guard is load-bearing (a shorter prefix also covers non-mapped
/// addresses).
pub(super) fn canonical_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else {
        return net;
    };
    if v6.prefix_len() < 96 {
        return net;
    }
    let Some(addr) = v6.network().to_ipv4_mapped() else {
        return net;
    };
    // 96..=128 minus 96 is 0..=32, which an IPv4 prefix accepts.
    IpNet::V4(
        ipnet::Ipv4Net::new(addr, v6.prefix_len() - 96)
            .expect("mapped prefix is 0..=32"),
    )
}

/// Compiling an expression also builds its regex automata. Control-plane
/// pushes often carry the same custom rule to many sites, so cache the
/// immutable AST by expression text (never by rule id/name) to avoid
/// re-parsing and rebuilding regexes per site. The cache is cleared when it
/// reaches the cap rather than growing with config churn.
const MAX_CACHED_EXPRESSIONS: usize = 512;

fn expression_cache() -> &'static Mutex<HashMap<String, Expression>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Expression>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Parse a Cloudflare-style expression string.
pub fn parse_expression(input: &str) -> Result<Expression> {
    if input.len() > MAX_EXPRESSION_LEN {
        bail!(
            "expression length {} exceeds {MAX_EXPRESSION_LEN} bytes",
            input.len()
        );
    }
    let cache = expression_cache();
    {
        let cache = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(expression) = cache.get(input) {
            return Ok(expression.clone());
        }
    }

    let toks = tokenize(input)?;
    if toks.len() > MAX_EXPRESSION_TOKENS {
        bail!(
            "expression has {} tokens, maximum is {MAX_EXPRESSION_TOKENS}",
            toks.len()
        );
    }
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
    };
    let e = p.parse_or()?;
    if p.peek() != &Token::Eof {
        bail!("trailing tokens after expression at position {}", p.pos);
    }

    let mut cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if cache.len() >= MAX_CACHED_EXPRESSIONS {
        cache.clear();
    }
    cache.insert(input.to_string(), e.clone());
    Ok(e)
}
