//! High-confidence signatures for accidental server diagnostics. The caller
//! supplies a bounded plaintext buffer and receives only a fixed category.

use regex::bytes::{RegexSet, RegexSetBuilder};
use std::sync::LazyLock;

const CATEGORIES: [&str; 5] = ["sql", "php", "python", "jvm", "dotnet"];
static ERRORS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSetBuilder::new([
        concat!(
            r"\b(?:SQLSTATE\s*\[[A-Z0-9]{5}\]|you have an error in your SQL syntax|",
            r"(?:mysqli?_?(?:query|connect|fetch_\w+)|pg_query|pg_connect)\s*\([^)]{0,80}\)\s*:\s*(?:warning|error|access denied|supplied argument|unable to connect)|",
            r"(?:mysqli_sql_exception|PDOException|Npgsql\.\w*Exception|org\.postgresql\.util\.PSQLException|",
            r"java\.sql\.\w*Exception|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|",
            r"System\.Data\.SqlClient\.SqlException|SQLite(?:3::|_)(?:SQLException|ERROR|Exception))\b|",
            r"ORA-[0-9]{5}\s*:|PostgreSQL (?:query failed|error)\s*:|",
            r"(?:ERROR|FATAL):\s+(?:syntax error at or near|relation [^\r\n]{1,100} does not exist|",
            r"column [^\r\n]{1,100} does not exist|password authentication failed for user)|",
            r"(?:sqlite3|psycopg2|pymysql\.err)\.\w*Error\s*:|",
            r"(?:mysql|mariadb) server version for the right syntax to use)"
        ),
        concat!(
            r"(?:\bPHP\s+(?:Fatal error|Parse error|Warning|Notice|Deprecated|Recoverable fatal error)\s*:|",
            r"\b(?:Fatal error|Parse error|Warning|Notice|Deprecated|Strict Standards)\s*:",
            r"[^\x00]{0,512}?\.(?:php[0-9]?|phtml|inc)(?:\s+on line\s+\d+|:\d+|\(\d+\))|",
            r"\bUncaught (?:Error|Exception|TypeError|ErrorException)\s*:[^\x00]{0,384}\.php:\d+|",
            r"\bStack trace:\s*#0\s+[^\r\n]{1,256}\.php\(\d+\))"
        ),
        r"Traceback \(most recent call last\):(?:\s|\\n|\\r)*File\s+.{1,256}\.py.{1,8}line\s+\d+",
        r"(?:java\.lang\.\w+Exception|javax\.servlet\.ServletException|org\.springframework\.[\w.]+Exception)(?:[^\x00]{0,512})\bat [\w.$]+\([\w$]+\.java:\d+\)",
        r"(?:Server Error in .{1,100} Application\.|System\.[\w.]+Exception:\s*[^\x00]{0,384}\bat [\w.]+\()",
    ]).case_insensitive(true).unicode(false).build().expect("static error signatures")
});

fn category(raw: &[u8]) -> Option<&'static str> {
    ERRORS
        .matches(raw)
        .into_iter()
        .next()
        .map(|i| CATEGORIES[i])
}

/// PHP's HTML error renderer wraps individual words, paths and line numbers
/// in bold tags. Strip only its common presentation tags for a second pass.
pub fn detect(raw: &[u8]) -> Option<&'static str> {
    if let Some(c) = category(raw) {
        return Some(c);
    }
    if !raw.contains(&b'<') {
        return None;
    }
    let mut plain = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'<' {
            if let Some(tag) = [
                b"<b>".as_slice(),
                b"</b>",
                b"<strong>",
                b"</strong>",
                b"<i>",
                b"</i>",
                b"<br>",
                b"<br/>",
                b"<br />",
            ]
            .iter()
            .find(|tag| {
                rest.get(..tag.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(tag))
            }) {
                if tag.len() >= 3 && tag[1..3].eq_ignore_ascii_case(b"br") {
                    plain.push(b' ')
                }
                rest = &rest[tag.len()..];
                continue;
            }
        }
        plain.push(b);
        rest = tail;
    }
    category(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognizes_framework_diagnostics_not_keywords() {
        for (text, kind) in [
            ("SQLSTATE[42S02]: Base table not found","sql"),
            ("ERROR: syntax error at or near a token","sql"),
            ("You have an error in your SQL syntax; check the manual", "sql"),
            ("ORA-00904: invalid identifier","sql"),
            ("<b>Warning</b>: undefined variable in <b>/srv/index.php</b> on line <b>8</b>", "php"),
            ("PHP Parse error: unexpected keyword", "php"),
            ("Fatal error: Uncaught Error in /var/app.php:42","php"),
            ("Traceback (most recent call last):\n  File \"/srv/app.py\", line 4", "python"),
            ("java.lang.NullPointerException\n at demo.Main.run(Main.java:23)", "jvm"),
            ("System.InvalidOperationException: error\n   at Example.Page.Run()", "dotnet"),
        ] {
            assert_eq!(detect(text.as_bytes()),Some(kind),"{text}");
        }
        for text in [
            "SQL error codes",
            "PHP 8 support and error handling",
            "Warning: retry later",
            "not found",
            "Help with SQLSTATE errors",
            "Traceback",
            "POST /a.php HTTP/1.1",
        ] {
            assert_eq!(detect(text.as_bytes()), None, "{text}");
        }
    }
}
