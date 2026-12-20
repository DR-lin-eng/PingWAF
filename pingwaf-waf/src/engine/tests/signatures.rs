use super::*;

#[test]
fn blocks_sqli_in_query() {
    let e = engine();
    let v = e.inspect(&req("GET", "/api/users", "id=1' OR 1=1 --"));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
    assert!(v.score > 0);
    assert!(!v.matched_rules.is_empty());
}

#[test]
fn blocks_union_select() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/api/users",
        "id=1 UNION SELECT username, password FROM users",
    ));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}

#[test]
fn blocks_xss_script() {
    let e = engine();
    let v = e.inspect(&req("GET", "/search", "q=<script>alert(1)</script>"));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}

#[test]
fn blocks_xss_onerror() {
    let e = engine();
    let v = e.inspect(&req("GET", "/search", "q=<img src=x onerror=alert(1)>"));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}

#[test]
fn blocks_path_traversal() {
    let e = engine();
    let v = e.inspect(&req("GET", "/files", "p=../../etc/passwd"));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}

#[test]
fn blocks_double_encoded_traversal() {
    let e = engine();
    let v = e.inspect(&req(
        "GET",
        "/files",
        "p=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
    ));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}

#[test]
fn blocks_command_injection() {
    let e = engine();
    let v = e.inspect(&req("GET", "/api", "cmd=;cat /etc/passwd"));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}

#[test]
fn blocks_command_substitution() {
    let e = engine();
    let v = e.inspect(&req("GET", "/api", "cmd=$(whoami)"));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}

#[test]
fn blocks_ssrf_metadata() {
    let e = engine();
    let v =
        e.inspect(&req("GET", "/proxy", "url=http://169.254.169.254/latest/"));
    assert!(matches!(v.action, WafAction::Block | WafAction::Monitor));
}
