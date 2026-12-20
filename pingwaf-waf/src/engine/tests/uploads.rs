use super::*;
use flate2::{write::GzEncoder, Compression};
use std::io::Write;

fn multipart() -> RequestData {
    let mut request = req("POST", "/upload", "");
    request.headers.push((
        "Content-Type".into(),
        "multipart/form-data; boundary=example".into(),
    ));
    request.body=Some(bytes::Bytes::from_static(
        b"--example\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nprivate-test-marker\r\n--example\r\nContent-Disposition: form-data; name=\"file\"; filename=\"private-name.JSP\"\r\n\r\nsample\r\n--example--\r\n"
    ));
    request
}

fn policy() -> WafEngine {
    let file=CompiledRule::compile("files","Upload extensions",r#"http.request.uri.path eq "/upload" and http.request.body.file_ext in {"jsp" "php"}"#,RuleAction::Block,4,vec![]).unwrap();
    let content = CompiledRule::compile(
        "content",
        "Payload",
        r#"http.request.body contains "private-test-marker""#,
        RuleAction::Block,
        4,
        vec![],
    )
    .unwrap();
    WafEngine::new(&WafEngineConfig {
        rules: vec![file, content],
        monitor_custom_rules: ["files".to_owned()].into_iter().collect(),
        inspection_deadline: Duration::ZERO,
        ..Default::default()
    })
}

#[test]
fn monitoring_extensions_does_not_activate_unrelated_body_rules() {
    let engine = policy();
    let r = multipart();
    let metadata = engine.inspect_upload_metadata(&r);
    assert_eq!(metadata.action, WafAction::Monitor);
    assert_eq!(metadata.matched_rules, ["files"]);
    assert!(metadata.details.contains("surface=body"));
    assert!(!metadata.details.contains("private-name"));
    let full = engine.inspect(&r);
    assert_eq!(full.action, WafAction::Block);
    assert_eq!(full.enforced_rule_id.as_deref(), Some("content"));
}

#[test]
fn gzip_and_plain_uploads_share_one_extension_predicate() {
    let mut r = multipart();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(r.body.as_deref().unwrap()).unwrap();
    r.body = Some(encoder.finish().unwrap().into());
    r.headers.push(("content-encoding".into(), "gzip".into()));
    let engine = policy();
    assert_eq!(engine.inspect_upload_metadata(&r).matched_rules, ["files"]);
    assert!(engine
        .inspect(&r)
        .matched_rules
        .iter()
        .any(|id| id == "files"));
}
