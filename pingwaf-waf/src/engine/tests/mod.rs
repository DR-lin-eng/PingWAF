use super::*;
use crate::normalize::normalize_request;

mod bodies;
mod coverage;
mod encodings;
mod inputs;
mod profiles;
mod regressions;
mod rules;
mod signatures;
mod strict;
mod uploads;

fn engine() -> WafEngine {
    // No wall-clock deadline in unit tests: the production default is a
    // safety valve, and a slow CI host must not turn a verdict test into a
    // timing test.
    WafEngine::new(&WafEngineConfig {
        inspection_deadline: Duration::ZERO,
        ..WafEngineConfig::default()
    })
}

fn req(method: &str, path: &str, query: &str) -> RequestData {
    RequestData {
        llm_route: None,
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers: vec![
            ("User-Agent".into(), "Mozilla/5.0".into()),
            ("Host".into(), "example.com".into()),
        ],
        host: "example.com".into(),
        body: None,
        client_ip: "203.0.113.10".into(),
        country_code: Some("US".into()),
        scheme: "https".into(),
        protocol: "HTTP/1.1".into(),
    }
}

fn strict_engine() -> WafEngine {
    WafEngine::new(&WafEngineConfig {
        level: WafLevel::Strict,
        ..Default::default()
    })
}

fn post_json(path: &str, body: &str) -> RequestData {
    let mut r = req("POST", path, "");
    r.headers
        .push(("Content-Type".into(), "application/json".into()));
    r.body = Some(bytes::Bytes::from(body.as_bytes().to_vec()));
    r
}

/// Form-encoded `POST` carrying `body` exactly as the wire delivered it.
fn post_form(path: &str, body: Vec<u8>) -> RequestData {
    let mut r = req("POST", path, "");
    r.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = Some(bytes::Bytes::from(body));
    r
}

fn strict_form(body: &[u8]) -> WafVerdict {
    let e = strict_engine();
    let mut r = req("POST", "/x", "");
    r.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = Some(bytes::Bytes::from(body.to_vec()));
    e.inspect(&r)
}

fn strict_json(body: &[u8]) -> WafVerdict {
    let e = strict_engine();
    let mut r = req("POST", "/x", "");
    r.headers
        .push(("Content-Type".into(), "application/json".into()));
    r.body = Some(bytes::Bytes::from(body.to_vec()));
    e.inspect(&r)
}
