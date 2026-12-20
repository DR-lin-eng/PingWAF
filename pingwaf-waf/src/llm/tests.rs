use super::*;
use crate::{
    CompiledRule, RequestData, RuleAction, WafAction, WafEngine,
    WafEngineConfig, WafLevel,
};
use serde_json::json;

#[test]
fn known_endpoints_match_only_at_their_actual_mount_and_method() {
    for (path, route) in [
        ("/v1/chat/completions", Route::Chat),
        ("/v1/responses", Route::Responses),
        ("/v1/responses/compact", Route::Responses),
        ("/v1/responses/input_tokens", Route::Responses),
        ("/v1/messages/count_tokens", Route::Messages),
        ("/v1/messages", Route::Messages),
        ("/openai/v1/responses", Route::Responses),
        ("/openai/deployments/abc-1.2/chat/completions", Route::Chat),
        ("/chat/completions", Route::Chat),
        ("/api/v1/chat/completions", Route::Chat),
        ("/v1beta/openai/chat/completions", Route::Chat),
        ("/compatible-mode/v1/embeddings", Route::Input),
        (
            "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
            Route::Gemini,
        ),
        ("/v1/models/gemini-pro:countTokens", Route::Gemini),
        (
            "/v1beta/models/text-embedding:embedContent",
            Route::GeminiEmbedding,
        ),
        ("/api/generate", Route::Generate),
        ("/api/chat", Route::Chat),
        ("/v2/rerank", Route::Rerank),
    ] {
        assert_eq!(Route::classify("POST", path), Some(route), "{path}");
        assert!(Route::classify("DELETE", path).is_none());
    }
    for path in [
        "/v1/models",
        "/v1/models/abc",
        "/v1/responses/resp_abc",
        "/v1/realtime",
        "/api/tags",
    ] {
        assert_eq!(Route::classify("GET", path), Some(Route::Metadata));
        assert!(Route::classify("POST", path).is_none());
    }
    for path in [
        "/v1",
        "/v1/admin",
        "/v1/files",
        "/x/v1/responses",
        "/v1//messages",
        "/v1/messages/",
        "/v1/messages.evil",
        "/v1/messages%2fadmin",
        "/v1/chat/completions/../admin",
        "/v1/messages?key=x",
        "/V1/responses",
        "/v1beta/models/../x:generateContent",
        "/v1beta/models/a%2Fb:generateContent",
        "/v1beta/models/a:generateContent/extra",
        "/v1beta/models/a:unknown",
        "/api/v1/models/a:streamGenerateContent",
        "/openai/v1/models/a:generateContent",
        "/openai/deployments/../chat/completions",
        "/openai/deployments//completions",
        "/v1/models/a/b",
        "/v1/models/..",
        "/v1/models/hidden%2froute",
    ] {
        for method in ["GET", "POST"] {
            assert!(Route::classify(method, path).is_none(), "{method} {path}");
        }
    }
}

fn chat() -> RequestData {
    let mut r = RequestData::new("POST", "/v1/chat/completions");
    r.host = "inference.test".into();
    r.headers
        .push(("user-agent".into(), "OpenAI/Python".into()));
    r.headers.push((
        "content-type".into(),
        "application/json; charset=utf-8".into(),
    ));
    r.llm_route = Route::classify(&r.method, &r.path);
    r.body = Some(json!({"messages":[{"role":"user","content":"explain <script>alert(1)</script>"}],"model":"model-1"}).to_string().into());
    r
}

fn rule(expr: &str, action: RuleAction) -> CompiledRule {
    CompiledRule::compile(
        "operator-policy",
        "operator rule",
        expr,
        action,
        5,
        vec!["custom".into()],
    )
    .unwrap()
}

#[test]
fn gateway_never_normalizes_the_body_even_for_direct_callers() {
    let engine = WafEngine::new(&WafEngineConfig {
        inspection_deadline: std::time::Duration::ZERO,
        level: WafLevel::Strict,
        ..Default::default()
    });
    let mut r = chat();
    let original = r.body.clone();
    assert_eq!(engine.inspect(&r).action, WafAction::Pass);
    assert!(engine.normalize(&r).body.is_none());
    assert_eq!(r.body, original);
    r.llm_route = None;
    assert_eq!(engine.inspect(&r).action, WafAction::Block);
    r = chat();
    r.body = Some(
        json!({"other":"<script>alert(1)</script>"})
            .to_string()
            .into(),
    );
    assert_eq!(engine.inspect(&r).action, WafAction::Pass);
    r.headers.push(("content-encoding".into(), "gzip".into()));
    r.body = Some(vec![0xff; 512 * 1024].into());
    assert_eq!(engine.inspect(&r).action, WafAction::Pass);
    assert!(engine.normalize(&r).body_text.is_none());
    r.query = "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E".into();
    assert!(r.log_query().is_empty());
    assert_eq!(engine.inspect(&r).action, WafAction::Block);
}

#[test]
fn unknown_body_never_decides_allow_block_or_negation() {
    let mut engine = WafEngine::default();
    let mut r = chat();
    for expr in [
        r#"http.request.body contains "explain""#,
        r#"http.request.body ne "safe""#,
        r#"not (request.body contains "secret")"#,
        r#"http.request.method eq "POST" and not (request.body eq "x")"#,
        r#"http.request.body.file_ext eq "php""#,
    ] {
        engine.update_rules(vec![rule(expr, RuleAction::Block)]);
        assert_eq!(engine.inspect(&r).action, WafAction::Pass, "{expr}");
    }
    for expr in [
        r#"request.body contains "x" or http.request.method eq "POST""#,
        r#"http.request.method eq "POST" or request.body contains "x""#,
        r#"not (request.body contains "x" and http.request.method eq "GET")"#,
    ] {
        engine.update_rules(vec![rule(expr, RuleAction::Block)]);
        assert_eq!(engine.inspect(&r).action, WafAction::Block, "{expr}");
    }
    engine.update_rules(vec![rule(
        r#"not (request.body contains "x")"#,
        RuleAction::Allow,
    )]);
    r.query = "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E".into();
    assert_eq!(engine.inspect(&r).action, WafAction::Block);
    // Normal routes retain their original custom body inspection.
    let mut r = chat();
    r.llm_route = None;
    r.body = Some(r#"{"message":"explain this"}"#.into());
    engine.update_rules(vec![rule(
        r#"request.body contains "explain""#,
        RuleAction::Block,
    )]);
    assert_eq!(engine.inspect(&r).action, WafAction::Block);
}
