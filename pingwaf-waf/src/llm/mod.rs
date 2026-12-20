//! Inference endpoints mounted on a site with LLM gateway mode enabled.
//! Match the original method and path only. A provider header, query key,
//! user agent or arbitrary path suffix cannot opt a request into this profile.

#[cfg(test)]
mod tests;

/// Every matched protocol uses the same header-only inspection policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Metadata,
    Chat,
    Messages,
    Responses,
    Completion,
    Input,
    Image,
    Gemini,
    GeminiEmbedding,
    Generate,
    Rerank,
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 160
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && !s.contains("..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

fn compatible(path: &str) -> Option<Route> {
    use Route::*;
    Some(match path {
        "chat/completions" => Chat,
        "completions" => Completion,
        "responses" | "responses/compact" | "responses/input_tokens" => {
            Responses
        },
        "embeddings" | "moderations" | "audio/speech" => Input,
        "images/generations" => Image,
        "rerank" => Rerank,
        _ => return None,
    })
}

fn gemini(path: &str) -> Option<Route> {
    let (model, action) = path.split_once(':')?;
    if !identifier(model) {
        return None;
    }
    match action {
        "generateContent" | "streamGenerateContent" | "countTokens" => {
            Some(Route::Gemini)
        },
        "embedContent" | "batchEmbedContents" => Some(Route::GeminiEmbedding),
        _ => None,
    }
}

fn openai_path(path: &str) -> Option<&str> {
    // OpenAI, Azure, DashScope, OpenRouter and Gemini's compatibility API.
    [
        "/v1/",
        "/openai/v1/",
        "/compatible-mode/v1/",
        "/api/v1/",
        "/v1beta/openai/",
    ]
    .into_iter()
    .find_map(|prefix| path.strip_prefix(prefix))
}

impl Route {
    pub fn classify(method: &str, path: &str) -> Option<Self> {
        use Route::*;
        match method {
            "GET" => {
                if matches!(
                    path,
                    "/models"
                        | "/api/tags"
                        | "/v1beta/models"
                        | "/backend-api/codex/responses"
                ) {
                    return Some(Metadata);
                }
                let target = openai_path(path)?;
                if matches!(target, "models" | "realtime" | "responses")
                    || target.strip_prefix("models/").is_some_and(identifier)
                    || target.strip_prefix("responses/").is_some_and(|id| {
                        id.starts_with("resp_") && identifier(id)
                    })
                {
                    Some(Metadata)
                } else {
                    None
                }
            },
            "POST" => match path {
                "/v1/messages" | "/v1/messages/count_tokens" => Some(Messages),
                "/chat/completions" | "/api/chat" | "/v2/chat" => Some(Chat),
                "/completions" => Some(Completion),
                "/api/generate" | "/api/embeddings" => Some(Generate),
                "/api/embed" => Some(Input),
                "/v2/rerank" => Some(Rerank),
                "/backend-api/codex/responses"
                | "/backend-api/codex/responses/compact" => Some(Responses),
                _ => {
                    if let Some(action) = path
                        .strip_prefix("/v1/models/")
                        .or_else(|| path.strip_prefix("/v1beta/models/"))
                    {
                        return gemini(action);
                    }
                    if let Some(target) = openai_path(path) {
                        return compatible(target);
                    }
                    let (deployment, action) = path
                        .strip_prefix("/openai/deployments/")?
                        .split_once('/')?;
                    if identifier(deployment) {
                        compatible(action)
                    } else {
                        None
                    }
                },
            },
            _ => None,
        }
    }
}
