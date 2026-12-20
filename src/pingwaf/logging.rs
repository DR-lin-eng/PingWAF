//! Log filters shared by the full and edge binaries.

/// The pingora-proxy warning emitted for every bodyless HTTP/2 request whose
/// upstream is HTTP/1.1. It is benign (the response is already complete) but
/// pingora 0.9.1 logs it per request, which turns a crawler into a log flood.
/// The fmt layer drops exactly this message; the real fix is upstream.
fn is_noisy_pingora_body_warning(target: &str, message: &str) -> bool {
    target == "pingora_proxy::proxy_h1"
        && message.contains("Upstream body is already finished")
}

struct DropPingoraBodyWarning;

impl<S: tracing::Subscriber> tracing_subscriber::layer::Filter<S>
    for DropPingoraBodyWarning
{
    fn enabled(
        &self,
        _metadata: &tracing::Metadata<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        true
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if event.metadata().target() != "pingora_proxy::proxy_h1" {
            return true;
        }
        let mut visitor = MessageVisitor { message: None };
        event.record(&mut visitor);
        !visitor.message.as_deref().is_some_and(|message| {
            is_noisy_pingora_body_warning("pingora_proxy::proxy_h1", message)
        })
    }
}

struct MessageVisitor {
    message: Option<String>,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(
        &mut self,
        field: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
    ) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        }
    }
}

/// Initialize tracing subscriber for PingWAF modes.
pub(crate) fn init_tracing() {
    use tracing_subscriber::{fmt, prelude::*};

    let filter = log_filter();

    // Siphons pingap's raw ACME events into the buffer the agent ships to the
    // control plane, so certificate-issuance logs show up on the admin panel.
    tracing_subscriber::registry()
        .with(filter)
        .with(
            fmt::layer()
                .with_target(true)
                .with_filter(DropPingoraBodyWarning),
        )
        .with(pingwaf_agent::cert_events::AcmeCaptureLayer)
        .init();
}

/// The log filter for PingWAF modes.
///
/// `RUST_LOG` wins whenever it is set. The default asks for `info` while
/// keeping sqlx at `warn`, because sqlx logs the text and parameters of every
/// query at `INFO` and that buries the control plane's own messages. An
/// operator who names `sqlx` in `RUST_LOG` gets exactly what they asked for.
fn log_filter() -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::new(log_directives(
        std::env::var("RUST_LOG").ok().as_deref(),
    ))
}

/// The directives [`log_filter`] builds its filter from.
fn log_directives(rust_log: Option<&str>) -> String {
    let value = rust_log.unwrap_or_default().trim();
    if value.is_empty() {
        "info,sqlx=warn".to_string()
    } else if value.contains("sqlx") {
        value.to_string()
    } else {
        format!("{value},sqlx=warn")
    }
}

#[cfg(test)]
mod tests;
