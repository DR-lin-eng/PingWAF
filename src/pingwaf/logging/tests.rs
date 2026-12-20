use super::*;
#[test]
fn only_the_pingora_bodyless_warning_is_dropped() {
    assert!(is_noisy_pingora_body_warning(
        "pingora_proxy::proxy_h1",
        "Upstream body is already finished. Nothing to write",
    ));
    assert!(!is_noisy_pingora_body_warning(
        "pingora_proxy::proxy_h1",
        "something else",
    ));
    assert!(!is_noisy_pingora_body_warning(
        "pingora_proxy::proxy_h2",
        "Upstream body is already finished. Nothing to write",
    ));
}

#[test]
fn the_fmt_filter_drops_only_the_pingora_bodyless_warning() {
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::prelude::*;

    #[derive(Clone)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
        type Writer = Buffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(Buffer(Arc::clone(&buffer)))
            .with_filter(DropPingoraBodyWarning),
    );
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(
            target: "pingora_proxy::proxy_h1",
            "Upstream body is already finished. Nothing to write"
        );
        tracing::warn!(target: "pingora_proxy::proxy_h1", "keep me");
    });

    let output = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    assert!(!output.contains("Upstream body is already finished"));
    assert!(output.contains("keep me"));
}

#[test]
fn log_directives_keep_sqlx_quiet_unless_named() {
    // Nothing set: the default, with sqlx kept out of the way.
    assert_eq!(log_directives(None), "info,sqlx=warn");
    assert_eq!(log_directives(Some("  ")), "info,sqlx=warn");

    // An operator level applies, but statements stay quiet.
    assert_eq!(log_directives(Some("debug")), "debug,sqlx=warn");
    assert_eq!(
        log_directives(Some("pingwaf=debug")),
        "pingwaf=debug,sqlx=warn"
    );

    // Naming sqlx is an explicit request for its logs.
    assert_eq!(log_directives(Some("sqlx=debug")), "sqlx=debug");
    assert_eq!(log_directives(Some("info,sqlx=trace")), "info,sqlx=trace");
}
