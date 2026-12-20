use super::*;
use pretty_assertions::assert_eq;

#[tokio::test]
async fn initialize_context_resets_a_previous_site_timeout() {
    let server = new_server();
    let (mut session, _client) =
        new_duplex_session("GET / HTTP/1.1\r\nHost: github.com\r\n\r\n").await;
    let mut ctx = Ctx::new();

    session.set_read_timeout(Some(Duration::from_secs(300)));
    session.set_write_timeout(Some(Duration::from_secs(300)));
    server.initialize_context(&mut session, &mut ctx);

    assert_eq!(
        session.get_read_timeout(),
        Some(Duration::from_secs(60)),
        "a new request must not inherit the previous site's timeout"
    );
    assert_eq!(session.get_write_timeout(), Some(Duration::from_secs(60)));
}

#[tokio::test]
async fn test_keepalive_reuse_signal() {
    let server = new_server();
    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::new();

    // A fresh request knows nothing about reuse until pingora says so.
    assert_eq!(false, ctx.conn.reused);
    // Always hand a marker back, or the next request's hook never runs.
    let carried = server
        .persist_connection_context(&session, &ctx)
        .expect("a marker must be carried to the next request");
    server.on_connection_reuse(&mut session, &mut ctx, carried);
    assert_eq!(true, ctx.conn.reused);
}

#[test]
fn test_new_h2_options() {
    // Nothing configured: hand pingora `None` so its bounded defaults
    // apply exactly as shipped, rather than a copy we might drift from.
    let mut server = new_server();
    assert_eq!(true, server.new_h2_options().is_none());

    // Any single knob is enough to build an explicit options set.
    server.h2_max_concurrent_streams = Some(256);
    assert_eq!(true, server.new_h2_options().is_some());
    server.h2_max_concurrent_streams = None;
    server.h2_initial_connection_window_size = Some(4 * 1024 * 1024);
    assert_eq!(true, server.new_h2_options().is_some());

    // The idle timeout lives on HttpServerOptions, not on H2Options.
    server.h2_initial_connection_window_size = None;
    server.h2_idle_timeout = Some(Duration::from_secs(120));
    assert_eq!(true, server.new_h2_options().is_none());
}

#[test]
fn test_new_server() {
    let server = new_server();
    let services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();

    assert_eq!("Pingora HTTP Proxy Service", services.lb.name());
}

#[tokio::test]
async fn test_upstream_peer_counts_only_the_first_attempt() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();

    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert!(ctx.upstream.processing_counted);
    let first_address = ctx.upstream.inflight_address.clone();
    assert!(first_address.is_some());
    let upstream = server.upstream_provider.get("charts").unwrap();
    assert_eq!(1, upstream.stats().processing);

    // A retry that did not come through `fail_to_connect` — pingora's
    // `error_while_proxy` retries a reused connection and re-enters
    // `upstream_peer` directly — leaves `retries` at 0. Guarding on that
    // counter made the retry look like a first attempt, so `processing`
    // and the least-connections inflight count were both taken twice
    // while `logging` released them once.
    assert_eq!(0, ctx.upstream.retries);
    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!(
        1,
        upstream.stats().processing,
        "a retry must not count processing again"
    );
    // The release target stays the address that was actually acquired.
    assert_eq!(first_address, ctx.upstream.inflight_address);
}

#[tokio::test]
async fn test_early_request_filter() {
    let server = new_server();

    let headers = ["Host: github.com"].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!("lo", ctx.upstream.location.as_ref());
}

/// Stands in for a plugin that gates a request, e.g. `basic_auth`. It only
/// counts, so a test can tell "the chain ran" from "the chain was skipped"
/// without the session having to write a response.
#[derive(Default)]
struct CountingPlugin {
    request_calls: Arc<AtomicUsize>,
    body_calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Plugin for CountingPlugin {
    async fn handle_request(
        &self,
        _step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        self.request_calls.fetch_add(1, Ordering::SeqCst);
        Ok(RequestPluginResult::Continue)
    }

    fn handle_response_body(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        self.body_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ResponseBodyPluginResult::Unchanged)
    }
}

struct CountingPluginProvider {
    plugin: Arc<dyn Plugin>,
}
impl PluginProvider for CountingPluginProvider {
    fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
        Some(self.plugin.clone())
    }
}

#[tokio::test]
async fn origin_latency_is_final_before_response_plugins_run() {
    struct LatencyProbe(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl Plugin for LatencyProbe {
        fn handle_upstream_response(
            &self,
            _session: &mut Session,
            ctx: &mut Ctx,
            header: &mut ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            if header.status.is_success() {
                self.0.store(
                    ctx.timing.upstream_processing.unwrap_or_default().max(0)
                        as usize,
                    Ordering::SeqCst,
                );
            }
            Ok(ResponsePluginResult::Unchanged)
        }
    }
    let seen = Arc::new(AtomicUsize::default());
    let server = new_server_with(Some(Arc::new(CountingPluginProvider {
        plugin: Arc::new(LatencyProbe(seen.clone())),
    })));
    let mock_io = Builder::new()
        .read(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let location = server.location_provider.get("lo").unwrap();
    let mut ctx = Ctx {
        plugins: location.plugins_for(server.plugin_provider.as_ref()),
        ..Default::default()
    };
    ctx.timing.created_at = Instant::now() - Duration::from_millis(650);
    ctx.timing.upstream_processing = Some(-100);
    let mut early = ResponseHeader::build(103, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut early, &mut ctx)
        .await
        .unwrap();
    assert_eq!(ctx.timing.upstream_processing, Some(-100));
    let mut final_response = ResponseHeader::build(200, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut final_response, &mut ctx)
        .await
        .unwrap();
    assert!(seen.load(Ordering::SeqCst) >= 550);
    assert_eq!(
        Some(seen.load(Ordering::SeqCst) as i32),
        ctx.timing.upstream_processing
    );
}

/// Server plus the counters of the single plugin every location resolves to.
fn new_server_counting() -> (Server, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let plugin = CountingPlugin::default();
    let request_calls = plugin.request_calls.clone();
    let body_calls = plugin.body_calls.clone();
    let server = new_server_with(Some(Arc::new(CountingPluginProvider {
        plugin: Arc::new(plugin),
    })));
    (server, request_calls, body_calls)
}

/// Regression for the pre-auth bypass reported in #215.
///
/// `get_context_plugins` used to return `None` when `session.is_upgrade_req()`,
/// leaving `ctx.plugins` empty for the whole request and turning every plugin
/// step into a no-op — authentication included. pingora treats any HTTP/1.1
/// request carrying an `Upgrade` header as an upgrade request without looking
/// at the value, so `Upgrade: x` on any path was enough to walk past
/// `basic_auth`, `key_auth`, `jwt`, `ip_restriction` and the rest and still be
/// proxied upstream.
#[tokio::test]
async fn test_upgrade_request_cannot_skip_plugins() {
    for headers in [
        // No upgrade at all, as the control.
        "",
        // What pingora accepts as an upgrade: an `Upgrade` header whose
        // value it never inspects.
        "Upgrade: x\r\n",
        // A well-formed websocket handshake.
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
    ] {
        let (server, request_calls, _) = new_server_counting();

        let input_header = format!(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n{headers}\r\n"
        );
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();

        assert!(
            ctx.plugins.is_some(),
            "plugin chain was dropped for headers {headers:?}"
        );
        assert!(
            request_calls.load(Ordering::SeqCst) > 0,
            "request plugins never ran for headers {headers:?}"
        );

        // And they keep running at the Request step, not just EarlyRequest.
        let before = request_calls.load(Ordering::SeqCst);
        server
            .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(
            request_calls.load(Ordering::SeqCst) > before,
            "Request step was skipped for headers {headers:?}"
        );
    }
}

/// The websocket breakage that motivated the original skip (#114) is a
/// response-body concern, so the guard belongs on the body hooks — and it
/// has to key off the completed handshake, not the request header, or a
/// client could switch the hooks off on demand.
#[tokio::test]
async fn test_response_body_plugins_wait_for_the_handshake() {
    let (server, _, body_calls) = new_server_counting();

    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // The client asked to upgrade, but no 101 came back, so this is still a
    // plain HTTP response and the body hooks must stay live. Only pingora
    // flips `was_upgraded`, and only on the 101, which is exactly why the
    // guard reads it instead of the request header.
    assert!(session.is_upgrade_req());
    assert!(!session.was_upgraded());

    let location = server.location_provider.get("lo").unwrap();
    let mut ctx = Ctx {
        plugins: location.plugins_for(server.plugin_provider.as_ref()),
        ..Default::default()
    };
    let mut body = Some(bytes::Bytes::from_static(b"hello"));
    server
        .handle_response_body_plugin(&mut session, &mut ctx, &mut body, true)
        .unwrap();
    server
        .handle_upstream_response_body_plugin(
            &mut session,
            &mut ctx,
            &mut body,
            true,
        )
        .unwrap();
    assert_eq!(
        2,
        body_calls.load(Ordering::SeqCst),
        "body hooks must not bail out before the handshake completes"
    );
}

/// Answers at the EarlyRequest step and counts every call at any step.
struct EarlyResponder {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Plugin for EarlyResponder {
    async fn handle_request(
        &self,
        step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(if step == PluginStep::EarlyRequest {
            RequestPluginResult::Respond(pingap_core::HttpResponse::text(
                "early",
            ))
        } else {
            RequestPluginResult::Continue
        })
    }
}

/// pingora only lets a request stop at `request_filter`, so a response
/// sent by an EarlyRequest plugin has to be recognised there: the
/// request is reported as handled, and no later step runs on top of
/// the answer.
#[tokio::test]
async fn test_early_plugin_response_is_final() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = new_server_with(Some(Arc::new(CountingPluginProvider {
        plugin: Arc::new(EarlyResponder {
            calls: calls.clone(),
        }),
    })));
    let (mut session, client) = new_duplex_session(
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
    )
    .await;
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(true, session.response_written().is_some());
    assert_eq!(
        true,
        server.request_filter(&mut session, &mut ctx).await.unwrap()
    );
    assert_eq!(1, calls.load(Ordering::SeqCst));
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    drop(session);
    let response = read_response(client).await;
    assert_eq!(
        true,
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "{response}"
    );
    assert_eq!(true, response.ends_with("early"), "{response}");
}
