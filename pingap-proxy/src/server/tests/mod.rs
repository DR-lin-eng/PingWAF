use http::StatusCode;
use http::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, ETAG, TRANSFER_ENCODING, VARY,
};
use pingap_core::LocationInstance;
use pingap_core::get_digest_detail;
use pingap_core::new_internal_error;
use pingap_core::{
    ModifyResponseBody, PluginStep, RequestPluginResult,
    ResponseBodyPluginResult, ResponsePluginResult,
};
use pingap_upstream::Upstream;
use pingora::http::RequestHeader;
use pingora::protocols::http::error_resp;

use super::cache_policy::cache_variance;
use super::failure::{
    classify_proxy_error, public_error_message, public_etype,
};
use super::routing::{
    host_is_optional, host_is_optional_parts, validate_request_head,
};
use super::server_header::apply_server_header_policy;

use super::*;
use crate::server_conf::parse_from_conf;
use ahash::AHashMap;
use pingap_certificate::{DynamicCertificates, TlsCertificate};
use pingap_config::{PingapConfig, new_file_config_manager};
use pingap_core::{CacheInfo, Ctx, Plugin, UpstreamInfo};
use pingap_location::Location;
use pingap_location::LocationStats;
use pingora::http::ResponseHeader;
use pingora::protocols::tls::SslDigest;
use pingora::protocols::tls::SslDigestExtension;
use pingora::protocols::{Digest, TimingDigest};
use pingora::proxy::{ProxyHttp, Session};
use pingora::server::configuration;
use pingora::services::Service;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_test::io::Builder;

fn req_header_for(method: &str, path: &str) -> RequestHeader {
    RequestHeader::build(method.as_bytes(), path.as_bytes(), None).unwrap()
}

const TEST_TOML: &str = r###"
[upstreams.charts]
# upstream address list
addrs = ["127.0.0.1:5000"]


[upstreams.diving]
addrs = ["127.0.0.1:5001"]


[locations.lo]
# upstream of location (default none)
upstream = "charts"

# location match path (default none)
path = "/"

# location match host, multiple domain names are separated by commas (default none)
host = ""

# set headers to request (default none)
includes = ["proxySetHeader"]

# add headers to request (default none)
proxy_add_headers = ["name:value"]


# the weigh of location (default none)
weight = 1024


# plugin list for location
plugins = ["pingap:requestId", "stats"]

[servers.test]
# server linsten address, multiple addresses are separated by commas (default none)
addr = "0.0.0.0:6188"

# access log format (default none)
access_log = "tiny"

# the locations for server
locations = ["lo"]

# the threads count for server (default 1)
threads = 1

[plugins.stats]
value = "/stats"
category = "stats"

[storages.authToken]
category = "secret"
secret = "123123"
value = "PLpKJqvfkjTcYTDpauJf+2JnEayP+bm+0Oe60Jk="

[storages.proxySetHeader]
category = "config"
value = 'proxy_set_headers = ["name:value"]'
        "###;

/// Creates a test server from `toml_data` (normally `TEST_TOML`).
/// Pass a plugin provider to exercise the plugin chain; the default one
/// resolves nothing, which is enough for tests that ignore plugins.
fn new_server_from(
    toml_data: &str,
    plugin_provider: Option<Arc<dyn PluginProvider>>,
) -> Server {
    let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();

    let location = Arc::new(
        Location::new("lo", pingap_conf.locations.get("lo").unwrap()).unwrap(),
    );
    let upstream = Arc::new(
        Upstream::new(
            "charts",
            pingap_conf.upstreams.get("charts").unwrap(),
            None,
        )
        .unwrap(),
    );

    struct TmpPluginLoader {}
    impl PluginProvider for TmpPluginLoader {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            None
        }
    }
    let plugin_provider =
        plugin_provider.unwrap_or_else(|| Arc::new(TmpPluginLoader {}));
    struct TmpLocationLoader {
        location: Arc<Location>,
    }
    impl LocationProvider for TmpLocationLoader {
        fn get(&self, _name: &str) -> Option<Arc<Location>> {
            Some(self.location.clone())
        }
        fn stats(&self) -> HashMap<String, LocationStats> {
            HashMap::new()
        }
    }
    struct TmpUpstreamLoader {
        upstream: Arc<Upstream>,
    }
    impl UpstreamProvider for TmpUpstreamLoader {
        fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
            Some(self.upstream.clone())
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            vec![("charts".to_string(), self.upstream.clone())]
        }
    }
    struct TmpServerLocationsLoader {
        route: Arc<crate::ServerLocationRoute>,
    }
    impl ServerLocationsProvider for TmpServerLocationsLoader {
        fn get(&self, _name: &str) -> Option<Arc<crate::ServerLocationRoute>> {
            Some(self.route.clone())
        }
    }

    struct TmpCertificateLoader {}
    impl CertificateProvider for TmpCertificateLoader {
        fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
            None
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(AHashMap::new())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let confs = parse_from_conf(pingap_conf);
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();

    Server::new(
        &confs[0],
        AppContext {
            logger: None,
            config_manager: Arc::new(
                new_file_config_manager(&file.path().to_string_lossy())
                    .unwrap(),
            ),
            server_locations_provider: Arc::new({
                let location_for_index = location.clone();
                let route = crate::ServerLocationRoute::build(
                    vec!["lo".to_string()],
                    move |_| Some(location_for_index.clone()),
                );
                TmpServerLocationsLoader {
                    route: Arc::new(route),
                }
            }),
            location_provider: Arc::new(TmpLocationLoader { location }),
            upstream_provider: Arc::new(TmpUpstreamLoader { upstream }),
            plugin_provider,
            certificate_provider: Arc::new(TmpCertificateLoader {}),
        },
    )
    .unwrap()
}

fn new_server_with(plugin_provider: Option<Arc<dyn PluginProvider>>) -> Server {
    new_server_from(TEST_TOML, plugin_provider)
}

fn new_server() -> Server {
    new_server_with(None)
}

/// The two halves of an in-memory connection carrying `request`, for
/// the paths that write a response. The `tokio_test` mock used
/// elsewhere panics on any write it was not told to expect, which is
/// what the "nothing is written" tests rely on.
async fn new_duplex_session(
    request: &str,
) -> (Session, tokio::io::DuplexStream) {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    client.write_all(request.as_bytes()).await.unwrap();
    let mut session = Session::new_h1(Box::new(server));
    session.read_request().await.unwrap();
    (session, client)
}

/// Everything the server wrote; `session` has to be dropped first so
/// the client sees the end of the stream.
async fn read_response(mut client: tokio::io::DuplexStream) -> String {
    let mut buf = vec![];
    client.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

fn create_session(path: &str) -> Session {
    let headers = ["Host: example.com"].join("\r\n");
    let input_header = format!("GET {} HTTP/1.1\r\n{headers}\r\n\r\n", path);
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    Session::new_h1(Box::new(mock_io))
}

mod cache;
mod encoding;
mod failure;
mod headers;
mod lifecycle;
mod routing;
