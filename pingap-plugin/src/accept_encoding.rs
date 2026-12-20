// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::{
    Error, get_bool_conf, get_hash_key, get_str_conf, get_str_slice_conf,
};
use async_trait::async_trait;
use pingap_config::PluginConf;
use pingap_core::encoding::offers;
use pingap_core::{Ctx, Plugin, PluginStep, RequestPluginResult};
use pingora::proxy::Session;
use smallvec::SmallVec;
use std::borrow::Cow;
use tracing::debug;

type Result<T, E = Error> = std::result::Result<T, E>;

/// A plugin that filters and modifies the Accept-Encoding header of incoming HTTP requests.
/// It ensures that only supported compression encodings are passed to upstream servers.
/// And the order of encoding is the same as customized encodings.
pub struct AcceptEncoding {
    /// List of supported compression encodings (e.g., "gzip", "br", "zstd").
    /// These encodings are matched against the client's Accept-Encoding header.
    /// Only encodings present in this list will be preserved in the request.
    encodings: Vec<String>,

    /// Controls whether multiple encodings can be forwarded to the upstream server.
    only_one_encoding: bool,

    /// A unique identifier for this plugin instance.
    /// Used for internal tracking and debugging purposes.
    hash_value: String,

    /// Specifies the phase in the request processing pipeline when this plugin should execute.
    /// This plugin typically runs in the EarlyRequest phase to modify headers before forwarding.
    plugin_step: PluginStep,
}

impl TryFrom<&PluginConf> for AcceptEncoding {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let only_one_encoding = get_bool_conf(value, "only_one_encoding");
        let configured = get_str_slice_conf(value, "encodings");
        let values = get_str_conf(value, "encodings");
        let mut encodings: Vec<String> = Vec::new();
        for item in configured
            .iter()
            .map(String::as_str)
            .chain(values.split(','))
        {
            let coding = item.trim();
            if !coding.is_empty()
                && !encodings.iter().any(|s| s.eq_ignore_ascii_case(coding))
            {
                encodings.push(coding.to_owned());
            }
        }

        Ok(Self {
            encodings,
            only_one_encoding,
            hash_value,
            plugin_step: PluginStep::EarlyRequest,
        })
    }
}

impl AcceptEncoding {
    /// Creates a new AcceptEncoding plugin instance from the provided configuration.
    ///
    /// # Arguments
    /// * `params` - Plugin configuration containing encoding settings
    ///
    /// # Returns
    /// * `Result<Self>` - A new AcceptEncoding instance or an error if configuration is invalid
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(params = params.to_string(), "new accept encoding plugin");
        Self::try_from(params)
    }
}

#[async_trait]
impl Plugin for AcceptEncoding {
    /// Returns the unique hash key for this plugin instance
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    /// Processes the HTTP request by filtering the Accept-Encoding header.
    ///
    /// # Arguments
    /// * `step` - Current plugin processing step
    /// * `session` - HTTP session containing request/response data
    /// * `_ctx` - Ctx context (unused in this implementation)
    ///
    /// # Returns
    /// * `pingora::Result<Option<HttpResponse>>` - None if processing should continue,
    ///   or a response if the request should be terminated
    #[inline]
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        // Skip if not in the correct plugin step
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        let header = session.req_header_mut();

        if !header.headers.contains_key(http::header::ACCEPT_ENCODING) {
            return Ok(RequestPluginResult::Skipped);
        }

        let values: SmallVec<[(&str, u16); 4]> =
            offers(&header.headers).collect();
        let weight = |coding: &str| {
            values
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(coding))
                .map(|(_, q)| *q)
                .min()
        };
        let wildcard = weight("*");
        let mut selected: SmallVec<[(&str, u16); 4]> = self
            .encodings
            .iter()
            .filter(|token| !token.eq_ignore_ascii_case("identity"))
            .filter_map(|token| {
                Some((token.as_str(), weight(token).or(wildcard)?))
            })
            .filter(|(_, q)| *q > 0)
            .collect();
        // Keep the administrator's order for ties, including the built-in
        // Zstd-first list. Never promote a lower quality or a refusal.
        if let Some(q) = weight("identity").or(wildcard.filter(|q| *q == 0)) {
            selected.push(("identity", q));
        }
        drop(values);
        selected.sort_by_key(|(_, q)| std::cmp::Reverse(*q));
        if self.only_one_encoding {
            selected.truncate(1);
        }
        if selected.is_empty() {
            header.remove_header(&http::header::ACCEPT_ENCODING);
        } else {
            let mut output = String::new();
            for (name, q) in selected {
                if !output.is_empty() {
                    output.push_str(", ");
                }
                output.push_str(name);
                if q < 1000 {
                    use std::fmt::Write;
                    let _ = write!(output, ";q=0.{q:03}");
                }
            }
            header.insert_header(http::header::ACCEPT_ENCODING, output)?;
        }
        Ok(RequestPluginResult::Continue)
    }
}

register_plugin!("accept_encoding", AcceptEncoding);

#[cfg(test)]
mod tests {
    use super::{AcceptEncoding, Plugin};
    use pingap_config::PluginConf;
    use pingap_core::{Ctx, PluginStep};
    use pingora::modules::http::HttpModules;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_accept_encoding_params() {
        let params = AcceptEncoding::try_from(
            &toml::from_str::<PluginConf>(
                r###"
encodings = "zstd, br, gzip"
only_one_encoding = true
"###,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!("zstd,br,gzip", params.encodings.join(","));
        assert_eq!(true, params.only_one_encoding);
    }

    #[tokio::test]
    async fn test_accepts_encoding() {
        let plugin = AcceptEncoding::try_from(
            &toml::from_str::<PluginConf>(
                r#"encodings = ["zstd", "br", "gzip"]
only_one_encoding = true"#,
            )
            .unwrap(),
        )
        .unwrap();
        for (input, expected) in [
            ("gzip, br, zstd", Some("zstd")),
            ("gzip, deflate, br;q=0.9", Some("gzip")),
            ("BR", Some("br")),
            ("gzip;q=0,zstd;q=0.8,br;q=0.5", Some("zstd;q=0.800")),
            ("x-gzip", None),
            ("gzipx", None),
            ("br;q=0", None),
            ("zstd;q=0,*", Some("br")),
            ("gzip\r\nAccept-Encoding: zstd", Some("zstd")),
        ] {
            let raw =
                format!("GET / HTTP/1.1\r\nAccept-Encoding: {input}\r\n\r\n");
            let mut session = Session::new_h1(Box::new(
                Builder::new().read(raw.as_bytes()).build(),
            ));
            session.read_request().await.unwrap();
            plugin
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                expected,
                session
                    .req_header()
                    .headers
                    .get("accept-encoding")
                    .and_then(|h| h.to_str().ok()),
                "{input}"
            );
        }
    }

    #[tokio::test]
    async fn test_accept_conding() {
        let accept_encoding = AcceptEncoding::try_from(
            &toml::from_str::<PluginConf>(
                r###"
encodings = "zstd, br, gzip"
only_one_encoding = true
"###,
            )
            .unwrap(),
        )
        .unwrap();

        // zstd
        let headers = ["Accept-Encoding: gzip, zstd"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1_with_modules(
            Box::new(mock_io),
            &HttpModules::new(),
        );
        session.read_request().await.unwrap();
        let _ = accept_encoding
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();

        assert_eq!(
            "zstd",
            session
                .req_header()
                .headers
                .get("Accept-Encoding")
                .unwrap()
                .to_str()
                .unwrap()
        );

        // multi accept encoding
        let accept_encoding = AcceptEncoding::try_from(
            &toml::from_str::<PluginConf>(
                r###"
encodings = "zstd, br, gzip"
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let headers = ["Accept-Encoding: gzip, br, zstd"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1_with_modules(
            Box::new(mock_io),
            &HttpModules::new(),
        );
        session.read_request().await.unwrap();
        let _ = accept_encoding
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();

        assert_eq!(
            "zstd, br, gzip",
            session
                .req_header()
                .headers
                .get("Accept-Encoding")
                .unwrap()
                .to_str()
                .unwrap()
        );

        let headers = ["Accept-Encoding: snappy"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1_with_modules(
            Box::new(mock_io),
            &HttpModules::new(),
        );
        session.read_request().await.unwrap();
        let _ = accept_encoding
            .handle_request(
                PluginStep::EarlyRequest,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();

        assert_eq!(
            true,
            session
                .req_header()
                .headers
                .get("Accept-Encoding")
                .is_none()
        );
    }
}
