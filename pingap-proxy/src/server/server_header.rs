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

//! Server identity from listener configuration and the live provider.

use pingora::http::ResponseHeader;
use std::sync::Arc;
use std::sync::OnceLock;

/// The identity stamp every response carries unless a policy says otherwise.
pub const DEFAULT_SERVER_HEADER: &str = "pingwaf";

/// Runtime source of the deployment-wide Server header policy.
///
/// The value is a listener-level setting, but the WAF control plane can change
/// it at any time. A provider registered here is consulted per response, so a
/// change applies on the next request instead of waiting for a data-plane
/// restart; a static per-listener value stays as the fallback for the plain
/// pingap mode, where the setting comes from the configuration file.
type ServerHeaderProvider =
    Arc<dyn Fn() -> Option<Option<String>> + Send + Sync>;

static SERVER_HEADER_PROVIDER: OnceLock<ServerHeaderProvider> = OnceLock::new();

/// Installs the runtime policy source. Idempotent: the first registration
/// wins, which keeps a reload from swapping the source under a request.
pub fn set_server_header_provider(provider: ServerHeaderProvider) {
    let _ = SERVER_HEADER_PROVIDER.set(provider);
}

/// Applies the effective Server response header policy.
///
/// `static_value` is the listener's configured value (the plain pingap path);
/// a registered provider takes precedence and is evaluated per response.
pub(super) fn apply_server_header(
    headers: &mut ResponseHeader,
    static_value: &Option<Option<String>>,
) {
    // A provider that answers is authoritative (the WAF data plane); without
    // one the listener's configured value applies (plain pingap mode). The
    // clone only happens when the provider has no opinion.
    let policy = SERVER_HEADER_PROVIDER
        .get()
        .and_then(|provider| provider())
        .or_else(|| static_value.clone());
    apply_server_header_policy(headers, &policy);
}

/// The policy itself, split out so it can be tested without the process-wide
/// provider.
pub(super) fn apply_server_header_policy(
    headers: &mut ResponseHeader,
    policy: &Option<Option<String>>,
) {
    match policy {
        None => {
            if headers
                .insert_header("server", DEFAULT_SERVER_HEADER)
                .is_err()
            {
                headers.remove_header("server");
            }
        },
        Some(Some(value)) => {
            if headers.insert_header("server", value.as_str()).is_err() {
                headers.remove_header("server");
            }
        },
        Some(None) => {
            headers.remove_header("server");
        },
    }
}
