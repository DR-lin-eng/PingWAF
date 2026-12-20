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

//! PingWAF mode startup logic.
//!
//! Handles the three operating modes: Server (control plane only),
//! Agent (data plane only), and AllInOne (both in a single process).

mod config;
mod data_plane;
mod logging;
mod options;
mod reload;
mod tls_probe;
mod tunnel;

use pingwaf_agent::config::AgentConfig;
#[cfg(not(feature = "edge"))]
use pingwaf_server::ServerConfig;
use std::sync::Arc;
use tracing::{error, info};

pub use data_plane::start_data_plane;
use logging::init_tracing;
#[cfg(feature = "edge")]
use options::agent_config_from_opts;
#[cfg(not(feature = "edge"))]
pub use options::build_run_mode;
#[cfg(not(feature = "edge"))]
use options::is_maintenance_command;
pub(crate) use options::{
    all_addrs_ipv6, env_flag_is_true, public_listen_addr,
};
use tls_probe::spawn_tls_probe;
use tunnel::start_tunnel_listener;

/// Stable tracing target for the shared startup and data-plane logs.
///
/// Without an explicit target, tracing uses the module path: the full binary
/// reports `pingwaf::pingwaf`, while the agent-only binary (whose crate is
/// `pingwaf_agent`) would report `pingwaf_agent::pingwaf`. That breaks log
/// filters, alerts and dashboards keyed on `pingwaf::`, so both builds use the
/// full binary's target.
const LOG_TARGET: &str = "pingwaf::pingwaf";

/// The operating mode for PingWAF.
pub enum RunMode {
    /// Control plane only: REST API + gRPC server + PostgreSQL
    #[cfg(not(feature = "edge"))]
    Server(Box<ServerConfig>),
    /// Data plane only: connects to a remote control plane
    Agent(Box<AgentConfig>),
    /// Both control plane and data plane in a single process
    #[cfg(not(feature = "edge"))]
    AllInOne(Box<ServerConfig>, Box<AgentConfig>),
}

/// Run PingWAF in the specified mode.
///
/// This function blocks until shutdown is signalled (SIGINT / SIGTERM).
pub async fn run(mode: RunMode) -> anyhow::Result<()> {
    match mode {
        #[cfg(not(feature = "edge"))]
        RunMode::Server(config) => {
            info!(target: LOG_TARGET,
                http_addr = %config.http_addr,
                grpc_addr = %config.grpc_addr,
                "starting PingWAF in Server mode (control plane only)"
            );
            pingwaf_server::start_server(*config).await
        },
        RunMode::Agent(config) => run_agent(*config).await,
        #[cfg(not(feature = "edge"))]
        RunMode::AllInOne(server_config, mut agent_config) => {
            info!(target: LOG_TARGET,
                http_addr = %server_config.http_addr,
                grpc_addr = %server_config.grpc_addr,
                "starting PingWAF in All-in-One mode (control plane + data plane)"
            );

            // Auto-provision a bootstrap API key when none is configured so the
            // embedded agent can authenticate with the local gRPC server.
            if agent_config.api_key.is_empty() {
                match bootstrap_agent_key(&server_config).await {
                    Ok(key) => {
                        agent_config.api_key = key;
                    },
                    Err(e) => {
                        error!(target: LOG_TARGET, error = %e, "failed to create bootstrap API key for embedded agent");
                    },
                }
            }

            // Pin the gRPC listener certificate: all-in-one serves TLS by
            // default, so the embedded agent needs the console certificate
            // (or the explicitly configured one) as its trust anchor.
            match pingwaf_server::embedded_agent_ca_pem(&server_config).await {
                Ok(Some(pem)) => {
                    agent_config.server_ca_pem = Some(pem);
                },
                Ok(None) => {},
                Err(e) => {
                    error!(target: LOG_TARGET,
                        error = %e,
                        "failed to resolve the gRPC CA for the embedded agent; \
                         it will fall back to its configured CA settings"
                    );
                },
            }

            // The tunnel listener (when configured) starts before the data
            // plane: the registry it installs is what the configuration build
            // asks for bridge addresses, and the heartbeat reports it from the
            // first tick.
            if let Some(addr) = agent_config.tunnel_addr.clone() {
                let _ =
                    start_tunnel_listener(&addr, &agent_config.cache_dir).await;
            }

            // Start the agent in the background first.
            // It will retry connecting to the server until it comes up.
            let agent = match pingwaf_agent::start_agent(*agent_config).await {
                Ok(agent) => Some(agent),
                Err(e) => {
                    error!(target: LOG_TARGET, error = %e, "failed to start agent, continuing with server only");
                    None
                },
            };

            // Start the data plane proxy if the agent is running
            let proxy_handle = if let Some(ref agent) = agent {
                // The TLS posture probes live here as well as in `run_agent`:
                // all-in-one starts the embedded agent directly, so a probe
                // spawned only in `run_agent` never runs in the demo mode.
                spawn_tls_probe();
                let rule_cache = Arc::clone(&agent.rule_cache);
                Some(tokio::spawn(async move {
                    if let Err(e) = start_data_plane(rule_cache).await {
                        error!(target: LOG_TARGET, error = %e, "data plane proxy exited with error");
                    }
                }))
            } else {
                None
            };

            // Run the server (blocks until shutdown signal)
            let result = pingwaf_server::start_server(*server_config).await;

            // Gracefully shut down the agent
            if let Some(agent) = agent {
                agent.shutdown().await;
            }
            if let Some(handle) = proxy_handle {
                handle.abort();
            }

            result
        },
    }
}

/// Runs the data-plane agent and its reverse proxy until SIGINT/SIGTERM.
///
/// Shared by the `agent` run mode (all-in-one binary) and the agent-only
/// `pingwaf-agent` binary, so the two builds cannot drift in how they start,
/// report or shut the data plane down.
pub(crate) async fn run_agent(config: AgentConfig) -> anyhow::Result<()> {
    info!(target: LOG_TARGET,
        server_url = %config.server_url,
        cache_dir = %config.cache_dir,
        "starting PingWAF in Agent mode (data plane only)"
    );
    // The tunnel listener starts before the data plane: the registry it
    // installs is what the configuration build asks for bridge addresses, and
    // the heartbeat reports it from the first tick.
    if let Some(addr) = config.tunnel_addr.clone() {
        let _ = start_tunnel_listener(&addr, &config.cache_dir).await;
    }
    let agent = pingwaf_agent::start_agent(config).await?;
    spawn_tls_probe();
    // Opt-in self-upgrade: follows the control plane's build, then re-execs
    // this process (see `pingwaf_agent::upgrade`).
    let upgrade = pingwaf_agent::upgrade::spawn(Arc::clone(&agent));
    info!(target: LOG_TARGET, "PingWAF agent is running, starting data plane proxy");

    // Start the data plane proxy in the background
    let rule_cache = Arc::clone(&agent.rule_cache);
    let proxy_handle = tokio::spawn(async move {
        if let Err(e) = start_data_plane(rule_cache).await {
            error!(target: LOG_TARGET, error = %e, "data plane proxy exited with error");
        }
    });

    // Wait for shutdown signal
    shutdown_signal().await;
    upgrade.abort();
    agent.shutdown().await;
    proxy_handle.abort();
    Ok(())
}

/// Connect to the database, run migrations, and create a bootstrap API key
/// for the embedded agent in all-in-one mode.
#[cfg(not(feature = "edge"))]
async fn bootstrap_agent_key(
    config: &pingwaf_server::ServerConfig,
) -> anyhow::Result<String> {
    pingwaf_server::bootstrap_and_seed_api_key(config).await
}

/// Wait for SIGINT or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )
        .expect("failed to install SIGTERM handler")
        .recv()
        .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!(target: LOG_TARGET, "received SIGINT"),
        _ = terminate => info!(target: LOG_TARGET, "received SIGTERM"),
    }
}

/// Entry point called from main.rs when PingWAF mode is detected.
#[cfg(not(feature = "edge"))]
pub fn main() {
    // The dependency graph enables BOTH rustls crypto providers (ring via
    // pingwaf-server's rustls/tonic, aws-lc-rs via instant-acme/reqwest), so
    // rustls refuses to pick one implicitly and panics on first TLS use.
    // Install ring explicitly — the same provider the pingora rustls backend
    // uses. `install_default` returns Err when already installed; ignore it.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Allocator retention policy (adaptive by memory ceiling, overridable
    // via env). This entry point bypasses main.rs, so apply it here too.
    // dhat owns the allocator in analysis builds; mimalloc FFI is invalid.
    #[cfg(not(feature = "dhat"))]
    crate::allocator_tune::apply();

    // Initialize tracing
    init_tracing();

    let cli = crate::cli::parse_pingwaf_cli();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");

    // Maintenance commands run against the database and exit; only the three
    // run modes start the long-running process.
    let is_maintenance = is_maintenance_command(&cli.command);
    let result = if is_maintenance {
        rt.block_on(crate::admin::run(cli))
    } else {
        rt.block_on(run(build_run_mode(cli)))
    };

    if let Err(e) = result {
        error!(target: LOG_TARGET, error = %e, "PingWAF exited with error");
        eprintln!("PingWAF error: {e}");
        std::process::exit(1);
    }
}

/// Entry point of the agent-only `pingwaf-agent` binary.
///
/// It bypasses the subcommand dispatcher (the edge build has no server or
/// maintenance commands), parses the agent's flags directly, and runs the same
/// [`run_agent`] path the all-in-one binary uses in `agent` mode.
#[cfg(feature = "edge")]
pub fn edge_main() {
    init_tracing();

    let opts = crate::cli::parse_agent_cli();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");

    if let Err(e) = rt.block_on(run_agent(agent_config_from_opts(&opts))) {
        error!(target: LOG_TARGET, error = %e, "PingWAF agent exited with error");
        eprintln!("PingWAF agent error: {e}");
        std::process::exit(1);
    }
}
