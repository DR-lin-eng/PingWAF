//! Translate CLI and environment options for the three run modes.

use crate::cli::AgentOpts;
#[cfg(not(feature = "edge"))]
use crate::cli::{
    AllInOneOpts, CommonOpts, PingWafCli, PingWafCommand, ServerOpts,
};
use pingwaf_agent::config::AgentConfig;
#[cfg(not(feature = "edge"))]
use pingwaf_server::ServerConfig;
use std::net::ToSocketAddrs;

#[cfg(not(feature = "edge"))]
use super::RunMode;

/// Convert CLI server options into a `ServerConfig`.
#[cfg(not(feature = "edge"))]
fn server_config_from_opts(opts: &ServerOpts) -> ServerConfig {
    let mut config = ServerConfig::from_env();
    // CLI flags override environment
    config.db_url = opts.common.db_url.clone();
    config.http_addr = opts.common.admin_addr.clone();
    config.grpc_addr = opts.common.grpc_addr.clone();
    config.grpc_tls_cert = opts.common.grpc_tls_cert.clone();
    config.grpc_tls_key = opts.common.grpc_tls_key.clone();
    config.grpc_tls_mode = opts.common.grpc_tls_mode;
    config.jwt_secret = opts.jwt_secret.clone();
    config.default_admin_email = opts.admin_email.clone();
    config.default_admin_password = opts.admin_password.clone();
    config.serve_frontend = opts.serve_frontend;
    apply_tls_opts(&mut config, &opts.common);
    config
}

/// Convert CLI all-in-one options into a `ServerConfig`.
#[cfg(not(feature = "edge"))]
fn server_config_from_all_in_one(opts: &AllInOneOpts) -> ServerConfig {
    let mut config = ServerConfig::from_env();
    config.db_url = opts.common.db_url.clone();
    config.http_addr = opts.common.admin_addr.clone();
    config.grpc_addr = opts.common.grpc_addr.clone();
    config.grpc_tls_cert = opts.common.grpc_tls_cert.clone();
    config.grpc_tls_key = opts.common.grpc_tls_key.clone();
    config.grpc_tls_mode = opts.common.grpc_tls_mode;
    config.jwt_secret = opts.jwt_secret.clone();
    config.default_admin_email = opts.admin_email.clone();
    config.default_admin_password = opts.admin_password.clone();
    config.serve_frontend = opts.serve_frontend;
    apply_tls_opts(&mut config, &opts.common);
    // The embedded data plane mirrors its ACME state (issued PEMs and
    // challenge tokens) into this file. The control plane syncs the PEMs into
    // site_certificates so every agent can serve them; without this an edge
    // agent that never received the PEM keeps issuing HTTP-01 orders it
    // cannot answer. `PINGWAF_ACME_STATE` can point elsewhere.
    if config.acme_state_path.is_none() {
        config.acme_state_path = Some(
            std::path::Path::new(&opts.cache_dir)
                .join("acme_state.toml")
                .to_string_lossy()
                .into_owned(),
        );
    }
    config
}

/// Layers the shared TLS options onto a server config.
///
/// The SAN list is only replaced when the operator actually spelled one out,
/// so the built-in defaults survive an invocation without `--tls-sans`.
#[cfg(not(feature = "edge"))]
fn apply_tls_opts(config: &mut ServerConfig, opts: &CommonOpts) {
    config.tls_enabled = opts.tls_enabled;
    if !opts.tls_sans.is_empty() {
        config.tls_sans = opts.tls_sans.clone();
    }
    config.public_host = opts.public_host.clone();
}

/// Convert CLI agent options into an `AgentConfig`.
pub(crate) fn agent_config_from_opts(opts: &AgentOpts) -> AgentConfig {
    AgentConfig {
        server_url: opts.server_url.clone(),
        api_key: opts.api_key.clone(),
        agent_id: String::new(),
        server_ca_cert: opts.server_ca_cert.clone(),
        server_ca_pem: None,
        server_tls_name: opts.server_tls_name.clone(),
        heartbeat_interval_secs: opts.heartbeat_interval_secs,
        cache_dir: opts.cache_dir.clone(),
        log_batch_size: opts.log_batch_size,
        log_flush_interval_secs: opts.log_flush_interval_secs,
        max_body_log_size: opts.max_body_log_size,
        reconnect_initial_delay_ms: 1000,
        reconnect_max_delay_ms: 60000,
        fail_open: opts.fail_open,
        probe_interval_secs: pingwaf_agent::probe::DEFAULT_INTERVAL_SECS,
        probe_disk_path: "/".to_string(),
        metrics_ship_interval_secs: opts.metrics_ship_interval_secs,
        auto_upgrade: opts.auto_upgrade,
        upgrade_url: opts.upgrade_url.clone(),
        tunnel_addr: non_empty_opt(&opts.tunnel_addr),
    }
}

/// `Some(trimmed)` for a non-empty value.
fn non_empty_opt(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Convert CLI all-in-one options into an `AgentConfig`.
///
/// In all-in-one mode the agent connects to the local server via loopback.
/// TLS is the default: the URL switches to `https://` and the CA is resolved
/// at boot (an explicitly configured certificate file is trusted directly;
/// otherwise `run` injects the self-signed control-plane certificate as
/// inline PEM once the database is reachable).
#[cfg(not(feature = "edge"))]
fn agent_config_from_all_in_one(opts: &AllInOneOpts) -> AgentConfig {
    // Derive the loopback gRPC URL from the configured gRPC address
    let port = extract_port(&opts.common.grpc_addr);
    let (server_url, server_ca_cert) =
        match (&opts.common.grpc_tls_cert, &opts.common.grpc_tls_key) {
            (Some(cert), Some(_)) => {
                (format!("https://127.0.0.1:{port}"), Some(cert.clone()))
            },
            _ => match opts.common.grpc_tls_mode {
                pingwaf_server::config::GrpcTlsMode::Off => {
                    (format!("http://127.0.0.1:{port}"), None)
                },
                pingwaf_server::config::GrpcTlsMode::Tls => {
                    (format!("https://127.0.0.1:{port}"), None)
                },
            },
        };
    AgentConfig {
        server_url,
        api_key: opts.api_key.clone(),
        agent_id: String::new(),
        server_ca_cert,
        server_ca_pem: None,
        // The embedded agent dials loopback, which the generated certificate
        // always covers.
        server_tls_name: None,
        tunnel_addr: non_empty_opt(&opts.tunnel_addr),
        heartbeat_interval_secs: opts.heartbeat_interval_secs,
        cache_dir: opts.cache_dir.clone(),
        log_batch_size: opts.log_batch_size,
        log_flush_interval_secs: opts.log_flush_interval_secs,
        max_body_log_size: opts.max_body_log_size,
        reconnect_initial_delay_ms: 1000,
        reconnect_max_delay_ms: 60000,
        fail_open: opts.fail_open,
        probe_interval_secs: pingwaf_agent::probe::DEFAULT_INTERVAL_SECS,
        probe_disk_path: "/".to_string(),
        metrics_ship_interval_secs: opts.metrics_ship_interval_secs,
        // Never: the embedded agent shares the control plane's process, so an
        // "upgrade" here would replace and restart the control plane itself.
        auto_upgrade: false,
        upgrade_url: None,
    }
}

/// Extract port from an address string like "0.0.0.0:9090" or "[::]:9090".
pub(super) fn extract_port(addr: &str) -> &str {
    addr.rsplit(':').next().unwrap_or("9090")
}

/// Whether this host can bind the IPv6 wildcard at all.
///
/// Probed once: a host with IPv6 disabled (`ipv6.disable=1`) or built without
/// AF_INET6 refuses `bind("[::]:0")`, and the data plane must not fail to
/// start there just because the default changed.
fn ipv6_wildcard_bindable() -> bool {
    static BINDABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *BINDABLE.get_or_init(|| std::net::TcpListener::bind("[::]:0").is_ok())
}

/// Publishes the listen address for a public data-plane port.
///
/// The default is the IPv6 wildcard `[::]`. The generated server config sets
/// `ipv6_only = false` on it, so a single socket serves IPv4 and IPv6 alike —
/// IPv4 peers simply arrive as `::ffff:a.b.c.d`, which the client-IP resolver
/// canonicalises back to `a.b.c.d`. Hosts that cannot bind IPv6 fall back to
/// the IPv4 wildcard instead of failing to start.
///
/// Overrides, in order: `env_key`, then `legacy_key` (the `PINGWAF_ANALYSIS_*`
/// spelling the dhat analysis harness still sets), then the default.
pub(crate) fn public_listen_addr(
    env_key: &str,
    legacy_key: &str,
    port: u16,
) -> String {
    for key in [env_key, legacy_key] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    if ipv6_wildcard_bindable() {
        format!("[::]:{port}")
    } else {
        format!("0.0.0.0:{port}")
    }
}

/// True when every address in a comma-separated listen list is IPv6.
///
/// `IPV6_V6ONLY` only applies to an AF_INET6 socket, so a list mixing
/// families must not carry it (`pingap-config` rejects that combination).
pub(crate) fn all_addrs_ipv6(addr: &str) -> bool {
    let mut seen = false;
    for item in addr.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        seen = true;
        let mut resolved = match item.to_socket_addrs() {
            Ok(resolved) => resolved,
            // Unresolvable input is left to the config validator; do not add
            // an option that would only confuse its error message.
            Err(_) => return false,
        };
        // pingora binds the *first* resolved address, so that is the one whose
        // family decides whether `IPV6_V6ONLY` can be applied.
        match resolved.next() {
            Some(sa) if sa.is_ipv6() => {},
            _ => return false,
        }
    }
    seen
}

/// Parses an environment flag with the same truthy spellings used by the
/// ACME staging switch. `false`, `0`, `no`, `off` and absence are false.
pub(crate) fn env_flag_is_true(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Whether `command` is a maintenance command.
///
/// Maintenance commands run against the database and exit, so [`super::main`] sends
/// them to [`crate::admin::run`] instead of building a run mode. The match is
/// deliberately exhaustive: a new subcommand has to be classified here, which
/// keeps it from falling through to [`build_run_mode`]'s `unreachable!`
/// arm at runtime.
#[cfg(not(feature = "edge"))]
pub(super) fn is_maintenance_command(command: &PingWafCommand) -> bool {
    match command {
        PingWafCommand::Server(_)
        | PingWafCommand::Agent(_)
        | PingWafCommand::AllInOne(_) => false,
        PingWafCommand::User { .. }
        | PingWafCommand::Mode { .. }
        | PingWafCommand::Security { .. }
        | PingWafCommand::Config { .. }
        | PingWafCommand::Version { .. }
        | PingWafCommand::Upgrade(_) => true,
    }
}

/// Build the `RunMode` from the parsed CLI.
///
/// The maintenance commands never reach this: [`super::main`] routes them to
/// [`crate::admin::run`] before a run mode is built, and a panic here means
/// that routing was broken.
#[cfg(not(feature = "edge"))]
pub fn build_run_mode(cli: PingWafCli) -> RunMode {
    match cli.command {
        PingWafCommand::Server(ref opts) => {
            RunMode::Server(Box::new(server_config_from_opts(opts)))
        },
        PingWafCommand::Agent(ref opts) => {
            RunMode::Agent(Box::new(agent_config_from_opts(opts)))
        },
        PingWafCommand::AllInOne(ref opts) => {
            let server_config = server_config_from_all_in_one(opts);
            let agent_config = agent_config_from_all_in_one(opts);
            RunMode::AllInOne(Box::new(server_config), Box::new(agent_config))
        },
        PingWafCommand::User { .. }
        | PingWafCommand::Mode { .. }
        | PingWafCommand::Security { .. }
        | PingWafCommand::Config { .. }
        | PingWafCommand::Version { .. }
        | PingWafCommand::Upgrade(_) => {
            unreachable!("maintenance commands do not build a run mode")
        },
    }
}

#[cfg(test)]
mod tests;
