use super::*;
#[cfg(not(feature = "edge"))]
use clap::Parser as _;

/// Parses an invocation the way [`crate::cli::parse_pingwaf_cli`] does,
/// without reading the process arguments.
#[cfg(not(feature = "edge"))]
fn parse_command(args: &[&str]) -> PingWafCommand {
    PingWafCli::try_parse_from(args)
        .expect("the invocation must parse")
        .command
}

#[cfg(not(feature = "edge"))]
#[test]
fn config_subcommands_are_maintenance_commands() {
    // Every `config` subcommand talks to PostgreSQL and exits; routing one
    // of them to `build_run_mode` would hit its `unreachable!` arm.
    let cases: [&[&str]; 3] = [
        &["pingwaf", "config", "history"],
        &["pingwaf", "config", "show", "42"],
        &["pingwaf", "config", "rollback", "7", "--yes"],
    ];
    for args in cases {
        let command = parse_command(args);
        assert!(
            matches!(&command, PingWafCommand::Config { .. }),
            "{args:?} must parse as the config command"
        );
        assert!(
            is_maintenance_command(&command),
            "{args:?} must be routed to admin::run"
        );
    }
}

#[cfg(not(feature = "edge"))]
#[test]
fn only_maintenance_commands_skip_building_a_run_mode() {
    for mode in crate::cli::RUN_MODES {
        let command = parse_command(&["pingwaf", mode]);
        assert!(
            !is_maintenance_command(&command),
            "{mode} must start a run mode"
        );
    }

    let cases: [&[&str]; 3] = [
        &["pingwaf", "user", "list"],
        &["pingwaf", "mode", "observe"],
        &["pingwaf", "security", "allowlist", "off"],
    ];
    for args in cases {
        let command = parse_command(args);
        assert!(
            is_maintenance_command(&command),
            "{args:?} must be routed to admin::run"
        );
    }
}

#[test]
fn all_addrs_ipv6_rejects_mixed_families() {
    assert!(all_addrs_ipv6("[::]:80"));
    assert!(all_addrs_ipv6("[::]:80, [2001:db8::1]:80"));
    assert!(!all_addrs_ipv6("0.0.0.0:80"));
    // `IPV6_V6ONLY` is a per-socket option and cannot be applied to a
    // list that also contains an IPv4 listener.
    assert!(!all_addrs_ipv6("[::]:80,0.0.0.0:80"));
    assert!(!all_addrs_ipv6(""));
}

#[test]
fn public_listen_addr_defaults_to_the_dual_stack_wildcard() {
    // `std::env` is process-global; hold the lock while switching keys so
    // no other test observes a half-configured environment.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    const KEYS: [&str; 2] =
        ["PINGWAF_LISTEN_HTTP_ADDR", "PINGWAF_ANALYSIS_HTTP_ADDR"];
    fn clear() {
        for key in KEYS {
            unsafe { std::env::remove_var(key) };
        }
    }
    clear();

    let default = public_listen_addr(KEYS[0], KEYS[1], 80);
    if ipv6_wildcard_bindable() {
        assert_eq!(default, "[::]:80");
    } else {
        // A host with IPv6 disabled must still start.
        assert_eq!(default, "0.0.0.0:80");
    }

    unsafe { std::env::set_var(KEYS[0], "127.0.0.1:8080") };
    assert_eq!(public_listen_addr(KEYS[0], KEYS[1], 80), "127.0.0.1:8080");

    // The older analysis spelling still works, and the newer key wins.
    clear();
    unsafe { std::env::set_var(KEYS[1], "0.0.0.0:8000") };
    assert_eq!(public_listen_addr(KEYS[0], KEYS[1], 80), "0.0.0.0:8000");
    unsafe { std::env::set_var(KEYS[0], "[::1]:8001") };
    assert_eq!(public_listen_addr(KEYS[0], KEYS[1], 80), "[::1]:8001");

    clear();
}
