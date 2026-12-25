//! Command-line surface.
//!
//! `mecmcp_runtime::cli::Cli` is flattened rather than reimplemented, so every
//! shared flag — transport, bind, TLS, allowed hosts, audit, and the `token`
//! subcommand — behaves exactly as it does on the sibling servers.
//!
//! Phase 2a adds the change-set lifecycle for firewall aliases, so this now
//! carries `--lab-mode` / `--state-file` / `--approval-timeout-secs`, spelled
//! identically to every other mecmcp server.

use clap::Parser;
use std::path::PathBuf;

/// `rustopnsmcp` command line.
#[derive(Debug, Parser)]
#[command(name = "rustopnsmcp", version)]
pub struct OpnsCli {
    /// Flags shared with the rest of the mechub MCP family.
    #[command(flatten)]
    pub common: mecmcp_runtime::cli::Cli,

    /// `--lab-mode`, shared across mecmcp servers.
    #[command(flatten)]
    pub lab: mecmcp_runtime::cli::LabModeArgs,

    /// Absolute path to the change-set and operation state file.
    ///
    /// Spelled `--state-file` on every mecmcp server. **Without it the
    /// coordinator keeps change sets in memory only**: every approval,
    /// preview, and in-flight apply is lost on restart.
    #[arg(long = "state-file")]
    pub state_file: Option<PathBuf>,

    /// Directory for the cross-process device leases (one lock file per
    /// device). A confirmed direct commit and every change-set apply, confirm,
    /// cancel of an open window and window revert hold a device's lease, so
    /// two servers that share this directory cannot write to one device at
    /// once. A held lease is refused, not waited out. Must be usable: startup
    /// refuses otherwise.
    #[arg(
        long = "device-lease-dir",
        default_value = "/var/lib/rustopnsmcp/device-leases"
    )]
    pub device_lease_dir: PathBuf,

    /// How long a change set stays usable, in seconds.
    ///
    /// Spelled `--approval-timeout-secs` on every mecmcp server, and it
    /// configures the change-set coordinator's approval TTL — which is what
    /// actually expires an approval, rather than a window this server
    /// measured itself.
    ///
    /// The window runs from the moment the change set is **created**, not
    /// from approval, and it bounds the age of the pre-image the plan was
    /// built against.
    #[arg(long = "approval-timeout-secs", default_value = "3600")]
    pub approval_timeout_secs: u64,

    /// Allow the direct-commit tools (firmware upgrade, config.xml backup
    /// revert, IDS rule update), which change the device with no change set and
    /// no second-principal approval. Off by default. Spelled identically to
    /// rustjunosmcp; refused calls are audited with reason
    /// `direct_commit_disabled`.
    #[arg(long = "allow-direct-commit")]
    pub allow_direct_commit: bool,

    /// Default confirm window, in minutes, for a commit-confirmed filter-rule
    /// apply that omits `confirm_timeout_mins`. Must be >= 1. Spelled
    /// identically to rustjunosmcp.
    #[arg(long = "commit-confirm-default-mins", default_value_t = 10)]
    pub commit_confirm_default_mins: u32,

    /// Refuse `add_device` and `reload_devices`: the inventory changes only by
    /// editing devices.json and sending SIGHUP.
    #[arg(long = "inventory-readonly")]
    pub inventory_readonly: bool,

    /// Allow change sets to create `urltable` aliases that fetch a
    /// mecfeedmcp feed, from this origin only (`https://host[:port]`).
    /// Repeatable. Unset by default, which refuses every `urltable` alias.
    /// The URL path must be one of `/feeds/opnsense-url-table/{address,prefix,domain}`.
    #[arg(long = "feed-origin", value_name = "ORIGIN")]
    pub feed_origins: Vec<String>,

    /// Limit the token to these writes: `<operation> [<kind> [<object>]]`,
    /// e.g. "update alias blocklist". Repeatable. Only for `token add` and
    /// `token set-scopes`; refused everywhere else.
    #[arg(long = "write", value_name = "ENTRY", global = true)]
    pub write: Vec<String>,

    /// Approver tooling switches shared across mecmcp servers.
    #[command(flatten)]
    pub web_approver: mecmcp_runtime::cli::WebApproverArgs,

    /// Expose the `/metrics` (Prometheus) endpoint (streamable-http only).
    /// OFF by default: `/metrics` carries no MCP bearer auth of its own, so
    /// turning it on is an operator decision, not a default. As of
    /// `mecmcp-transport` 0.24.0, `/metrics` is restricted to loopback
    /// callers by `metrics_access_middleware`, independent of this flag.
    #[arg(long = "enable-metrics")]
    pub enable_metrics: bool,

    /// HTTP resource limits (streamable-http only). Defaults match
    /// `mecmcp_transport::LimitsConfig::default()` so an upgrade with no
    /// flags passed behaves exactly as before.
    #[command(flatten)]
    pub limits: LimitsArgs,
}

impl OpnsCli {
    /// Whether lab mode is enabled.
    #[must_use]
    pub fn lab_mode(&self) -> bool {
        self.lab.lab_mode
    }
}

/// CLI-configurable mirror of `mecmcp_transport::LimitsConfig`.
#[derive(Debug, clap::Args)]
pub struct LimitsArgs {
    /// Max request body bytes before HTTP 413. 0 = unlimited.
    #[arg(long, default_value_t = 10 * 1024 * 1024)]
    pub max_request_body_bytes: usize,

    /// Max concurrent in-flight requests across all callers. 0 = unlimited.
    #[arg(long, default_value_t = 64)]
    pub max_inflight_requests: usize,

    /// Max concurrent in-flight requests per bearer token. 0 = unlimited.
    #[arg(long, default_value_t = 16)]
    pub max_inflight_requests_per_token: usize,

    /// Max requests per second per source IP address. Set together with
    /// `--max-request-burst-per-ip`; `0`/`0` disables per-IP rate limiting.
    #[arg(long, default_value_t = 50)]
    pub max_requests_per_second_per_ip: u64,

    /// Max immediate request burst per source IP address.
    #[arg(long, default_value_t = 100)]
    pub max_request_burst_per_ip: u64,

    /// Max requests per second per bearer token.
    #[arg(long, default_value_t = 20)]
    pub max_requests_per_second_per_token: u64,

    /// Max immediate request burst per bearer token.
    #[arg(long, default_value_t = 40)]
    pub max_request_burst_per_token: u64,

    /// Max concurrent in-flight requests per target device. 0 = unlimited.
    #[arg(long, default_value_t = 4)]
    pub max_inflight_requests_per_device: usize,

    /// Max concurrent MCP sessions. 0 = unlimited.
    #[arg(long, default_value_t = 128)]
    pub max_sessions: usize,

    /// Max concurrent MCP sessions per bearer token. 0 = unlimited.
    #[arg(long, default_value_t = 16)]
    pub max_sessions_per_token: usize,

    /// Session idle timeout in seconds. 0 = disabled.
    #[arg(long, default_value_t = 300)]
    pub session_idle_timeout_secs: u64,

    /// Session max lifetime in seconds. 0 = disabled.
    #[arg(long, default_value_t = 3600)]
    pub session_max_lifetime_secs: u64,

    /// CIDR range of a reverse proxy or load balancer trusted to set
    /// `X-Forwarded-For` for per-IP rate limiting. Repeatable. Empty by
    /// default: without an explicit entry, `X-Forwarded-For` is never
    /// trusted and the per-IP rate-limit key is always the TCP peer address.
    #[arg(long = "trusted-proxy")]
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl LimitsArgs {
    /// Build the transport's `LimitsConfig` from the parsed flags.
    #[must_use]
    pub fn to_limits_config(&self) -> mecmcp_transport::LimitsConfig {
        mecmcp_transport::LimitsConfig {
            max_request_body_bytes: self.max_request_body_bytes,
            max_inflight_requests: self.max_inflight_requests,
            max_inflight_requests_per_token: self.max_inflight_requests_per_token,
            max_requests_per_second_per_ip: self.max_requests_per_second_per_ip,
            max_request_burst_per_ip: self.max_request_burst_per_ip,
            max_requests_per_second_per_token: self.max_requests_per_second_per_token,
            max_request_burst_per_token: self.max_request_burst_per_token,
            trusted_proxies: self.trusted_proxies.clone(),
            max_inflight_requests_per_device: self.max_inflight_requests_per_device,
            max_sessions: self.max_sessions,
            max_sessions_per_token: self.max_sessions_per_token,
            session_idle_timeout_secs: self.session_idle_timeout_secs,
            session_max_lifetime_secs: self.session_max_lifetime_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// There must be no way to ask for unverified TLS. If this test ever
    /// needs changing, the deployment is wrong, not the test.
    #[test]
    fn there_is_no_insecure_tls_flag() {
        for flag in [
            "--insecure",
            "--no-verify-tls",
            "--insecure-skip-verify",
            "--tls-no-verify",
        ] {
            let parsed = OpnsCli::try_parse_from(["rustopnsmcp", flag]);
            assert!(parsed.is_err(), "{flag} must not be accepted");
        }
    }

    #[test]
    fn fresh_install_gets_nonzero_rate_limits_without_operator_action() {
        let cli = OpnsCli::try_parse_from(["rustopnsmcp"]).expect("parses");
        assert!(cli.limits.max_requests_per_second_per_ip > 0);
        assert!(cli.limits.max_request_burst_per_ip > 0);
        assert!(cli.limits.max_requests_per_second_per_token > 0);
        assert!(cli.limits.max_request_burst_per_token > 0);
    }

    /// Every `LimitsArgs` default must match `LimitsConfig::default()` byte
    /// for byte: a mismatch here means the documented default and the
    /// enforced one have drifted.
    #[test]
    fn limits_defaults_match_transport_defaults() {
        let cli = OpnsCli::try_parse_from(["rustopnsmcp"]).expect("parses");
        let got = cli.limits.to_limits_config();
        let want = mecmcp_transport::LimitsConfig::default();
        assert_eq!(got.max_request_body_bytes, want.max_request_body_bytes);
        assert_eq!(got.max_inflight_requests, want.max_inflight_requests);
        assert_eq!(
            got.max_inflight_requests_per_token,
            want.max_inflight_requests_per_token
        );
        assert_eq!(
            got.max_requests_per_second_per_ip,
            want.max_requests_per_second_per_ip
        );
        assert_eq!(got.max_request_burst_per_ip, want.max_request_burst_per_ip);
        assert_eq!(
            got.max_requests_per_second_per_token,
            want.max_requests_per_second_per_token
        );
        assert_eq!(
            got.max_request_burst_per_token,
            want.max_request_burst_per_token
        );
        assert_eq!(
            got.max_inflight_requests_per_device,
            want.max_inflight_requests_per_device
        );
        assert_eq!(got.max_sessions, want.max_sessions);
        assert_eq!(got.max_sessions_per_token, want.max_sessions_per_token);
        assert_eq!(
            got.session_idle_timeout_secs,
            want.session_idle_timeout_secs
        );
        assert_eq!(
            got.session_max_lifetime_secs,
            want.session_max_lifetime_secs
        );
    }

    #[test]
    fn metrics_are_off_by_default_but_operator_configurable() {
        let cli = OpnsCli::try_parse_from(["rustopnsmcp"]).expect("parses");
        assert!(!cli.enable_metrics);

        let cli = OpnsCli::try_parse_from(["rustopnsmcp", "--enable-metrics"]).expect("parses");
        assert!(cli.enable_metrics);
    }

    #[test]
    fn lab_mode_and_state_file_default_off_but_operator_configurable() {
        let cli = OpnsCli::try_parse_from(["rustopnsmcp"]).expect("parses");
        assert!(!cli.lab_mode());
        assert!(cli.state_file.is_none());
        assert_eq!(cli.approval_timeout_secs, 3600);

        let cli = OpnsCli::try_parse_from([
            "rustopnsmcp",
            "--lab-mode",
            "--state-file",
            "/var/lib/rustopnsmcp/changeset-state.json",
            "--approval-timeout-secs",
            "600",
        ])
        .expect("parses");
        assert!(cli.lab_mode());
        assert_eq!(
            cli.state_file,
            Some(std::path::PathBuf::from(
                "/var/lib/rustopnsmcp/changeset-state.json"
            ))
        );
        assert_eq!(cli.approval_timeout_secs, 600);
    }

    #[test]
    fn the_server_flags_match_rustjunosmcp_defaults() {
        let cli = OpnsCli::try_parse_from(["rustopnsmcp"]).expect("parses");
        assert!(!cli.allow_direct_commit);
        assert_eq!(cli.commit_confirm_default_mins, 10);
        assert!(!cli.inventory_readonly);
        assert_eq!(
            cli.device_lease_dir,
            std::path::PathBuf::from("/var/lib/rustopnsmcp/device-leases")
        );
        assert!(cli.feed_origins.is_empty());
        assert!(!cli.web_approver.web_enabled_approver);

        let cli = OpnsCli::try_parse_from([
            "rustopnsmcp",
            "--allow-direct-commit",
            "--commit-confirm-default-mins",
            "5",
            "--inventory-readonly",
            "--feed-origin",
            "https://feeds.example.org:8443",
            "--web-enabled-approver",
        ])
        .expect("parses");
        assert!(cli.allow_direct_commit);
        assert_eq!(cli.commit_confirm_default_mins, 5);
        assert!(cli.inventory_readonly);
        assert_eq!(cli.feed_origins, ["https://feeds.example.org:8443"]);
        assert!(cli.web_approver.web_enabled_approver);
    }

    /// The shared `token` subcommand must remain reachable through the
    /// flattened CLI, since this is how an operator mints, revokes, and
    /// rotates bearer tokens.
    #[test]
    fn the_token_subcommand_is_reachable() {
        let cli = OpnsCli::try_parse_from([
            "rustopnsmcp",
            "token",
            "list",
            "--tokens-file",
            "/etc/rustopnsmcp/tokens.json",
        ])
        .expect("parses");
        assert!(matches!(
            cli.common.command,
            Some(mecmcp_runtime::cli::Command::Token { .. })
        ));
    }

    /// `state resolve` is the shared subcommand; it takes the digest key file
    /// the server uses.
    #[test]
    fn state_resolve_parses_with_the_approval_digest_key_file() {
        let id = "a".repeat(64);
        let cli = OpnsCli::try_parse_from([
            "rustopnsmcp",
            "state",
            "resolve",
            "--state-file",
            "/var/lib/rustopnsmcp/changeset-state.json",
            "--operation-id",
            &id,
            "--disposition",
            "discarded",
            "--confirmation",
            &format!("RESOLVED {id} AS DISCARDED"),
            "--approval-digest-key-file",
            "/etc/rustopnsmcp/approval.key",
        ])
        .expect("parses");
        let Some(mecmcp_runtime::cli::Command::State {
            action:
                mecmcp_runtime::cli::StateAction::Resolve {
                    approval_digest_key_file,
                    ..
                },
        }) = cli.common.command
        else {
            panic!("not parsed as state resolve");
        };
        assert_eq!(
            approval_digest_key_file,
            Some(PathBuf::from("/etc/rustopnsmcp/approval.key"))
        );
    }
    /// `global = true` is what carries `--write` into the shared `token`
    /// subcommands, which this crate cannot add flags to.
    #[test]
    fn write_reaches_the_shared_token_subcommands() {
        for action in ["add", "set-scopes"] {
            let cli = OpnsCli::try_parse_from([
                "rustopnsmcp",
                "token",
                action,
                "--tokens-file",
                "tokens.json",
                "--name",
                "alias-updater",
                "--devices",
                "*",
                "--tools",
                "*",
                "--write",
                "update alias blocklist",
                "--write",
                "delete rule",
            ])
            .expect("parses");
            assert_eq!(cli.write, ["update alias blocklist", "delete rule"]);
        }
    }
}
