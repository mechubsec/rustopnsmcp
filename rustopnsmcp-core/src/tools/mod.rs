//! The MCP tool surface.
//!
//! Reads follow the mechub convention: `list_opnsense_<noun>` for
//! collections and `get_opnsense_<noun>` for single objects or status (spec
//! §3.1). Change-set tools govern writes to firewall aliases and filter rules.

pub mod backup;
pub mod changeset;
pub mod diagnostics;
pub mod feed;
pub mod firmware;
pub mod fleet;
pub mod identity;
pub mod ids;
pub mod read;
pub mod services;
pub mod vpn;

/// The sentence every tool description carries (spec §3.1: "Every tool
/// description states its redaction contract").
pub const REDACTION_CONTRACT: &str = "Output is redacted: values matching known secret \
    patterns (API keys and secrets, pre-shared keys, private keys, certificates, password \
    hashes) are replaced before being returned, and device-sourced content is marked as \
    untrusted.";

/// Every tool this server registers.
///
/// Kept in one place so `filter_tools_for_scope` and the registry guard read
/// the same list.
pub const TOOL_NAMES: &[&str] = &[
    "get_device_list",
    "gather_device_facts",
    "opnsmcp_status",
    "add_device",
    "reload_devices",
    "get_opnsense_system_status",
    "get_opnsense_firmware_status",
    "list_opnsense_interfaces",
    "list_opnsense_firewall_rules",
    "list_opnsense_aliases",
    "get_opnsense_feed_status",
    "list_opnsense_nat_rules",
    "list_opnsense_routes",
    "list_opnsense_vlans",
    "list_opnsense_virtual_ips",
    "list_opnsense_dhcp_hosts",
    "list_opnsense_gateways",
    "list_opnsense_dhcp_leases",
    "list_opnsense_pf_states",
    "list_opnsense_arp",
    "list_opnsense_ndp",
    "get_opnsense_pf_statistics",
    "list_opnsense_firewall_log",
    "get_opnsense_activity",
    "get_opnsense_carp_status",
    "get_opnsense_vpn_report",
    "list_opnsense_dhcpv6_leases",
    "list_opnsense_unbound_overrides",
    "get_opnsense_unbound_stats",
    "list_opnsense_config_backups",
    "get_opnsense_config_backup",
    "get_opnsense_config_backup_diff",
    "get_opnsense_cert_expiry_report",
    "list_opnsense_users",
    "list_opnsense_groups",
    "list_opnsense_frr_bgp_neighbors",
    "list_opnsense_frr_routes",
    "get_opnsense_config_fingerprint",
    "create_opnsense_change_set",
    "approve_opnsense_change_set",
    "apply_opnsense_change_set",
    "confirm_opnsense_change_set",
    "cancel_opnsense_change_set",
    "get_opnsense_change_set_status",
    "list_opnsense_change_sets",
    "upgrade_opnsense_firmware",
    "revert_opnsense_config_backup",
    "update_opnsense_ids_rules",
];

/// The mutating tools, passed to `mecmcp_server::authorize_call`.
///
/// A wildcard tool scope permits everything except these. Status, list and
/// the fingerprint are reads, as in rustjunosmcp; cancel changes stored state
/// and is a write here.
pub const WRITE_TOOLS: &[&str] = &[
    "apply_opnsense_change_set",
    "approve_opnsense_change_set",
    "cancel_opnsense_change_set",
    "confirm_opnsense_change_set",
    "create_opnsense_change_set",
    "add_device",
    "reload_devices",
    "upgrade_opnsense_firmware",
    "revert_opnsense_config_backup",
    "update_opnsense_ids_rules",
];
