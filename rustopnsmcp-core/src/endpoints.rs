//! OPNsense REST API paths for the read tools and the collection searches.
//! The write paths of each governed kind live in the kind table,
//! [`crate::changeset::KindSpec`].
//!
//! OPNsense's core API follows a `/api/<module>/<controller>/<command>`
//! convention (<https://docs.opnsense.org/development/api.html>). The paths
//! below follow that documented convention and the module/controller names
//! OPNsense's own core plugins use. Reads and change-set writes are verified
//! against a live OPNsense 26.7.5 and 26.7.11 (opnsense-lab). A major firmware
//! upgrade, and an IDS rule update that downloads something, have only been
//! tested against a mock device.
//!
//! Search-style endpoints (`search_*`) are OPNsense's paginated list
//! convention: a `POST` with a JSON body (`current`, `rowCount`, `searchPhrase`)
//! and a response shaped `{"rows": [...], "rowCount": N, "total": N, ...}`.

/// System status. Module `core`, controller `system`.
pub const SYSTEM_STATUS: &str = "/api/core/system/status";

/// System time: uptime, load average, boot time. Module `diagnostics`,
/// controller `system`.
pub const SYSTEM_TIME: &str = "/api/diagnostics/system/systemTime";

/// Firmware and installed-version status. Module `core`, controller `firmware`.
pub const FIRMWARE_STATUS: &str = "/api/core/firmware/status";

/// Whether a firmware job holds the lock: `{"status": "ready" | "busy"}` (GET).
pub const FIRMWARE_RUNNING: &str = "/api/core/firmware/running";
/// The last firmware job: `status` (`running`, `done`, `reboot`, `error`) and
/// its `log` (GET).
pub const FIRMWARE_UPGRADE_STATUS: &str = "/api/core/firmware/upgradestatus";
/// Start an update check (POST). Answers `status` and `msg_uuid`.
pub const FIRMWARE_CHECK: &str = "/api/core/firmware/check";
/// Start a minor update job (POST). Answers `status` and `msg_uuid`.
pub const FIRMWARE_UPDATE: &str = "/api/core/firmware/update";
/// Start a major upgrade job (POST). Answers `status` and `msg_uuid`.
pub const FIRMWARE_UPGRADE: &str = "/api/core/firmware/upgrade";
/// Reboot the device (POST). Answers `status` and `msg_uuid`.
pub const FIRMWARE_REBOOT: &str = "/api/core/firmware/reboot";

/// Interface overview. Module `interfaces`, controller `overview`.
pub const INTERFACES_OVERVIEW: &str = "/api/interfaces/overview/interfacesInfo";

/// Firewall filter rules, paginated search. Module `firewall`, controller `filter`.
///
/// `search_rule` iterates only the MVC ("automation") rule set. Legacy GUI
/// rules are merged in starting with OPNsense 25.1; on 24.7 and earlier this
/// endpoint returns a partial or empty list with nothing in the response to
/// signal the gap.
pub const FIREWALL_RULES_SEARCH: &str = "/api/firewall/filter/search_rule";

/// Firewall aliases, paginated search. Module `firewall`, controller `alias`.
pub const ALIASES_SEARCH: &str = "/api/firewall/alias/search_item";

/// Per-alias `pf` table size and last-update time, keyed by alias name under
/// `details`. Module `firewall`, controller `alias`. Read-only.
pub const ALIASES_TABLE_SIZE: &str = "/api/firewall/alias/getTableSize";

/// The live `pf` table entries of one alias. Module `firewall`, controller
/// `alias_util`; `listAction($alias)` pages like `search_*` and treats
/// `rowCount: -1` as "all rows". `alias` must already have passed
/// `crate::tools::feed::validate_alias_name`, since it is interpolated.
#[must_use]
pub fn alias_util_list(alias: &str) -> String {
    format!("/api/firewall/alias_util/list/{alias}")
}

/// Outbound NAT rules, paginated search. Module `firewall`, controller `source_nat`.
pub const NAT_OUTBOUND_SEARCH: &str = "/api/firewall/source_nat/search_rule";

/// 1:1 NAT rules, paginated search. Module `firewall`, controller `one_to_one`.
pub const NAT_ONE_TO_ONE_SEARCH: &str = "/api/firewall/one_to_one/search_rule";

/// Static routes, paginated search. Module `routes`, controller `routes`.
pub const ROUTES_SEARCH: &str = "/api/routes/routes/search_route";

/// Gateway status. Module `routes`, controller `gateway`.
pub const GATEWAYS_STATUS: &str = "/api/routes/gateway/status";

/// Legacy ISC DHCPv4 leases. **Absent on 26.7.5** (404 seen on opnsense-lab);
/// used only when neither Dnsmasq nor Kea is enabled.
pub const DHCP_LEASES_SEARCH: &str = "/api/dhcpv4/leases/search_lease";

/// Dnsmasq settings. `dnsmasq.enable` is `"1"` when the Dnsmasq service is on. Seen on 26.7.5.
pub const DNSMASQ_SETTINGS_GET: &str = "/api/dnsmasq/settings/get";
/// Dnsmasq DHCP leases, paginated search. Seen on 26.7.5 (envelope with `rows`, `total`, `interfaces`).
pub const DNSMASQ_LEASES_SEARCH: &str = "/api/dnsmasq/leases/search";
/// Kea DHCPv4 settings. `dhcpv4.general.enabled` is `"1"` when Kea DHCPv4 is on. Seen on 26.7.5.
pub const KEA_DHCPV4_GET: &str = "/api/kea/dhcpv4/get";
/// Kea DHCPv4 leases, paginated search. Seen on 26.7.5 (envelope plus `stats` and `interfaces`).
pub const KEA_LEASES4_SEARCH: &str = "/api/kea/leases4/search";

/// pf states, paginated search (`POST` only: a `GET` answers an empty page).
pub const PF_STATES_SEARCH: &str = "/api/diagnostics/firewall/query_states";
/// ARP table, paginated search. Module `diagnostics`, controller `interface`.
pub const ARP_SEARCH: &str = "/api/diagnostics/interface/search_arp";
/// IPv6 neighbour table, paginated search.
pub const NDP_SEARCH: &str = "/api/diagnostics/interface/search_ndp";
/// pf counters (`pfctl -s info`), under `info`.
pub const PF_STATISTICS_INFO: &str = "/api/diagnostics/firewall/pf_statistics/info";
/// Process activity (`top`): `headers` and `details`.
pub const ACTIVITY: &str = "/api/diagnostics/activity/get_activity";
/// CARP and VIP status: `rows` plus a `carp` object.
pub const VIP_STATUS: &str = "/api/diagnostics/interface/get_vip_status";

/// Firewall log, newest entry first. The device returns 1000 entries when no
/// `limit` is sent, and the shared HTTP client sends no query strings.
pub const FIREWALL_LOG: &str = "/api/diagnostics/firewall/log";

/// IPsec phase 1 sessions, paginated search.
pub const IPSEC_PHASE1_SEARCH: &str = "/api/ipsec/sessions/search_phase1";
/// IPsec phase 2 sessions of the connection named by the body's `id`.
pub const IPSEC_PHASE2_SEARCH: &str = "/api/ipsec/sessions/search_phase2";
/// OpenVPN sessions, paginated search.
pub const OPENVPN_SESSIONS_SEARCH: &str = "/api/openvpn/service/search_sessions";
/// WireGuard interfaces and peers, paginated.
pub const WIREGUARD_SHOW: &str = "/api/wireguard/service/show";

/// Kea DHCPv6 settings. `dhcpv6.general.enabled` is `"1"` when it is on.
pub const KEA_DHCPV6_GET: &str = "/api/kea/dhcpv6/get";
/// Kea DHCPv6 leases, paginated search.
pub const KEA_LEASES6_SEARCH: &str = "/api/kea/leases6/search";

/// Unbound host overrides, paginated search; aliases nest under `_children`.
pub const UNBOUND_HOST_OVERRIDES_SEARCH: &str = "/api/unbound/settings/search_host_override";
/// Unbound query forwards, paginated search.
pub const UNBOUND_FORWARDS_SEARCH: &str = "/api/unbound/settings/search_forward";
/// Unbound statistics, under `data`.
pub const UNBOUND_STATS: &str = "/api/unbound/diagnostics/stats";

/// FRR BGP neighbours, under `response`. Absent (404) without os-frr.
pub const FRR_BGP_NEIGHBORS: &str = "/api/quagga/diagnostics/bgpneighbors";
/// FRR IPv4 routes, paginated search. Absent (404) without os-frr.
pub const FRR_ROUTES4_SEARCH: &str = "/api/quagga/diagnostics/search_generalroute4";
/// FRR IPv6 routes, paginated search. Absent (404) without os-frr.
pub const FRR_ROUTES6_SEARCH: &str = "/api/quagga/diagnostics/search_generalroute6";

/// This firewall's config.xml backups, newest first, under `items`.
pub const CONFIG_BACKUPS: &str = "/api/core/backup/backups/this";

/// One config.xml backup as raw XML. `backup` must already have passed
/// `crate::tools::backup::validate_backup_id`, since it is interpolated.
#[must_use]
pub fn config_backup_download(backup: &str) -> String {
    format!("/api/core/backup/download/this/{backup}")
}

/// Restore one backup over config.xml (POST). Answers `{"status": "reverted"}`;
/// `not_found` or `failed` otherwise. `backup` must already have passed
/// `crate::tools::backup::validate_backup_id`, since it is interpolated.
#[must_use]
pub fn config_backup_revert(backup: &str) -> String {
    format!("/api/core/backup/revertBackup/{backup}")
}

/// `diff -u` from `older` to `newer`, HTML-escaped lines under `items`. Both
/// ids must already have passed `crate::tools::backup::validate_backup_id`.
#[must_use]
pub fn config_backup_diff(older: &str, newer: &str) -> String {
    format!("/api/core/backup/diff/this/{newer}/{older}")
}

/// Certificates, paginated search. **Rows carry the private key.**
pub const CERTS_SEARCH: &str = "/api/trust/cert/search";
/// Certificate authorities, paginated search. **Rows carry the private key.**
pub const CAS_SEARCH: &str = "/api/trust/ca/search";
/// Users, paginated search. **Rows carry password, OTP and API key fields.**
pub const USERS_SEARCH: &str = "/api/auth/user/search";
/// Groups, paginated search.
pub const GROUPS_SEARCH: &str = "/api/auth/group/search";

/// Destination NAT (port forwards), paginated search. Present on 26.7.5.
pub const NAT_PORT_FORWARD_SEARCH: &str = "/api/firewall/d_nat/search_rule";
/// NPTv6 rules, paginated search.
pub const NAT_NPT_SEARCH: &str = "/api/firewall/npt/search_rule";

/// VLANs, paginated search. Module `interfaces`, controller `vlan_settings`.
pub const VLAN_SEARCH: &str = "/api/interfaces/vlan_settings/search_item";
/// Virtual IPs, paginated search. Rows carry the CARP `password`.
pub const VIP_SEARCH: &str = "/api/interfaces/vip_settings/search_item";
/// Dnsmasq DHCP hosts (reservations and host overrides), paginated search.
pub const DNSMASQ_HOSTS_SEARCH: &str = "/api/dnsmasq/settings/search_host";

/// Outbound NAT settings: `filter.general.snat_mode` (GET).
pub const SOURCE_NAT_SETTINGS: &str = "/api/firewall/source_nat/get";

/// IDS settings; `ids.general.enabled` is `"1"` when IDS is on (GET).
pub const IDS_SETTINGS_GET: &str = "/api/ids/settings/get";
/// IDS installable rulesets as a search envelope (GET answers every row).
pub const IDS_RULESETS: &str = "/api/ids/settings/listRulesets";
/// Start the IDS rule download detached (POST). The `1` makes it detach; the
/// answer's `status` is the job's UUID.
pub const IDS_UPDATE_RULES: &str = "/api/ids/service/updateRules/1";

/// Default page size for `search_*` endpoints when a tool call omits one.
pub const DEFAULT_ROW_COUNT: u32 = 200;
