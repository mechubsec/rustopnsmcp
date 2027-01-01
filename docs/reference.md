# rustopnsmcp reference

Detail behind the [README](../README.md): what has been verified, what the server covers, its limits and its tools.

## Status

Beta: run it in a lab, not against production firewalls. It has run only against the
maintainer's lab firewall so far.

**Verified against OPNsense 26.7.5 and 26.7.11 (opnsense-lab):** every read, change
sets of every kind it writes, the confirm window, a forced partial apply, a config
revert, and a firmware update and reboot. On 26.7.5, an IDS rule update that
downloaded a ruleset.

## What it covers

It covers OPNsense reads and governed writes (aliases, filter rules, NAT, static
routes, VLANs, virtual IPs, Dnsmasq hosts) through mecmcp change sets (plan, digest,
approval, apply with a drift check), scoped tokens and audit, all over the OPNsense REST API with an API key and secret
from the environment or an owner-only file; TLS is always verified.

## Limits

- Writes persist to `config.xml` immediately and take effect on `apply`; a
  partial apply is a reachable, reported outcome.
- Applying filter rules opens a confirm window that this server enforces, not the
  firewall (OPNsense 26.7 removed savepoints). A rule that cuts the server off
  also blocks the revert until it can reach the firewall again.
- The three direct-commit tools change the device with no change set, no
  approval step and no automatic rollback. Without `confirm: true` each returns
  a plan; with it, each needs `--allow-direct-commit`. Device leases in
  `--device-lease-dir` (default `/var/lib/rustopnsmcp/device-leases`) keep two
  servers from writing to one device at once.
- A major firmware `upgrade` has only been tested against a mock device.
- Virtual IPs in CARP mode cannot be changed, and outbound NAT only in hybrid or
  manual mode.
- Automatic and legacy filter rules can be listed but not changed.

## Tools

The server has 48 tools.

| Group | Tools |
|---|---|
| Fleet | `get_device_list`, `gather_device_facts`, `opnsmcp_status`, `add_device`, `reload_devices` |
| Reads | `get_opnsense_system_status`, `get_opnsense_firmware_status`, `list_opnsense_interfaces`, `list_opnsense_firewall_rules`, `list_opnsense_aliases`, `get_opnsense_feed_status`, `list_opnsense_nat_rules`, `list_opnsense_routes`, `list_opnsense_vlans`, `list_opnsense_virtual_ips`, `list_opnsense_dhcp_hosts`, `list_opnsense_gateways`, `list_opnsense_dhcp_leases` |
| Diagnostics | `list_opnsense_pf_states`, `list_opnsense_arp`, `list_opnsense_ndp`, `get_opnsense_pf_statistics`, `list_opnsense_firewall_log`, `get_opnsense_activity`, `get_opnsense_carp_status` |
| VPN, DHCP, DNS, routing | `get_opnsense_vpn_report`, `list_opnsense_dhcpv6_leases`, `list_opnsense_unbound_overrides`, `get_opnsense_unbound_stats`, `list_opnsense_frr_bgp_neighbors`, `list_opnsense_frr_routes` |
| Backups, certificates, accounts | `list_opnsense_config_backups`, `get_opnsense_config_backup`, `get_opnsense_config_backup_diff`, `get_opnsense_cert_expiry_report`, `list_opnsense_users`, `list_opnsense_groups` |
| Direct commits (`--allow-direct-commit`) | `upgrade_opnsense_firmware`, `revert_opnsense_config_backup`, `update_opnsense_ids_rules` |
| Change control | `get_opnsense_config_fingerprint`, `create_opnsense_change_set`, `approve_opnsense_change_set`, `apply_opnsense_change_set`, `confirm_opnsense_change_set`, `cancel_opnsense_change_set`, `get_opnsense_change_set_status`, `list_opnsense_change_sets` |

## Design

Authentication, transport, audit, policy, inventory, redaction and change control come from
[`mecmcp`](https://github.com/mechubsec/mecmcp), the shared Rust foundation. The OPNsense
resource model, tool surface and workflows live here. The sibling servers and their status are in
[mecmcp's server list](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp).

Design and scope: [mecmcp#425](https://github.com/mechubsec/mecmcp/issues/425).

## Other documents

- [Filesystem layout](../packaging/FILESYSTEM.md): paths, owners and modes for the LXC package.
- [Agent-guided install](../guides/agent-install.md): the longer procedure an AI agent can follow, including Docker.
- [Operating rustopnsmcp](OPERATIONS.md): SIGHUP reload, write policy, token write limits, lab mode, health, upgrades.
