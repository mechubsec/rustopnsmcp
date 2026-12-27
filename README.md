<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustopnsmcp</h1>

<p align="center">a mechub project — enterprise MCP server for OPNsense — curated tools, scoped access, audited change control</p>

<p align="center"><img src="https://img.shields.io/badge/status-beta-yellow" alt="status: beta"></p>

> **Unofficial / community project.** This is an independent community project and does not claim affiliation with or endorsement by Deciso B.V. or the OPNsense project. Product names and trademarks are used only to identify the systems with which the software interoperates.

---

`rustopnsmcp` is the OPNsense member of the mechub MCP server family. It does
for OPNsense what [`rustjunosmcp`](https://github.com/mechubsec/rustjunosmcp)
does for Junos, [`rustpanosmcp`](https://github.com/mechubsec/rustpanosmcp)
for PAN-OS and [`rustunifimcp`](https://github.com/mechubsec/rustunifimcp)
for UniFi: a curated, scoped, audited MCP surface over one vendor's management
API.

It is built **mecmcp-native**: authentication, transport, audit, policy,
inventory, redaction and change control all come from
[`mecmcp`](https://github.com/mechubsec/mecmcp), the shared Rust foundation.
What lives here is the OPNsense resource model, the tool surface and the
workflows.

## Status

**[v1.1.2](https://github.com/mechubsec/rustopnsmcp/releases/tag/v1.1.2) is the current release (beta).** It has run only
against the maintainer's lab firewall so far.

**Verified against OPNsense 26.7.5 and 26.7.11 (opnsense-lab):** every read, change
sets of every kind it writes, the confirm window, a forced partial apply, a config
revert, and a firmware update and reboot.

It covers OPNsense reads and governed writes (aliases, filter rules, NAT, static
routes, VLANs, virtual IPs, Dnsmasq hosts) through mecmcp change sets (plan, digest,
approval, apply with a drift check), scoped tokens and audit, all over the OPNsense REST API with an API key and secret
from the environment or an owner-only file; TLS is always verified.

Limits, stated plainly:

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
- A major firmware `upgrade`, and an IDS rule update that downloads something, have
  only been tested against a mock device.
- Virtual IPs in CARP mode cannot be changed, and outbound NAT only in hybrid or
  manual mode.
- Automatic and legacy filter rules can be listed but not changed.

### Tools

| Group | Tools |
|---|---|
| Fleet | `get_device_list`, `gather_device_facts`, `opnsmcp_status`, `add_device`, `reload_devices` |
| Reads | `get_opnsense_system_status`, `get_opnsense_firmware_status`, `list_opnsense_interfaces`, `list_opnsense_firewall_rules`, `list_opnsense_aliases`, `get_opnsense_feed_status`, `list_opnsense_nat_rules`, `list_opnsense_routes`, `list_opnsense_vlans`, `list_opnsense_virtual_ips`, `list_opnsense_dhcp_hosts`, `list_opnsense_gateways`, `list_opnsense_dhcp_leases` |
| Diagnostics | `list_opnsense_pf_states`, `list_opnsense_arp`, `list_opnsense_ndp`, `get_opnsense_pf_statistics`, `list_opnsense_firewall_log`, `get_opnsense_activity`, `get_opnsense_carp_status` |
| VPN, DHCP, DNS, routing | `get_opnsense_vpn_report`, `list_opnsense_dhcpv6_leases`, `list_opnsense_unbound_overrides`, `get_opnsense_unbound_stats`, `list_opnsense_frr_bgp_neighbors`, `list_opnsense_frr_routes` |
| Backups, certificates, accounts | `list_opnsense_config_backups`, `get_opnsense_config_backup`, `get_opnsense_config_backup_diff`, `get_opnsense_cert_expiry_report`, `list_opnsense_users`, `list_opnsense_groups` |
| Direct commits (`--allow-direct-commit`) | `upgrade_opnsense_firmware`, `revert_opnsense_config_backup`, `update_opnsense_ids_rules` |
| Change control | `get_opnsense_config_fingerprint`, `create_opnsense_change_set`, `approve_opnsense_change_set`, `apply_opnsense_change_set`, `confirm_opnsense_change_set`, `cancel_opnsense_change_set`, `get_opnsense_change_set_status`, `list_opnsense_change_sets` |

Design and scope: [mecmcp#425](https://github.com/mechubsec/mecmcp/issues/425).

## Install with your agent

Paste this into Claude Code, Codex, Hermes or another coding agent. It follows
[guides/agent-install.md](guides/agent-install.md) from the latest release tag,
verifies the release, and asks before it runs anything:

```text
Install rustopnsmcp from https://github.com/mechubsec/rustopnsmcp by following guides/agent-install.md in its latest release tag. Verify the release before installing, ask me where to run it, which OPNsense firewalls it can reach and what access it gets, and show me every command before you run it.
```

The agent never needs a secret in chat: you write the inventory and credential
files yourself.

## License

Licensed under [MIT](LICENSE).

## Documentation

- [Operating rustopnsmcp](docs/OPERATIONS.md): SIGHUP reload, health, audit, upgrades.
- [Filesystem layout](packaging/FILESYSTEM.md): paths, owners and modes for the LXC package.
- [Set up in a Debian 13 LXC](docs/HOW-TO-SETUP-LXC.md): download, install, token, TLS override, journal forwarding.
- [Set up in Docker](docs/HOW-TO-SETUP-DOCKER.md): prepare mounts, mint a token, run, TLS, Compose.
- [Audit records](docs/AUDIT.md): fields, device pseudonyms, key custody, evidence pipeline flags.
- [Metrics](docs/METRICS.md): the `/metrics` endpoint and the series it returns.
- [Threat model](docs/THREAT-MODEL.md): assets, trust boundaries, controls and limits.
- [Changelog](CHANGELOG.md): what has changed, by release.
- [Contributing](CONTRIBUTING.md): the gates a change must pass and the public-repo rules.
