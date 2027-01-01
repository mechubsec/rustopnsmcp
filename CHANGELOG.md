# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- The evidence export now gets a result record when an apply refuses a change
  set and marks it failed before writing anything.

### Added

- The audit record of a `create_opnsense_change_set` call says when lab mode
  approved the change set (`approval_waiver=lab-mode`, with its
  `change_set_id`). See [AUDIT.md](docs/AUDIT.md).

### Known limits

- A refusal that leaves the change set open, or a change set that expires
  unused, gets no result record.

## [1.1.2] - 2026-12-26

### Fixed

- In 1.0.0 to 1.1.1 the SSDF evidence export recorded no proposal, apply or
  result. It now sends all three with the approval or waiver. See
  [AUDIT.md](docs/AUDIT.md#evidence-pipeline-flags).
- In 1.0.0 to 1.1.1 a stop ended the process at once. It dropped records still
  in memory and could cut an apply short. A stop now refuses new changes,
  finishes the one in progress and flushes the export. The packaged unit allows
  300 seconds for it, and the Compose example 5 minutes. See
  [OPERATIONS.md](docs/OPERATIONS.md#stopping-and-restarting).

### Before going back to 1.1.1

- **Let every cancel in progress finish first.** 1.1.1 cannot read a confirm window that 1.1.2
  saved with an unfinished cancel.

### Known limits

- After a restart, later evidence records of an older change set carry an empty plan digest.
- A crash between sending a result and saving the state can lead to a second result record for
  one change set. So can a failed revert that is settled later, if its window could not be saved.
- A change set refused before its apply starts gets no result record.
- Over stdio, the reply to a change that finishes during a stop may be lost. The change and its
  record are not.

## [1.1.1] - 2026-12-26

### Security

- An approval given by `--lab-mode` no longer works once lab mode is off. A plan that lab mode
  approved before it was switched off has to be cancelled before you plan again. An open confirm
  window is not affected: confirming, cancelling and the automatic revert work as before.
- One very long line that repeats a word such as `authentication-key` tens of thousands of times
  no longer overflows the stack, which stopped the whole server.
- A PEM private key in text output is masked wherever it starts on a line. A key opened inside a
  quoted value had only its first line masked, and a key on a single line was not masked at all.
  **If a client read text with such a key, treat the key as seen and replace it.**

### Changed

- A change whose approval ran out is now recorded as `expired`, not `failed`.
- Dependency: mecmcp v0.41.0 -> v0.42.0.

## [1.1.0] - 2026-12-25

### Added

- Token write limits: `--write "<operation> [<kind> [<object>]]"` on `token add`
  and `token set-scopes` limits a token's change sets to operations, kinds and
  single objects (a UUID, or an alias name). `token list` shows each limit. A
  limited token cannot confirm a direct commit (audit reason
  `token_write_limit`). See
  [OPERATIONS.md](docs/OPERATIONS.md#token-write-limits).

### Changed

- On a server with a token store, a plan ends with the token that created it:
  apply is refused once that token is revoked or expired. This applies to every
  token, limited or not. **Plans pending across the upgrade must be made
  again.**
- Upgrading: restart the server on the new version before writing a token write
  limit. A 1.0.1 server still running cannot read the store: it keeps the old,
  unlimited one, and later revocations do not take effect.
- Downgrade: 1.0.1 and older will not start with a token store that holds a
  write limit. Revoke limited tokens before going back.

## [1.0.1] - 2026-12-24

No change to the tools or to how the server behaves.

### Added

- `server.json` and a release job that lists each release in the official MCP
  Registry, plus the image label the registry checks for ownership.

### Changed

- Dependency updates, including rmcp and tokio.

## [1.0.0] - 2026-12-24

The first release. It is verified live against OPNsense 26.7.5 and 26.7.11 only.

### Added

- `upgrade_opnsense_firmware`, `revert_opnsense_config_backup` and
  `update_opnsense_ids_rules`: direct commits that are a plan unless
  `confirm: true`, and then need `--allow-direct-commit` (refused with audit
  reason `direct_commit_disabled` before any request to the device). No
  approval step and no automatic rollback; the firmware and IDS jobs are started
  and not awaited; a config revert restores `config.xml` but not running
  services. Refused while a change set on the device is applying or in a confirm
  window. A revert is also refused if it would change this server's own access,
  and needs `allow_web_access_change` if it changes the web interface settings.
- `--device-lease-dir` (default `/var/lib/rustopnsmcp/device-leases`): a
  `mecmcp-device` lease per device, held by a confirmed direct commit, a
  change-set apply, a confirm or cancel of an open window, and the window's own
  revert, which retries while the lease is held. An unusable directory refuses
  startup. The packaged unit, tmpfiles, installer and image carry it.
- Change sets for port forwards, outbound, 1:1 and NPTv6 NAT, static routes,
  VLANs, virtual IPs (not CARP) and Dnsmasq hosts. The fingerprint covers every
  kind. Fingerprints and plans from an earlier build must be taken again.
  The fingerprint no longer covers passwords, which callers could have guessed
  offline from it.
- `list_opnsense_vlans`, `list_opnsense_virtual_ips` and
  `list_opnsense_dhcp_hosts`; an apply returns the UUIDs it created
  and, when a write is refused, the device's reason in `failure`.
- A write policy in `devices.json`. **A device without one refuses every change
  set**; see Write policy in `docs/OPERATIONS.md`.
- A confirm window for filter-rule applies (`confirm_timeout_mins`,
  `--commit-confirm-default-mins`), enforced by this server and kept across a
  restart; startup recovery of interrupted applies; `state resolve`.
- A create whose label already exists is refused, because rolling back a create
  with a lost answer could have deleted the older object.
- Nineteen read tools: pf states and counters, ARP and NDP, the firewall log,
  process activity, CARP status, a VPN report (IPsec, OpenVPN, WireGuard), DHCPv6
  leases, Unbound overrides and statistics, config.xml backups with a redacted body
  and diff, a certificate expiry report, users and groups, and FRR BGP neighbours
  and routes (with os-frr). User, certificate, VPN and BGP rows are built from an
  allow-list of fields, so a secret field cannot reach the output.
- `list_opnsense_nat_rules` also returns `port_forwards` and `npt`.
- `--feed-origin` (repeatable): lets change sets create `urltable` aliases for a
  mecfeedmcp feed. Every URL must be https on a configured origin with an exact
  `/feeds/opnsense-url-table/{address,prefix,domain}` path, and `updatefreq` is
  bounded to 0.25-365 days. Unset keeps refusing `urltable`; `url` stays refused.
  Closes #51.
- `get_opnsense_feed_status`: read-only report of the device's mecfeedmcp
  subscriptions (URL-table aliases pointing at `/feeds/opnsense-url-table/*`),
  with item counts, last update, and the mecfeed-serve ETag recomputed from
  the live pf table. Credentials are never returned.
- OPNsense read tools over the REST API, with the API key and secret taken from
  the environment or an owner-only file and TLS always verified.
- Governed writes through `mecmcp-changeset`: firewall aliases, then firewall
  filter rules, with a plan digest, a second-principal approval and a drift
  check at apply.
- Read tools renamed to the `list_opnsense_*` / `get_opnsense_*` convention, with
  `limit`, `offset` and `max_bytes` on every list tool.
- `get_opnsense_config_fingerprint`; `approve_opnsense_change_set` requires
  `expected_digest`; `apply_opnsense_change_set` binds the plan digest and the
  live fingerprint; confirm, cancel, status and list complete the change-set
  surface.
- Fleet tools: `get_device_list`, `gather_device_facts`, `opnsmcp_status`, and
  `add_device` with hardened credential handling.
- One audit record per `tools/call`, including calls rejected before a handler
  runs.
- The SSDF evidence pipeline and `--approval-digest-key-file`.
- Startup creates a missing audit HMAC key at first start.
- `/readyz` fails while a device refuses the API key.
- LXC packaging: a loopback systemd unit carrying the audit baseline, a site
  override example, a logrotate fragment for the audit file, and a reproducible
  tarball with `BUILD-INFO` and an SBOM.
- The LXC installer: it validates the package first, creates files already
  owned by the service user, preflights every destination, and refuses a wrong
  owner or mode instead of changing it.
- A container image brought to the Docker standard, and a Compose example.
- Operator documentation: an operations guide, the filesystem layout, setup
  guides for LXC and Docker, and audit, metrics and threat-model references.
- CI: package conformance on the real tarball and image; release workflows for
  the image (GHCR and Docker Hub) and the LXC tarball; a Trivy security
  workflow and Dependabot; a documentation gate (`scripts/check-docs.sh`).
- `scripts/parity-check.sh`, the gate that compares this server with
  `rustjunosmcp`.
- SIGHUP reloads the listener's TLS certificate and key, so a renewal no longer needs a
  restart (mechubsec/mecmcp#697). New handshakes get the new pair and open connections
  stay up. If the new pair is unusable the old one keeps serving and an error is logged.

### Changed

- Container images are published for `linux/amd64` and `linux/arm64`, so Apple
  Silicon pulls a native image instead of failing with `no matching manifest`
  (mechubsec/rustjunosmcp#648). Each platform builds on its own native runner.
- All tool output goes through `mecmcp-redact`.
- A single `mecmcp` pin is enforced in CI; the pin is now `v0.41.0`, and
  `--lab-mode` is the flag shared by every mecmcp server.
- Startup refusals converge on the shared validator's exit helper.
- `BUILD-INFO` keeps `git_commit` a bare SHA and records a dirty tree in
  `git_dirty`.
- The README carries an affiliation disclaimer and states what has been
  verified live and the limits.
- `list_opnsense_dhcp_leases` reads the enabled backend (Dnsmasq or Kea; ISC is
  gone on 26.7) and names it in `backend`. With both enabled, `backend` is
  `"dnsmasq+kea"`, each backend's page sits under its own key, and each gets half
  the `max_bytes` budget.
- `gather_device_facts` takes uptime and load from the system time and the
  product name from firmware status, and no longer returns `cpu_type` (26.7 has
  no source for it).
- `get_opnsense_system_status` is described as what 26.7 returns: an overall
  status code, a message and subsystem notices. Version and uptime come from
  `gather_device_facts`.
- Test-only `rcgen` now uses aws-lc-rs, so `ring` is no longer in the dependency graph
  and the only rustls provider is aws-lc-rs (TLS offers X25519MLKEM768 hybrid
  post-quantum key exchange by default).
- The container image runs on `distroless/base-nossl-debian13` instead of `cc-debian13`,
  dropping libssl3t64 (unfixed CVE-2026-124709); the binary is rustls-only.

### Fixed

- The configuration fingerprint and the update/delete pre-image check ignore pf
  counters, so live traffic no longer reads as drift.
- An alias lookup that 26.7 answers with the default template is treated as not
  found, so a delete is verified instead of reported `applied_unverified`.
- The filter apply accepts configd's `OK` output instead of rolling the change
  back.

### Security

- Dependencies updated for published security fixes.
- The server refuses to start on an existing audit HMAC key that is unsafe
  (symlink, not a regular file, readable by others, or not owned by the service
  user); a new key is published only once complete.
- `token add --device-selector` is refused until the server supplies device
  attributes, rather than accepted and ignored.
- `add_device` credential handling and concurrent-write safety hardened.
- Release images and tarballs are signed keyless with cosign.
- Rolling back an alias delete re-creates the alias. Before, the default-template
  answer read as "still there", so the rollback skipped it and reported success
  while the alias stayed deleted. A pre-image of a missing alias is now refused
  as not found.
- Config backups and their diffs redact the firmware subscription key and the PPP SIM PIN.
- `list_opnsense_interfaces` no longer returns the raw `config` and `carp` nodes, and
  `get_opnsense_firmware_status` drops `product_license`.

### Documentation

- README: `Install with your agent` prompt and `guides/agent-install.md` (verified, user-approved install steps for an AI agent).
