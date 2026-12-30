<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustopnsmcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/rustopnsmcp/releases"><img alt="rustopnsmcp version" src="https://img.shields.io/github/v/release/mechubsec/rustopnsmcp?label=rustopnsmcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/rustopnsmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/rustopnsmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

An MCP server for OPNsense firewalls: an AI agent can read a firewall and propose changes, with scoped tokens, an audit trail and, by default, a second person's approval for each change set. It is **beta** and has run only against the maintainer's lab firewall (OPNsense 26.7.5 and 26.7.11): run it in a lab, not on production gear.

## How to install

### Manual

You need an x86_64 Debian 13 host (an unprivileged LXC with `nesting=1`), root, `cosign` 3, and an OPNsense API key and secret. Run as root:

```bash
apt-get update && apt-get install -y curl ca-certificates
version=1.1.2
archive=rustopnsmcp-v${version}-x86_64-unknown-linux-gnu.tar.gz
base=https://github.com/mechubsec/rustopnsmcp/releases/download/v${version}
curl -fsSLO "$base/$archive"
curl -fsSLO "$base/$archive.sha256"
curl -fsSLO "$base/$archive.cosign.bundle"
sha256sum -c "$archive.sha256"
cosign verify-blob --bundle "$archive.cosign.bundle" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-github-workflow-repository mechubsec/rustopnsmcp \
  --certificate-github-workflow-ref "refs/tags/v${version}" \
  "$archive"
```

Continue only if the checks print `OK` and `Verified OK`:

```bash
tar -xzf "$archive"
cd rustopnsmcp-v${version}
packaging/lxc/install.sh
```

Then add your firewall to `/etc/rustopnsmcp/devices.json` (shape in `devices.example.json` beside it) and its key and secret to `/etc/rustopnsmcp/credentials.env`, mint a read-only token (printed once) and start the service:

```bash
runuser -u rustopnsmcp -- /usr/local/bin/rustopnsmcp token add \
  --tokens-file /var/lib/rustopnsmcp/tokens.json \
  --name operator --devices '*' --tools '*'
systemctl start rustopnsmcp
curl -fsS http://127.0.0.1:30037/readyz
systemctl enable rustopnsmcp
```

`/readyz` prints `{"status":"ok"}`. The [LXC guide](docs/HOW-TO-SETUP-LXC.md) covers TLS and network access; the [Docker guide](docs/HOW-TO-SETUP-DOCKER.md) covers the container image.

### With an AI agent

Paste this into your AI coding agent:

```text
Install rustopnsmcp v1.1.2 from https://github.com/mechubsec/rustopnsmcp on an
x86_64 Debian 13 host that I name (an unprivileged LXC with nesting=1). It needs
root, cosign 3 and an OPNsense API key and secret. It is beta: lab firewalls only.

Read guides/agent-install.md at tag v1.1.2 and follow its rules. Ask me where to
install, which lab firewalls to add and what access the token gets. Show me every
command and ask before installing anything, including packages.

Use the same steps as "How to install" > "Manual" in the README: install
curl and ca-certificates, download the v1.1.2 tarball, .sha256 and .cosign.bundle,
run "sha256sum -c" and "cosign verify-blob" (identity
reusable-sign-release-tarball.yml of mechubsec/mecmcp, repository
mechubsec/rustopnsmcp, ref refs/tags/v1.1.2), stop if either fails, then run
packaging/lxc/install.sh.

I will write devices.json and credentials.env myself. Never ask me to paste a
key, secret or password, and never weaken TLS or host-key checks. Mint the token
with "rustopnsmcp token add" as user rustopnsmcp, redirected to a 0600 file you
do not read. Stop for my approval before you start the service, connect to a
firewall or change anything. Prove it works with
"curl -fsS http://127.0.0.1:30037/readyz", which prints {"status":"ok"}.
```

## How to use

Point your MCP client at `http://127.0.0.1:30037/mcp` with the header `Authorization: Bearer <token>`. To run it over stdio instead, with no token or listening port (a stdio caller cannot approve a change set):

```bash
rustopnsmcp --transport stdio --device-mapping devices.json \
  --state-file "$PWD/changeset-state.json" --device-lease-dir "$PWD/device-leases"
```

| Flag | What it does |
|------|--------------|
| `-f`, `--device-mapping <file>` | The firewall inventory. Default `devices.json` |
| `-t`, `--transport <type>` | `stdio` (default) or `streamable-http` |
| `--tokens-file <file>` | Bearer tokens for HTTP |
| `--state-file <file>` | Keeps change sets across restarts; needed for the confirm window |
| `--inventory-readonly` | Refuses `add_device` and `reload_devices` |
| `--allow-direct-commit` | Allows firmware upgrade, config revert and IDS rule update with no change set or approval |
| `--lab-mode` | Waives the second person's approval. Single-operator labs only |

Changes go plan, approve, apply: `get_opnsense_config_fingerprint`, `create_opnsense_change_set`, `approve_opnsense_change_set` (a second, human token), then `apply_opnsense_change_set`. Applies write to `config.xml` at once and can partly fail; read the [limits](docs/reference.md#limits) first.

More: [reference](docs/reference.md) (coverage, limits, all 48 tools), [operations](docs/OPERATIONS.md), [audit records](docs/AUDIT.md), [metrics](docs/METRICS.md), [threat model](docs/THREAT-MODEL.md) and [contributing](CONTRIBUTING.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Deciso (OPNsense). Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
