# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rustopnsmcp from
https://github.com/mechubsec/rustopnsmcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

## Rules that always apply

- **Never print, log or paste a token, API key, API secret, password or private
  key**, in chat or in a command line. Refer to secret files by path. Never ask
  the user to paste a secret into the chat; the user writes secret files
  themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against firewalls the user names. Never apply a change set, and
  never enable `--lab-mode` against a production firewall.

## Project facts

| | |
|---|---|
| Repository | `mechubsec/rustopnsmcp` |
| Release tag format | `vX.Y.Z`. **At the time this guide was written no release existed**; step 2 stops if there is none |
| Tarball asset | `rustopnsmcp-v<version>-x86_64-unknown-linux-gnu.tar.gz` plus `.sha256` and `.cosign.bundle` (extracts to `rustopnsmcp-v<version>/`) |
| Image | `ghcr.io/mechubsec/rustopnsmcp:<version>` (also `docker.io/mechub/rustopnsmcp`) |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| Signing workflow (image) | `mechubsec/mecmcp/.github/workflows/reusable-release-image.yml`, trigger `push` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Endpoint | `http://127.0.0.1:30037/mcp` (HTTP), `/healthz` and `/readyz` on the same port; or stdio |
| Service user and unit | `rustopnsmcp`, `rustopnsmcp.service` |
| Config and secrets | `/etc/rustopnsmcp/devices.json` (shape in `devices.example.json`), OPNsense API key and secret in `/etc/rustopnsmcp/credentials.env` under the names the inventory's `api_key_env` and `api_secret_env` give, `/etc/rustopnsmcp/audit-hmac.key`, bearer store `/var/lib/rustopnsmcp/tokens.json` |
| Platform | Linux. The LXC install needs an unprivileged Debian 13 LXC with `nesting=1` (the binary needs a newer glibc than Debian 12 has) |
| OPNsense version | Verified against OPNsense 26.7.5 only. The repo does not state a minimum or document other versions; say so |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required; if it is
missing, stop and tell the user to install it. If you cannot run shell
commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file. If there is no release, stop: do not fall back to `main`, a
branch or a local build.

```sh
tag=$(gh release view --repo mechubsec/rustopnsmcp --json tagName --jq .tagName)
# without gh:
# git ls-remote --tags --refs https://github.com/mechubsec/rustopnsmcp.git 'v*' \
#   | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
version=${tag#v}
```

Download only that tag's assets into a new, empty directory and verify them.
The checksum proves the download is intact; the signature proves it came from
this project's release workflow.

```sh
mkdir ropn-install && cd ropn-install
base="https://github.com/mechubsec/rustopnsmcp/releases/download/$tag"
tarball="rustopnsmcp-${tag}-x86_64-unknown-linux-gnu.tar.gz"
for f in "$tarball" "$tarball.sha256" "$tarball.cosign.bundle"; do curl -fsSLO "$base/$f"; done

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustopnsmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`). If the signature check fails on the
trigger or ref, report it; do not loosen the flags.

For Docker, resolve the image digest for that version, then verify the digest
and run it by digest. The digest is the bytes you verified; the tag can move.

```sh
repo=ghcr.io/mechubsec/rustopnsmcp
digest=$(docker buildx imagetools inspect "$repo:$version" | awk '/^Digest:/{print $2}')
image="$repo@$digest"
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustopnsmcp \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  "$image"
```

If `cosign` or `docker` reports `DENIED` for a public image, a stale registry
login is the usual cause: run `docker logout ghcr.io` or point `DOCKER_CONFIG`
at an empty directory, then retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `packaging/lxc/install.sh` in full. State what it creates. Expected for the
  LXC install (verify against what you read; report any difference):
  - it validates the package (required files, `BUILD-INFO`, that
    `binary_sha256` matches `bin/rustopnsmcp`, the SBOM and the host glibc)
    before it changes anything, takes no arguments, and must run as root;
  - system user and group `rustopnsmcp` (shell `/usr/sbin/nologin`, home
    `/var/lib/rustopnsmcp`), `/etc/rustopnsmcp` (0750) and
    `/var/lib/rustopnsmcp` (0700);
  - `/usr/local/bin/rustopnsmcp`; and, only when absent, an empty
    `/var/lib/rustopnsmcp/tokens.json`, a random 32-byte
    `/etc/rustopnsmcp/audit-hmac.key`, an empty `/etc/rustopnsmcp/devices.json`
    and a commented `/etc/rustopnsmcp/credentials.env`, all mode 0600;
    `devices.example.json` beside them;
  - `/etc/systemd/system/rustopnsmcp.service` (a differing installed unit is
    backed up as `.bak-<timestamp>` and replaced) and an empty
    `rustopnsmcp.service.d/` directory;
  - `apt-get install` of `curl` and `ca-certificates`;
  - a journald retention drop-in (`20-audit-retention.conf`, only if absent), a
    logrotate file for the audit log, then `systemctl daemon-reload` and a
    reload or restart of `systemd-journald`;
  - no listening port of its own, and it does not enable or start the service.
    The unit binds `127.0.0.1:30037`.
- `packaging/systemd/rustopnsmcp.service`: the hardening flags, the bind
  address, that it passes `--inventory-readonly`, and that it does not pass
  `--lab-mode`.
- [`docs/THREAT-MODEL.md`](../docs/THREAT-MODEL.md) and the "Lab mode" section
  of [`docs/OPERATIONS.md`](../docs/OPERATIONS.md). Summarize them.
- The token scope you intend to mint (see step 4).

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *HTTP service in a Debian 13 LXC* (the release tarball; see
     [`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md)).
   - *HTTP service in Docker* (see
     [`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md)).
   - *Local stdio* for one user (`--transport stdio`): no bearer token and no
     listening port, so token scopes do not apply, and a stdio caller cannot
     approve a change set. The repo has no stdio how-to; check the flags with
     `rustopnsmcp --help` and tell the user it is less documented.

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and for LXC the VMID, or for stdio the install paths.
   Check that port 30037 is free (`ss -ltn 'sport = :30037'`) and ask before
   reusing it.
3. **Which OPNsense firewalls to add** and where their credentials come from.
   The user writes `devices.json` (per `devices.example.json`: `endpoint`,
   `api_key_env`, `api_secret_env` and `ca_pem_path` for a private CA; TLS is
   always verified) and `credentials.env` themselves, creating the OPNsense API
   key and secret in the firewall's UI. The key and secret never go in chat, in
   the JSON or on a command line. Recommend a dedicated API user with the least
   privilege that works; the repo does not document a minimum privilege set.
4. **OPNsense version.** Ask for each firewall's version. Only 26.7.5 is
   verified; tell the user that anything else is untested.
5. **Access.** Start with a read-only token: `--tools '*'` grants every read
   tool and no write tool. Scope `--devices` to the firewalls the user named
   rather than `'*'` unless they approve all of them. Name write tools
   explicitly only if the user asks. Never enable `--lab-mode` against
   production firewalls.

Safety defaults you must keep and state to the user:

- Two-person change control is the default: a proposer token and an approver
  token minted with `--actor-type human`; the creator cannot approve its own
  change set. Do not pass `--lab-mode`.
- OPNsense writes persist to `config.xml` immediately and take effect on
  `apply`, and a partial apply is a reachable outcome (see the README
  "Status"). Never apply a change set as part of the install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<api-key>`, `<api-secret>`, `<token>`), and wait for the user's approval. File
modes are checked after the files exist, at the end of step 6 and in step 7.

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`. This
creates the service user and unit and leaves the service stopped:

```sh
pct push <vmid> "$tarball" "/tmp/$tarball"
pct exec <vmid> -- bash -lc "cd /tmp && tar xzf $tarball && cd rustopnsmcp-v${version} && packaging/lxc/install.sh"
```

Then the user fills in `/etc/rustopnsmcp/devices.json` and
`/etc/rustopnsmcp/credentials.env` (owner `rustopnsmcp`, mode 0600), following
[`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md). For a non-loopback
bind or TLS, create the site drop-in from
`packaging/systemd/rustopnsmcp.override.conf.example` as that guide describes; a drop-in
replaces `ExecStart`, so restate every stock flag.

**Docker.** Follow [`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md)
with `$image` from step 2 (by digest) in place of the `:latest` it uses in its
examples. Hand the directories to UID 65532 as it shows, and pass the
credentials with `--env-file`, never `-e`.

**Mint the read-only token (HTTP).** Run `token add` as the service user, not as
root, so `tokens.json` keeps its owner. Redirect stdout to a `0600` file
(`umask 077`) so the secret never enters your context, do not read that file,
and tell the user its path. The user copies the secret into their client's
secret store or an environment variable.

```sh
(umask 077; pct exec <vmid> -- runuser -u rustopnsmcp -- /usr/local/bin/rustopnsmcp token add \
  --tokens-file /var/lib/rustopnsmcp/tokens.json \
  --name my-client --devices <approved-firewalls> --tools '*' > ./my-client.token)
```

Check the modes now that the files exist (`stat -c '%a %U %n'`): `devices.json`,
`credentials.env`, `audit-hmac.key` and `tokens.json` must be `600`, owned by
`rustopnsmcp` (LXC) or UID 65532 (Docker, where the server creates its audit key
on first start, so check it after that). If one is wider, stop.

Start the service, check it, then enable it:

```sh
pct exec <vmid> -- systemctl start rustopnsmcp
pct exec <vmid> -- curl -fsS http://127.0.0.1:30037/readyz
pct exec <vmid> -- systemctl enable rustopnsmcp
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `OPNS_MCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with
  `"type": "http"`, `"url": "http://127.0.0.1:30037/mcp"` and
  `"headers": {"Authorization": "Bearer ${OPNS_MCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.opnsense]`, with
  `url = "http://127.0.0.1:30037/mcp"` and `bearer_token_env_var = "OPNS_MCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.

Restart or reload the client. The server is on a loopback address; for remote
clients use an SSH tunnel or the TLS drop-in, never `--allow-no-auth`. In the
LXC case the loopback is the guest's: a client on the Proxmox host needs a
tunnel or a configured bind address.

## 7. Verify and report

- Call the `opnsmcp_status` tool. Then list devices (`get_device_list`) and call
  one read-only tool, such as `get_opnsense_system_status`, against **one**
  firewall the user named.
- `/healthz` (process up) and `/readyz` (ready) need no token. Run
  `curl -fsS http://127.0.0.1:30037/readyz` where the server's loopback is
  (`pct exec <vmid> -- curl ...` for LXC); it prints `{"status":"ok"}`. An
  unauthenticated `POST /mcp` should return `401`, and `421` means the
  allowed-host list is wrong.
- Check `rustopnsmcp --version` matches the release.
- Re-check that the files in `/etc/rustopnsmcp` and `/var/lib/rustopnsmcp`
  (or the Docker `config` and `state` directories) are still mode `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`rustopnsmcp token list --tokens-file ...` shows
  names and scopes, never secrets), the safety mode, and how to uninstall: stop
  and disable `rustopnsmcp`, remove `/usr/local/bin/rustopnsmcp`, the unit and
  its `.d` directory, `/etc/rustopnsmcp` and `/var/lib/rustopnsmcp`, the
  journald and logrotate drop-ins it added, and the `rustopnsmcp` user (LXC);
  remove the container and its state directory (Docker); or delete the client
  config entry and the binary (stdio).

Verify only with the firewall and API credential the user authorized for this
install, keep them out of chat, and run read-only calls only. Never use real
customer data or other credentials.
