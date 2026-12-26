# Operating rustopnsmcp

Day-two tasks for the LXC/systemd install. Paths are those in
`packaging/FILESYSTEM.md`. Each section ends with a command that shows the
claim holds on your guest.

## Reloading with SIGHUP

A SIGHUP reloads the following. The device clients are swapped under a lock, so
calls already in flight finish on the old clients:

- the device inventory (`devices.json`), then rebuilds the HTTP client for
  every device from it. Credentials named as `*_file` and the CA file named by
  `ca_pem_path` are read again;
  credentials named as `*_env` are not, because the environment is fixed when
  the process starts (restart to change those);
- the token store (`--tokens-file`);
- the audit file, reopened, if `--audit-log-file` is set (this is what logrotate
  uses).

It also reloads the listener TLS certificate and key (`--tls-cert`,
`--tls-key`): new handshakes get the new pair and open connections stay up. If
the new pair is unusable the old one keeps serving and
`listener TLS certificate reload failed` is logged.

It does not reload command-line flags, the HMAC key, or the unit. Those need
`systemctl restart rustopnsmcp`.

**A revoked or rotated token works until a reload succeeds.** `token revoke`
only edits the file: send SIGHUP afterwards, or pass `--server-pid`. If the token
file cannot be read, the old tokens stay valid and `token store reload failed` is
logged as an error. To cut access off at once, stop the service.

A reload is not all-or-nothing. If `devices.json` fails to parse or its schema
check fails, the previous inventory is kept and the client rebuild is skipped.
But if it parses and a client cannot then be built, the new inventory is already
committed while the old clients are kept. The causes are an unset environment
variable, an unreadable credential file or `ca_pem_path`, and the semantic
device checks (an `http://` endpoint, or both or neither credential source for
the key or secret), which run only when the client is built. In that state `get_device_list` shows
the new inventory but calls still use the old client map, so a device you removed can
stay callable, and a changed credential is not in use, until a later reload
succeeds or the service restarts. The log line `client rebuild failed; retaining
previous clients` marks this state. Fix the cause and send SIGHUP again, or run
`systemctl restart rustopnsmcp`. A successful reload also builds new device
clients, so the `/readyz` authentication state returns to healthy until the next
call to a device (see Health and readiness).

```sh
systemctl kill --kill-whom=main --signal=HUP rustopnsmcp.service
journalctl -u rustopnsmcp -n 20
```

Expect `device inventory reloaded`, `HTTP clients rebuilt from reloaded
inventory` and `token store reloaded`, plus `audit file reopened` when an audit
file is configured. Each part that fails keeps its old state and logs one of:

- `device inventory reload failed; retaining previous snapshot` (the client
  rebuild is then skipped);
- `client rebuild failed; retaining previous clients` (the old clients keep the
  old credentials and CA);
- `token store reload failed; retaining previous snapshot`;
- `audit file reopen failed`.

To check one reload on its own, capture a journal cursor before sending the
signal, so an older failure is not mistaken for this one (a timestamp is only
second-granular). The cursor is taken from the whole journal, because a quiet
unit with no retained entries prints no cursor under `-u`. This is `sh` syntax, wrapped so it also pastes into fish:

```sh
sh -c 'cursor=$(journalctl -n 0 --show-cursor | sed -n "s/^-- cursor: //p"); systemctl kill --kill-whom=main --signal=HUP rustopnsmcp.service; sleep 2; journalctl -u rustopnsmcp --after-cursor "$cursor" --no-pager | grep -E "reloaded|rebuilt|reopened|reload failed|rebuild failed|reopen failed"'
```

A good reload prints `device inventory reloaded`, `HTTP clients rebuilt from
reloaded inventory` and `token store reloaded` (and `audit file reopened` if an
audit file is configured) and none of the four failure lines above. The unit
defines no `ExecReload`, so `systemctl reload` does not work; use the signal.

## Write policy

Change sets are refused unless `devices.json` allows them. A top-level
`policy` applies to every device; a device's own `policy` adds to it:

```json
{"version": 1, "policy": {"allow": ["create rule", "update"]}, "devices": {}}
```

Each entry is a whole-token prefix over `<operation> <kind>`: the operation is
`create`, `update` or `delete`, and the kind (`alias`, `rule`, and so on) is
optional, so `update` allows updating every kind. A device with no policy
anywhere refuses every change-set creation and apply; reads are unaffected. A
malformed entry (a glob character, an unknown word, more than two words) or an
unknown key inside `policy` refuses the load, and a reload then keeps the
previous inventory. `add_device` never writes a policy and leaves existing ones
as they are.

`--allow-direct-commit` alone governs the [direct commits](#direct-commits). The
write policy above lists change-set operations only and does not limit them. A
token with a [write limit](#token-write-limits) cannot confirm one.

## Token write limits

A token can be limited in what it may write: which operations, on which kinds,
and optionally on which single objects. A token without a limit is not limited
by kind or object. The `devices.json` write policy still applies; a change needs
both.

```sh
rustopnsmcp token add --tokens-file /var/lib/rustopnsmcp/tokens.json \
  --name alias-updater --devices fw-example \
  --tools get_opnsense_config_fingerprint,create_opnsense_change_set,get_opnsense_change_set_status \
  --write "update alias example_blocklist"
```

Run it as the service user ([setup](HOW-TO-SETUP-LXC.md#5-mint-the-first-token)).
`--write` is repeatable; put every `--write` after the subcommand (giving it
both before and after the subcommand is refused). It is accepted by `token add`
and `token set-scopes` only; anywhere else it is refused. An entry is
`<operation> [<kind> [<object>]]`:

| Entry | Allows |
|---|---|
| `update` | updating every kind |
| `update alias` | updating any alias |
| `update alias example_blocklist` | updating that one alias |
| `delete rule <full UUID>` | deleting that one rule |
| `create alias example_blocklist` | creating an alias with exactly that name |

The operations and kinds are the words of the [write policy](#write-policy). An
object is a UUID, or for aliases a name. Every other kind is labelled by a
description two objects can share, so only a UUID is accepted; `create` cannot
take a UUID, because the device assigns it. A UUID matches the object whatever
it is now called. A name must match exactly, and a token limited to a name
cannot rename that alias. An empty list, a duplicate entry, a glob, an unknown
word, a name for another kind and `create` with a UUID are refused when the
token is written and when the store is loaded.

**Restart on the new version before writing a limit.** The installer does not
restart the service, and a server from 1.0.1 or older that is still running
cannot read a store that holds a limit. `set-scopes --write ... --server-pid`
still succeeds and `token list` shows the limit, but the old server's reload
fails and it keeps the store it had: the token stays unlimited, a later
`revoke` does not take effect (the revoked token still gets in), and a newly
added token is refused. The only sign is `token store reload failed` in its
log, and it will not start again on that store until it runs the new version.
If this happened, restart on the new version.

**Changing a limit.** `token set-scopes --name … --write …` replaces the whole
list, and needs `--yes` even to narrow it. A limit cannot be removed from a
token: issue a new token. `token rotate` keeps the limit. `token list` prints
each token's limit, or `no object limit`.

A running server sees `set-scopes` and `revoke` only after it reloads: pass
`--server-pid`, or [send SIGHUP](#reloading-with-sighup). A reload that lands
after an apply has passed its checks does not stop that apply.

### What is checked

| Call | Whose limit |
|---|---|
| `create_opnsense_change_set` | the caller's, after the objects are read and before the plan is stored |
| `approve_opnsense_change_set` | the caller's |
| `apply_opnsense_change_set` | the caller's and the creating token's current one, before anything is written |
| a direct-commit tool with `confirm: true` | refused for any token with a limit, even with `--allow-direct-commit` |
| confirm, cancel, status, list, a direct-commit plan | none |

One action outside the limit refuses the whole change set. The message names the
first such action by position, operation, kind and UUID (for a create, the
requested name or description), for example `action 1 (update alias <uuid>) is
outside this caller's write limit`, or `... is outside the write limit of the
creator of this change set`. Rollback after a failed apply and the revert when a
confirm window lapses are never blocked.

### A plan ends with its token

On a server with a token store, apply is refused when the token that created the
plan is revoked or expired, limited or not. A new token under the same name does
not release the old token's plans; `rotate` and `set-scopes` keep the token.

**After the upgrade, make every pending plan again.** A plan with no recorded
creator (made before the upgrade, over stdio or with `--allow-no-auth`) is
refused by a server with a token store: `the creator of this change set is gone,
expired or was not recorded; plan it again`. The old plan still holds its
owner's pending slot on that device until it is cancelled or expires.

### What a limit does not cover

- Under stdio, and with `--allow-no-auth`, there are no tokens and no limit
  applies.
- Reads, single fields and values: a limit cannot say "only add addresses".
- An alias can be used by many rules. A token that may update one alias can
  change what those rules match.
- A delete by name is only as strong as the token's other rename rights. With
  `update alias` (any alias) and `delete alias trash`, a token can rename another
  alias to `trash` and delete it, if no alias named `trash` is in the way. Pair a
  delete-by-name with updates limited to names.
- A limit applies on every device the token may use. An alias name means the
  alias of that name on each of them. For a different limit per device, issue
  one token per device.
- OPNsense loads a whole subsystem at once. Applying a permitted change also
  activates edits that someone else saved there and had not yet applied.
- Deleting and recreating an object gives it a new UUID, so a UUID entry stops
  matching. It fails closed.
- `add_device` and `reload_devices` are governed by the tool scope alone.

**Downgrade:** 1.0.1 and older cannot read a token store that holds a limit and
will not start with it. Revoke limited tokens before going back.

## Confirm window for filter rules

Applying a filter-rule change set opens a confirm window: the change is live,
and this server reverts it unless `confirm_opnsense_change_set` is called before
the deadline. `confirm_timeout_mins` sets the window (1 to 1440), `0` turns it
off for that apply, and leaving it out uses `--commit-confirm-default-mins`
(10). The window needs `--state-file`. While one is open, every other apply on
that device is refused.

**The firewall does not do the revert; this server does.** OPNsense 26.7 has no
savepoint endpoints. A rule that cuts this server off from the firewall also
blocks the revert. The server then retries every 30 seconds, and
`get_opnsense_change_set_status` shows `revert_failing` and the error. Keep
another way in (console or web UI) for changes that could do this.

A restart resumes an open window, or reverts at once if its deadline has passed.

**A revert restores the whole object as it was before the change.** An edit that
someone else makes to the same rule while the window is open is lost with it,
and a rule the change set created is deleted even if it was edited since. Do not
edit those rules until the window is settled.

Whoever applies the change chooses the window, `0` included, and the approver
does not see that choice. Its owner may also confirm it. The window guards
against a mistake, not against the caller. Each automatic revert is audited as
`confirm_window_revert` with the change set and its owner.

## Direct commits

`upgrade_opnsense_firmware`, `revert_opnsense_config_backup` and
`update_opnsense_ids_rules` change the device with no change set: no approval
step, no preview a second person signs, no automatic rollback. Each is a plan
until `confirm` is `true`. A plan reads the device and changes nothing, and
needs no flag. A confirm needs `--allow-direct-commit` (off by default; refused
before any request to the device), and the token must name the tool: a `*` tool
scope covers reads only. The caller reads "direct-commit tools are disabled on
this server"; the audit record carries the reason `direct_commit_disabled`.

Every confirmed call takes the device lease (`--device-lease-dir`, one lock
file per device) and the server's per-device guard. A held lease is refused, not
waited out. A revert, a firmware `update`, `upgrade` or `reboot` is also refused
while a change set on that device is applying or has a confirm window open; an
apply waits while one of these runs. A firmware `check` and the IDS update do
not touch the configuration, so a change set does not block them.

After a firmware `update`, `upgrade` or `reboot` this server started, an apply
or a config revert on that device is refused until the firmware job state reads
`ready` twice, at least 60 seconds apart. The first call after the job ends is
therefore refused and starts that wait; a state that cannot be read (a rebooting
device) refuses too and starts it again. A device this server started no job on sees no extra
request. The firmware launcher holds its lock only while the job script runs:
the script reboots with `rc.reboot` and exits, so the lock is free while the
shutdown is under way, and `reboot` takes no lock at all. The 60 seconds cover
that gap; they do not prove the device is back.

What this does not cover:

- The exclusion of change sets is per server. Only the lease spans servers, and
  only for the duration of one call: it does not keep a second server's apply
  away from a firmware job that is still running after the call returned.
- The firmware-job memory is in process. A restart loses it.
- One firewall listed under two device names is two devices to this server, and
  is not excluded from itself.
- The update job resolves the repository again when it starts, so the version
  it installs can differ from the plan's. Run a firmware `check` just before
  the plan you confirm.

| Tool | What `confirm: true` needs | What it does |
|---|---|---|
| `upgrade_opnsense_firmware` | `action` (`check`, `update`, `upgrade`, `reboot`); for `update` and `upgrade`, `expected_target`, the version the plan offered | Starts the firmware job and returns. It does not wait: plan again to read the job state and log. An update or upgrade may reboot the device, and `reboot` does at once. |
| `revert_opnsense_config_backup` | `backup`, and `expected_newest_backup` from the plan | Restores that `config.xml` backup. Refused for the newest backup, and for one that would change this server's own access: the user holding its API key must keep the same user id, `disabled`, `expires`, privileges and group privileges as in the live configuration (XML comments are ignored). The plan lists `accounts_changed` (users, and groups as `group:<name>`, added, removed or changed) and `web_access_changed`. A backup that changes the web interface settings, which the API shares, also needs `allow_web_access_change: true`. The check does not cover interface addresses or firewall rules: read the diff. The result says `verified: true` when the live configuration read back equals the backup, apart from its `<revision>` block; without a readback it says `verified: false` and a note. |
| `update_opnsense_ids_rules` | nothing more | Starts the Suricata rule download and returns. Refused when no ruleset is enabled. The device reports no result: plan again later and compare `modified_local`. |

**A revert restores the file, not the running services.** OPNsense rewrites
`config.xml` and reloads nothing. Services keep their current settings until each
is reconfigured, or the device reboots. Check the device before relying on it.

**A revert can delete older backups.** OPNsense saves the restored file as a new
backup, and its backup count (`system.backupcount`, 100 by default) is the
restored file's own setting: a lower count removes the oldest backups.

**`reverted` is not proof.** The device answers `reverted` even when the restore
failed and it kept its old configuration. The server reads the live
configuration back; if it is not the requested backup the call reports an error
that says so.

**A lost answer.** The POST is sent once and never retried. If its answer is
lost the call reports that the outcome is unknown: plan again and read the
device (the firmware job state and log, `newest_backup`, or `modified_local`)
before repeating anything. An `expected_target` or `expected_newest_backup` the
device has moved past is refused, so an old plan cannot be confirmed late.

**The lease directory.** It must be usable at startup or the server refuses to
start. Two servers that share it cannot write to one device at once; the confirm
window's own revert is the one operation that waits for a held lease instead of
being refused, retrying until it gets through.

## Stopping and restarting

On SIGTERM (`systemctl stop`, `systemctl restart`, `docker stop`) or Ctrl-C:

- New applies, confirms, window cancels and confirmed direct commits are refused.
- A change already in progress is finished and recorded before the process
  exits.
- An open confirm window stays on record and resumes at the next start. If its
  deadline passed meanwhile, the change is reverted then.
- Over HTTP, an open client stream can hold the stop for up to 30 seconds.

The packaged unit allows 300 seconds (`TimeoutStopSec`). After that systemd
kills the process.

## An apply interrupted by a restart

A crash, a power loss or a kill after the time limit can stop an apply half way.
At startup, a change set left `applying` without a window is recorded as
`failed` only when it creates nothing and every object it touches still matches
the plan's starting point. Otherwise it stays `applying`, blocks further
applies on that device, and the log names it. Check the firewall, stop the
service, then record what you found:

```sh
systemctl stop rustopnsmcp
sudo -u rustopnsmcp rustopnsmcp state resolve \
  --state-file /var/lib/rustopnsmcp/changeset-state.json \
  --operation-id CHANGE_SET_ID --disposition discarded \
  --confirmation 'RESOLVED CHANGE_SET_ID AS DISCARDED'
systemctl start rustopnsmcp
```

Use `committed` and `AS COMMITTED` when the change did land. Add
`--approval-digest-key-file` if the service uses it. The command changes only
the state file, never the firewall.

## `add_device` and `--inventory-readonly`

The stock unit runs with `--inventory-readonly`. `add_device` and
`reload_devices` return an error naming the flag; nothing is written. To add or
change a device, edit the file as root, keep the owner and mode, and send SIGHUP:

```sh
$EDITOR /etc/rustopnsmcp/devices.json
chown rustopnsmcp:rustopnsmcp /etc/rustopnsmcp/devices.json
chmod 600 /etc/rustopnsmcp/devices.json
systemctl kill --kill-whom=main --signal=HUP rustopnsmcp.service
stat -c '%a %U:%G' /etc/rustopnsmcp/devices.json
```

The last command must print `600 rustopnsmcp:rustopnsmcp`. A device uses
`endpoint`, an API key and secret (each from an environment variable or an
owner-only file) and `ca_pem_path`; see `packaging/examples/devices.example.json`.

## Lab mode

`--lab-mode` removes the second-person approval step for change sets. It exists
for a single-operator lab and is never part of a product install:

- it is a command-line flag only, never read from a config file;
- put it in the site override (`override.conf`), never in the stock unit;
- a waived change set records `approver: null` with `approval_waiver:
  "lab-mode"`, so it stays distinguishable from one a second person approved;
- the server logs a warning at startup.

Remember an override replaces `ExecStart` entirely: restate every stock flag
(see `packaging/systemd/rustopnsmcp.override.conf.example`).

```sh
journalctl -u rustopnsmcp -b | grep 'lab mode is enabled'
```

No output means lab mode is off.

## Health and readiness

- `GET /healthz` returns 200 `ok` while the process is up. It checks nothing else.
- `GET /readyz` returns 200 when ready and 503 with a JSON body listing the
  failed check, `opnsense_auth`, while any device's most recent API reply was
  401 (the key or secret is wrong or revoked). The body carries a fixed reason
  and no device name, because the endpoint is unauthenticated.

`/readyz` is passive: it makes no calls of its own. A quiet server, or one that
has not yet been asked anything, is ready. A 401 flips it to 503; the next 2xx
from that device clears it. A 403 (the key is valid but lacks a privilege) never
flips it. To make it re-test, call any read tool on the device, or reload as
above (which resets it to healthy rather than testing it).

Under the stock unit the listener is plain HTTP on loopback. With TLS in an
override, use `https://` and `--cacert` (or `-k` from the guest itself).

```sh
curl -fsS http://127.0.0.1:30037/healthz
curl -fsS http://127.0.0.1:30037/readyz
```

`curl -f` exits non-zero on 503. Without `-f`, the 503 body names `opnsense_auth`.

## Audit

The stock unit's baseline is:

```
--audit-format json --audit-journald --audit-redact devices=hmac \
--audit-hmac-key-file /etc/rustopnsmcp/audit-hmac.key
```

`--audit-redact devices=hmac` replaces device names in audit records with a keyed
hash (HMAC) so the trail does not carry them, yet the same device always maps to
the same pseudonym. The key is `/etc/rustopnsmcp/audit-hmac.key` (see
`packaging/FILESYSTEM.md`). Keep a copy with your backups: without it you
cannot relate old pseudonyms to current device names, and a new key breaks the
correlation with older records.

`--audit-journald` sends each record straight to the systemd journal. In an
unprivileged LXC that is the integrity control: the service cannot rewrite
records already handed to journald, and a file the service owns could be
rewritten by the service. Forward the journal off the guest to make that hold
if the guest itself is compromised.

The stock unit does not write an audit file. To also keep one, add
`--audit-log-file /var/lib/rustopnsmcp/audit.jsonl` to the override. It is
written by the service as JSON lines; rotate it with logrotate, which signals
the service (SIGHUP) so it reopens the file. The package ships
`packaging/logrotate/rustopnsmcp-audit`; install it as
`/etc/logrotate.d/rustopnsmcp-audit` (root:root, 0644). It rotates daily or at
100M, keeps 14 files, compresses with a one-rotation delay, and is `missingok`,
so it does nothing while no audit file exists. Rotation renames the file (never
`copytruncate`, which can lose records) and the `postrotate` sends
`systemctl kill --kill-whom=main --signal=HUP rustopnsmcp.service`; look for
`audit file reopened` in the journal afterwards. Rename-plus-signal and the
main-process-only signal are proved by `packaging/tests/logrotate.sh` against
real logrotate and a stub `systemctl`; the server-side reopen is not exercised
by that test, nor are the `create`/`su` ownership directives (stripped in the
test because it does not run as root). The file is also under `/var/lib`, so it
is covered by the upgrade rules below.

```sh
journalctl -u rustopnsmcp MESSAGE=audit -n 5 -o json
```

With `--audit-journald`, per-call audit records are native journal entries with
`MESSAGE=audit` and the record's fields prefixed `AUDIT_` (`AUDIT_TOOL`,
`AUDIT_RESULT`, `AUDIT_CALLER`, `AUDIT_DEVICES`, and so on). Ordinary logs go to
the journal as JSON on stderr, so the journal mixes both; `MESSAGE=audit`
selects only the per-call records. For one JSON record per line in a file, use
the optional `--audit-log-file` sink described above.

## Subscribing to a mecfeedmcp feed

A subscription is a URL-table alias. This server stages one through the normal
change-set flow (two-person approval; `--lab-mode` waives it as for every write),
but only when the operator pinned the feed host. Add `--feed-origin
https://<serve host>:8443` (repeatable, a bare https origin) to the server's
command line. Without it every `urltable` alias is refused, and the `url` alias
type is always refused.

With an origin set, every URL in a staged `urltable` alias must be `https`, have
no userinfo, query or fragment, match a configured origin's host and port
exactly, and have the path `/feeds/opnsense-url-table/address`, `.../prefix` or
`.../domain` written exactly (trailing slashes, dot segments, percent-encoding
and `//` are refused). `updatefreq` is required and must be a string of 0.25 to 365 days (for example `"1"`). The server does
not stage `authtype`, `username` or `password`, so credentials never pass
through a change set; set them in the web UI after the alias is applied.
An update that puts a URL in `content` must also state `"type": "urltable"`.

Set up mecfeed-serve first, or OPNsense is refused. Follow the
[mecfeedmcp operations guide](https://github.com/mechubsec/mecfeedmcp/blob/main/docs/operations.md):

1. Let the firewall reach serve. `mecfeed-serve` matches its client allowlist
   against the TCP peer address, and the default is loopback only, so pass
   `--allow-cidr` with the firewall's address (and `--listen 0.0.0.0:8443`).
2. Add a Basic client. Authentication is required with the stock packaging:
   serve needs `--clients-file`, and a request without valid credentials gets
   401. Run `mecfeed-serve --generate-basic-password`: stdout is the password
   to give the firewall, stderr is `basic_sha256: <hex>` for the file. Add the
   client to `clients.json` with `"feeds": ["opnsense-url-table/<kind>"]`, then
   `systemctl restart mecfeed-serve`. A client asking for a feed not in its
   `feeds` list gets 403. The shape of `clients.json` is documented in the
   linked mecfeedmcp operations guide, which also describes
   `--allow-anonymous-feeds`, the explicit opt-out to CIDR-only access without
   authentication.

Then on the firewall:

3. If serve's certificate is from a private CA, first import that CA in
   System > Trust > Authorities. Otherwise the URL-table download fails.
4. Stage an alias change set with `type: "urltable"`, `content` set to
   `https://<serve host>:8443/feeds/opnsense-url-table/<kind>` (`<kind>` is
   `address`, `prefix` or `domain`) and `updatefreq` in days. Approve and apply
   it. (Without `--feed-origin`, create the alias by hand in Firewall > Aliases
   as "URL Table (IPs)" instead.)
5. In the web UI, open the alias and set Basic authentication with the
   mecfeed-serve client's name (the `clients.json` `name`) and the generated
   password.

Observe it with `get_opnsense_feed_status`. It is read-only and lists each
URL-table alias whose URL path is exactly one of those three:

```json
{"feeds": [{"alias": "mecfeed_blocklist", "enabled": true,
  "url": "https://feeds.example.org:8443/feeds/opnsense-url-table/address",
  "kind": "address", "update_frequency_days": 1, "auth": "Basic",
  "current_items": 3, "last_updated": "2026-10-29 01:02:03",
  "table_count": 3, "content_etag": "\"sha256-...\""}]}
```

`content_etag` is mecfeed-serve's ETag rebuilt from the alias's live pf table;
equal to the ETag serve sends means the firewall holds the whole document. It is
`null` when that cannot be known exactly: a `domain` feed (pf holds resolved
addresses), a table that is not loaded, an entry count that differs from
`table_count`, more than 50,000 entries, or several URLs in one alias. Username
and password are never returned. The reported `url` is normalised as the `url`
crate renders it, so it can differ textually from the configured string. For an
alias with several URLs, each URL is its own entry carrying the whole alias's
counts and a `null` `content_etag`. If one alias's pf table cannot be listed,
only that entry's `content_etag` is `null` and it carries `etag_unavailable`.
OPNsense logs a failed download to syslog only,
so no fetch error is reported.

## Upgrading

1. Snapshot the guest first (Proxmox: `pct snapshot <vmid> pre-upgrade`). A
   snapshot is the rollback path; the installer has none of its own.
2. Run the installer from the new release tarball
   (`sudo packaging/lxc/install.sh`). It validates the package before changing
   the host: required files, `BUILD-INFO` keys, `binary_sha256` against the
   binary, a CycloneDX SBOM, and the package's glibc floor against the host's.
   Any failure stops it with nothing written.
3. `systemctl restart rustopnsmcp`. The installer never starts or enables the
   service.
4. Coming from 1.0.1 or older, [make pending plans again](#a-plan-ends-with-its-token),
   and write no [token limit](#token-write-limits) before the restart in step 3:
   the old server would not enforce it.

The installer never overwrites `tokens.json`, `changeset-state.json`,
`devices.json`, `credentials.env` or `audit-hmac.key`. Before changing anything
it checks those five paths and `/etc/rustopnsmcp` and `/var/lib/rustopnsmcp`:
a symlink or wrong file type refuses, and so does an existing path whose owner
or mode is not the documented one (the message gives the `chown`/`chmod` fix; the
installer never alters an operator's file). New files are created already
owned by `rustopnsmcp`. It always
replaces the binary and the unit file. If the installed unit differed from the
packaged one, the old copy is kept beside it as `rustopnsmcp.service.bak-<timestamp>`
and the installer says so; a site `override.conf` is untouched, so re-check it
against the new stock unit (`packaging/tests/unit-contract.sh` does this for
the shipped example). It writes the journald policy as
`/etc/systemd/journald.conf.d/20-audit-retention.conf` only when that file does
not exist.

`packaging/tests/installer-idempotence.sh` and
`packaging/tests/journald-dropin-ordering.sh` prove the above against a staged
root, including each refusal. They run the installer in test mode, which skips
the root and Debian checks, apt, `systemd-sysusers`, `systemd-tmpfiles`,
`chown` and `systemctl`, so ownership, package installation and service
behaviour are not covered by them and are verified on a real guest.

```sh
/usr/local/bin/rustopnsmcp --version
systemctl status rustopnsmcp
```

## `IPAddressAllow` is not enforced in an unprivileged LXC

The unit sets `IPAddressDeny=any` with `IPAddressAllow` for loopback,
link-local and the RFC 1918 ranges. systemd accepts these and `systemctl show`
reports them, but in an unprivileged LXC guest it cannot attach the cgroup BPF
program that enforces them, so they do nothing. On a normal host or a privileged
container they do enforce. Do not treat them as active protection on an LXC.

Restrict what the service can reach at the guest's network edge instead: an
egress rule on your firewall allowing the guest to reach only the OPNsense
devices it manages. There is no command in this package that proves enforcement;
test it from the guest by trying a connection that policy should block.

```sh
systemctl show rustopnsmcp -p IPAddressDeny -p IPAddressAllow
```

This shows the configured values, not whether they are enforced.
