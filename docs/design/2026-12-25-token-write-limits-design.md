# Token write limits: design

- **Status:** approved 2026-12-25.
- **Implementation plan:** `2026-12-25-token-write-limits-plan.md` (same folder).
- **Issue:** #110.

## 1. Intent

A token is limited by tool and by device. Once it may call
`create_opnsense_change_set` on a device, it can stage a change to every kind of
object there. A job that keeps one blocklist alias up to date should hold a token
that can do only that, so that a leaked or misbehaving token can do little.

**Goals**

- A token can carry a write limit: which operations, on which kinds, and
  optionally on which single objects.
- The limit cannot be avoided by renaming an object, by handing a plan to
  another token, or by using a direct-commit tool.
- A token without a limit is not limited by kind or object, as today.

**Non-goals**

- Limits on reads, on single fields, or on values (for example "only add
  addresses").
- A limit that differs per device. Mint one token per device for that.
- Changes to the shared `mecmcp` crates.

**It has failed if** an operator can believe a token is limited when it is not.

## 2. What the operator sees

```sh
rustopnsmcp token add --tokens-file /var/lib/rustopnsmcp/tokens.json \
  --name alias-updater --devices fw-example \
  --tools get_opnsense_config_fingerprint,create_opnsense_change_set,get_opnsense_change_set_status \
  --write "update alias example_blocklist"
```

`--write` is repeatable. An entry is `<operation> [<kind> [<object>]]`:

| Entry | Allows |
|---|---|
| `update` | updating every kind |
| `update alias` | updating any alias |
| `update alias example_blocklist` | updating that one alias |
| `delete rule 6f1c…` (a full UUID) | deleting that one rule |
| `create alias example_blocklist` | creating an alias with exactly that name |

The first two forms are the words `policy.allow` in `devices.json` already uses.
The issue sketched `alias:update:name`; one spelling for both places is easier to
get right.

**An object is a UUID, or for aliases a name.** OPNsense keeps alias names
unique. Every other kind is labelled by a free-text description that two objects
can share, so for those only a UUID is accepted. A UUID holds hyphens and an
alias name cannot, so the two are never confused. `create` cannot take a UUID,
because the device assigns it.

Refused when the token is written and when the store is loaded: an empty list, a
duplicate entry, a glob, an unknown word, a name for a kind other than alias, and
`create` with a UUID.

**Changing a limit.** `token set-scopes --name … --write …` replaces the whole
list. The shared command asks for `--yes` on every such change, because it cannot
tell a narrowing from a widening. A limit cannot be removed from a token; mint a
new token instead.

**`token list`** prints its usual table, then one line per token: its write limit,
or `no object limit`.

**`--write` anywhere else** (`token rotate`, `token list`, a server start) is
refused with a message. It is never ignored.

## 3. What the server does

One check decides whether a list of planned actions is inside a limit. Each
action holds the mutation and the object as it was read from the device.

- **UUID entry:** matches the UUID the action addresses, ignoring case. The object
  may be renamed; it is still the same object.
- **Name entry, update:** the name on the device must match exactly. If the body
  sets `name`, that must be the same name, and an empty or non-text `name` is
  refused. So a token limited to a name cannot rename the alias.
- **Name entry, delete:** the name on the device must match exactly.
- **Name entry, create:** the name in the body must match exactly.

The whole change set is refused if any action is outside the limit. The message
gives the position, operation, kind and UUID of the first one, or for a create the
requested label. It does not repeat text read from the device.

| Call | Whose limit is checked |
|---|---|
| `create_opnsense_change_set` | the caller's, after the objects are read and before the plan is stored |
| `approve_opnsense_change_set` | the caller's |
| `apply_opnsense_change_set` | the caller's **and the creating token's current one**, before anything is written |
| a direct-commit tool with `confirm: true` | refused for any token with a limit, even with `--allow-direct-commit` |
| confirm, cancel, status, list, a plan from a direct-commit tool | none, as today |

**Why the creating token's limit is checked at apply.** The token in section 2
cannot apply; another token does. Checking only the caller would let a plan
through after its creator's limit was narrowed.

**If the creating token is gone,** its limit cannot be read, so apply is refused
and the change set must be planned again. Otherwise revoking a limited token would
lift the limit on its plans. **This changes today's behaviour for every token:** a
plan now dies with the token that made it. An expired token counts as gone.

**The creating token is one issued token, not a name.** A plan records its
creator's creation time as well as its name. `rotate` and `set-scopes` keep that
time; revoking a token and adding one with the same name does not. Without this, a
new unlimited token could release the old limited token's plans.

A plan with no recorded creator is refused by a server that has a token store.
That covers a plan made over stdio, one made without authentication, and one made
before the upgrade; each must be planned again. The creation time must be stored
so that 1.0.1 can still read the state file.

A server without a token store, which includes every stdio server, skips the
creator check. Whoever starts one already holds the device credentials.

The stored copy of the object is safe to use at apply, because apply already
refuses if the device configuration has changed since the plan.

**Never blocked:** rollback after a failed apply, and the revert when a confirm
window lapses. Those restore the earlier state, and blocking them would leave a
half-applied change.

The `devices.json` write policy still applies. A change needs both.

A refused direct commit is audited with reason `token_write_limit`. The other
refusals are audited as failed calls, as policy refusals are today.

## 4. Limits to document

- An alias can be used by many rules. A token that may update one alias can
  change what those rules match.
- A limit applies on every device the token may use. An alias name means the
  alias of that name on each of them.
- OPNsense loads a whole subsystem at once. Applying a permitted change also
  activates edits that someone else saved there and had not yet applied.
- Deleting and recreating an object gives it a new UUID, so a UUID entry stops
  matching. It fails closed.
- **Downgrade:** 1.0.1 and older cannot read a token store that holds a limit and
  will not start with it. Revoke limited tokens before going back.

## 5. Where it goes

- `rustopnsmcp-core`: the limit type, its parser and the check, beside
  `policy.rs`, reusing its operation and kind words. It implements the shared
  `Grant` trait and rejects unknown fields, as that trait requires.
- `rustopnsmcp`: `NoGrant` becomes the new type wherever it is named; the three
  change-set handlers and the direct-commit gate call the check; the server gets
  a handle on the live token store, so a SIGHUP reload is seen at once.
- `--write` is one flag on this server's own command line, passed down to the
  shared `token` commands. rustunifimcp and rustproxmoxmcp copied the whole
  `token` command to add theirs; a copy misses later additions to the shared one.
- Docs: `OPERATIONS.md`, `THREAT-MODEL.md`, the LXC and Docker guides, the
  changelog. `scripts/parity-allowlist.txt` gets an entry for `--write`.

The stored form is
`"grant": {"allow": ["update alias example_blocklist"]}`. A token without a limit
keeps no grant, so existing stores load unchanged.

## 6. Proof it works

Each test is seen failing first.

- Every row of both tables, allowed and refused.
- Renaming: a name-limited token renames its alias, sends an empty name, or
  addresses another alias's UUID while naming its own in the body.
- One allowed action and one outside the limit: nothing is stored.
- Apply by an unlimited token, after the creator was narrowed, revoked, expired,
  or revoked and added again under the same name. After a `rotate` it still works.
- A plan with no recorded creator is refused when there is a token store.
- A direct commit by a limited token, with `--allow-direct-commit` on, makes no
  request to the device.
- Rollback and the confirm-window revert still run for a limited token.
- A store written by 1.0.1 loads, and its tokens behave as before.
- On `opnsense-lab`: a limited token updates its alias and is refused on another.

## 7. Left to the builder

Type and function names, exact message wording, the layout of the `token list`
lines, how the server is handed the token store, and which field holds the
creator's creation time.
