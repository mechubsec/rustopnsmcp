# Token Write Limits Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A token can carry a limit on which operations, object kinds and single objects it may write (#110).

**Architecture:** A `WriteLimit` type in `rustopnsmcp-core` parses the entries and decides whether planned actions are inside them. It replaces `NoGrant` as the token store's grant type. The change-set handlers and the direct-commit gate ask it, and apply also asks the limit of the token that created the plan. The CLI flag comes last, so no release state exists where a limit can be set but is not enforced.

**Tech Stack:** Rust (toolchain in `rust-toolchain.toml`), clap 4, rmcp 3, `mecmcp-*` at tag v0.41.0. No new third-party dependency.

**Spec:** `docs/design/2026-12-25-token-write-limits-design.md`

## Global Constraints

- Read `AGENTS.md` first. No real addresses, hostnames or credential paths in the repository.
- **`caller_from_extensions::<G>` returns `None` when `G` is not the store's type, and `None` authorizes every call.** The compiler does not catch this. No `NoGrant` may remain in `rustopnsmcp/src` after Task 2.
- No change to the `mecmcp` crates or their pin.
- Tokens without a limit are not limited by kind or object. A token's limit and the `devices.json` policy must both allow a write.
- Rollback, the confirm-window revert, confirm and cancel are never blocked by a limit.
- Refusal messages name an action by position, operation, kind and UUID (for a create, the requested label). They never repeat text read from the device.
- Each new test is seen failing first. Each commit ends with the `Co-Authored-By:` line the session provides.
- `export CARGO_TARGET_DIR="$HOME/.cache/rustopnsmcp-target"` before any cargo command.
- Work on branch `feat/token-write-limits`. Do not push or open a PR without the owner's go-ahead.

## Review Focus

1. **Two name entries on one token** (`update alias a`, `update alias b`): renaming `a` to `b` must still be refused. Task 1.
2. **A UUID typed in upper case**, in the entry or in the request: matches the same object. Task 1.
3. **`rotate` and `set-scopes --devices …` on a limited token** keep its limit. Task 4.
4. **A hand-edited bad entry in `tokens.json`:** startup refuses and names the entry; a SIGHUP keeps the previous store. Task 1 (load) and Task 3 (reload).
5. **A store that spells the creation time `created_at_unix`** is rewritten as RFC 3339 by the next `token` command; plans made before that rewrite must still apply. Task 3.

## Files

| File | Change |
|---|---|
| `rustopnsmcp-core/src/write_limit.rs` | new: `WriteLimit`, its parser and check, unit tests |
| `rustopnsmcp-core/src/policy.rs` | `Operation`, `Operation::of`, `parse_word`, `serde_word` shared with the new file |
| `rustopnsmcp-core/{Cargo.toml,src/lib.rs}` | `mecmcp-auth.workspace = true`; `pub mod write_limit;` |
| `rustopnsmcp/src/server/{mod,audit,lifecycle}.rs` | new grant type, limit checks, creator check |
| `rustopnsmcp/src/server/write_limit_tests.rs` | new: end-to-end tests over HTTP with real tokens |
| `rustopnsmcp/src/{http_transport,main,cli,startup}.rs` | new grant type, store loading, `--write` |
| `rustopnsmcp/tests/token_write_limit_cli.rs` | new: the `token` commands, run as a process |
| docs, `CHANGELOG.md`, `scripts/parity-allowlist.txt` | Task 5 |

---

### Task 1: The limit type and its check

**Files:** Create `rustopnsmcp-core/src/write_limit.rs`. Modify `rustopnsmcp-core/src/policy.rs`, `rustopnsmcp-core/src/lib.rs`, `rustopnsmcp-core/Cargo.toml`.

**Interfaces:**
- Consumes: `StagedAction { mutation, preimage }`, `ResourceKind`, `client::validate_uuid`, `mecmcp_policy::compile_allowlist_entries`.
- Produces:
  - `pub struct WriteLimit` (`Debug, Clone, PartialEq, Eq, Serialize, Deserialize`)
  - `WriteLimit::parse(entries: &[String]) -> Result<WriteLimit, String>`
  - `WriteLimit::first_outside(&self, actions: &[StagedAction]) -> Option<String>`: `None` when all are inside, otherwise for example `action 2 (update alias 6f1c…)`, counting from 1
  - `impl Display for WriteLimit`: the entries joined with `, `
  - `impl mecmcp_auth::Grant for WriteLimit` with `type Action = policy::Operation` (made `pub`)

- [ ] **Step 1: Write the failing tests** in `write_limit.rs`, with helpers `limit(&[&str]) -> WriteLimit` and `outside(&WriteLimit, StagedMutation, Option<Value>) -> bool`. `A` and `B` are two fixed UUIDs; `named(uuid, name)` is a pre-image body.

```rust
#[test]
fn malformed_entries_are_refused() {
    for entries in [
        &[][..], &[""], &["replace alias"], &["update aliases"], &["Update alias"],
        &["update alias *"], &["update alias two words"], &["update alias has-hyphen"],
        &["update rule some_description"], &["create alias 6f1c0000-0000-4000-8000-000000000001"],
        &["create rule some_description"], &["update alias", "update  alias"],
        &["delete rule 6f1c0000-0000-4000-8000-00000000000a", "delete rule 6F1C0000-0000-4000-8000-00000000000A"],
    ] {
        assert!(parse(entries).is_err(), "{entries:?}");
    }
}

#[test]
fn an_error_names_the_entry() {
    assert!(parse(&["update alias", "update bogus"]).unwrap_err().contains("update bogus"));
}

#[test]
fn operation_and_kind_entries_cover_what_they_name() {
    let every = limit(&["update"]);
    assert!(!outside(&every, update(Alias, A, json!({})), named(A, "a")));
    assert!(!outside(&every, update(Rule, A, json!({})), None));
    assert!(outside(&every, delete(Alias, A), named(A, "a")));
    let aliases = limit(&["update alias"]);
    assert!(outside(&aliases, update(Rule, A, json!({})), None));
}

#[test]
fn a_uuid_entry_follows_the_object_not_its_name() {
    let one = limit(&[&format!("update alias {}", A.to_uppercase())]);
    assert!(!outside(&one, update(Alias, A, json!({"name": "renamed"})), named(A, "old")));
    assert!(outside(&one, update(Alias, B, json!({})), named(B, "old")));
}

#[test]
fn a_name_entry_cannot_be_escaped_by_renaming() {
    let one = limit(&["update alias blocklist"]);
    let on = |uuid, device_name, body| outside(&one, update(Alias, uuid, body), named(uuid, device_name));
    assert!(!on(A, "blocklist", json!({"content": "192.0.2.1"})));
    assert!(!on(A, "blocklist", json!({"name": "blocklist"})));
    for body in [json!({"name": "other"}), json!({"name": ""}), json!({"name": null}), json!({"name": 7})] {
        assert!(on(A, "blocklist", body.clone()), "{body}");
    }
    assert!(on(B, "other", json!({"name": "blocklist"})));
    assert!(on(A, "Blocklist", json!({})));
    assert!(outside(&one, update(Alias, A, json!({})), None), "no pre-image: refused");
    let two = limit(&["update alias a", "update alias b"]);
    assert!(outside(&two, update(Alias, A, json!({"name": "b"})), named(A, "a")));
}

#[test]
fn create_and_delete_by_name_match_exactly() {
    let limit = limit(&["create alias blocklist", "delete alias blocklist"]);
    assert!(!outside(&limit, create(Alias, json!({"name": "blocklist"})), None));
    assert!(outside(&limit, create(Alias, json!({"name": "blocklist2"})), None));
    assert!(outside(&limit, create(Alias, json!({})), None));
    assert!(!outside(&limit, delete(Alias, A), named(A, "blocklist")));
    assert!(outside(&limit, delete(Alias, A), named(A, "other")));
}

#[test]
fn the_first_action_outside_is_named_without_device_text() {
    let actions = [action(update(Alias, A, json!({})), named(A, "blocklist")),
                   action(update(Alias, B, json!({})), named(B, "secret_name"))];
    let text = limit(&["update alias blocklist"]).first_outside(&actions).unwrap();
    assert!(text.contains("action 2") && text.contains("update alias") && text.contains(B));
    assert!(!text.contains("secret_name"));
}

#[test]
fn the_stored_form_is_an_allow_list_and_nothing_else() {
    let limit = limit(&["update alias blocklist"]);
    assert_eq!(serde_json::to_value(&limit).unwrap(), json!({"allow": ["update alias blocklist"]}));
    for bad in [json!({}), json!({"allow": []}), json!({"allow": ["update"], "x": 1}), json!({"allow": ["update bogus"]})] {
        assert!(serde_json::from_value::<WriteLimit>(bad).is_err());
    }
}
```

- [ ] **Step 2: Run** `cargo test -p rustopnsmcp-core write_limit`. Expected: does not compile, `WriteLimit` is missing.
- [ ] **Step 3: Implement.** Follow `WritePolicy` in `policy.rs`: a raw struct with `deny_unknown_fields`, `#[serde(try_from = …, into = …)]`, entries stored normalized (single spaces, lower-case UUID) so duplicates compare equal. An object is a UUID if `validate_uuid` accepts it, otherwise an alias name if it is 1 to 31 characters of `[A-Za-z0-9_]`. Name matching reads `kind.spec().label_field` from the raw JSON, not `label_of`, which treats an empty label as absent. `Grant::allows_subject` takes `<kind>` or `<kind> <object>` and is true only when an entry covers all of it; `validate` returns `Ok` because an invalid value cannot be built.
- [ ] **Step 4: Run** the same command, then `cargo test -p rustopnsmcp-core policy`. Expected: PASS, with the policy tests unchanged.
- [ ] **Step 5: Commit** `feat: write limit type for tokens (#110)`.

---

### Task 2: Enforce the caller's own limit

**Files:** Modify `rustopnsmcp/src/server/mod.rs`, `server/audit.rs`, `server/direct/tests.rs`, `http_transport.rs`, `main.rs`. Create `rustopnsmcp/src/server/write_limit_tests.rs`.

**Interfaces:**
- Consumes: `WriteLimit::first_outside`, `actions_for`, `actions_of`.
- Produces:
  - every `CallerCtx`, `TokenStoreFile` and `caller_from_extensions` in `rustopnsmcp` uses `WriteLimit`; `token_cmd::run` becomes `run_with_grant::<WriteLimit>(…, None)`
  - `fn check_own_limit(caller: Option<&CallerCtx<WriteLimit>>, actions: &[StagedAction]) -> Result<(), String>` in `server/mod.rs`; its error is `<action> is outside this token's write limit`
  - for later tests: `HttpRig::start(rig: &Rig, tokens: &[(&str, &[&str], Option<&[&str]>)]) -> HttpRig` (name, tools, limit entries) and `HttpRig::call(&self, token: &str, tool: &str, arguments: Value) -> (bool, Value, String)`

- [ ] **Step 1: Write the HTTP rig** in `write_limit_tests.rs`. It writes `tokens.json` in the rig's directory with `TokenStoreFile::<WriteLimit>`, serves `rig.server.clone()` through `build_http_router` on a loopback port as `tests/readyz_auth.rs` does, and speaks MCP over a raw socket: `initialize`, `notifications/initialized`, `tools/call`. No new dependency.
- [ ] **Step 2: Write the failing tests.** Rules carry UUIDs in the mock device, so limits here are UUID entries; `mine` and `other` are two rules.

```rust
create_outside_the_limit_is_refused_and_stores_nothing   // one action on `mine`, one on `other`: error contains "action 2" and "write limit"; coordinator.change_sets() is empty
create_inside_the_limit_is_accepted
a_token_without_a_limit_may_write_both
approve_outside_the_callers_limit_is_refused             // error contains "write limit"; for `mine` it is instead "nothing to approve" (lab mode)
apply_outside_the_callers_limit_is_refused_before_the_device   // device.seen is empty
the_device_policy_still_applies_to_a_limited_token       // limit "update rule", policy ["create rule"]: refused, error names devices.json
a_limited_token_cannot_direct_commit                     // server allows direct commits, all three tools, confirm: true: error contains "write limit"; device.seen is empty
a_limited_token_may_still_plan_a_direct_commit           // no confirm: not an error
a_limited_token_can_cancel_its_open_window_and_it_reverts   // description is "original" again
a_lapsed_window_of_a_limited_token_reverts
```

  In `tests/direct_commit_audit.rs` style, also assert that the refused direct commit's record has `reason=token_write_limit`.
- [ ] **Step 3: Run** `cargo test -p rustopnsmcp write_limit`. Expected: every refusal test FAILS, because nothing checks the limit.
- [ ] **Step 4: Implement.** Replace `NoGrant` everywhere in the crate. Call `check_own_limit` in create after `prepare_plan` and before `plan_record`; in approve after the record is read; in apply beside the existing policy check. In `call_tool`, before the `--allow-direct-commit` check: a confirmed direct commit by a caller with a limit gets `audit.deny("token_write_limit")` and a refusal containing `write limit`.
- [ ] **Step 5: Run** `cargo test -p rustopnsmcp`, then `grep -rn NoGrant rustopnsmcp/src`. Expected: PASS, and no matches.
- [ ] **Step 6: Commit** `feat: enforce a token's write limit on change sets and direct commits (#110)`.

---

### Task 3: Tie a plan to the token that created it

**Files:** Modify `rustopnsmcp/src/server/mod.rs`, `server/lifecycle.rs`, `main.rs`, `server/write_limit_tests.rs`.

**Interfaces:**
- Consumes: `HttpRig`, `check_own_limit`.
- Produces:
  - `ServerOptions.token_store: Option<Arc<TokenStoreFile<WriteLimit>>>`, default `None`
  - `lifecycle::creator_mark(store: &TokenStore<WriteLimit>, name: &str) -> Option<String>`: `token-created:<created_at as RFC 3339>`
  - `lifecycle::check_creator(store: &TokenStore<WriteLimit>, record: &ChangeSetRecord, actions: &[StagedAction], now: std::time::SystemTime) -> Result<(), String>`

The mark goes in `ChangeSetRecord.policy_signature`. This server leaves that field empty today, the shared crate checks it only for operation records, and 1.0.1 already reads it, so a downgrade can still open the state file.

- [ ] **Step 1: Write the failing unit tests** for `check_creator` in `lifecycle.rs`:

```rust
no_mark_is_refused                       // error contains "plan it again"
a_missing_creator_is_refused             // same
an_expired_creator_is_refused            // same, at now == expires_at
a_new_token_with_the_same_name_is_refused   // same name, later created_at
a_narrowed_creator_is_refused            // error contains "the token that created"
an_unlimited_or_covering_creator_passes
created_at_unix_and_rfc3339_give_the_same_mark   // {"created_at_unix": 1700000000} and its RFC 3339 form
```

- [ ] **Step 2: Write the failing end-to-end tests** in `write_limit_tests.rs`. A limited token plans, an unlimited one applies. Each change to `tokens.json` uses the `TokenStoreFile` functions, then `reload()`:

```rust
apply_works_while_the_creator_covers_the_plan
apply_is_refused_after_the_creator_is_narrowed
apply_is_refused_after_the_creator_is_revoked
apply_is_refused_after_revoke_and_add_under_the_same_name
apply_works_after_the_creator_is_rotated
a_failed_reload_keeps_the_previous_limits      // tokens.json gets a bad entry; reload() is Err; the narrowed limit still refuses
```

  Every refusal also asserts that `device.seen` is empty and that the change set is still `Approved`.
- [ ] **Step 3: Run** `cargo test -p rustopnsmcp write_limit` and `cargo test -p rustopnsmcp creator`. Expected: FAIL.
- [ ] **Step 4: Implement.** `main` loads the store before building `ServerOptions`, only for the HTTP transport (stdio must still start when the file is missing), and passes the same `Arc` to `serve_http`. `plan_record` sets the mark from the caller's token name. Apply calls `check_creator` right after `check_own_limit`, only when `token_store` is set.
- [ ] **Step 5: Run** `cargo test --workspace --locked`. Expected: PASS, including `stdio_starts_without_tokens_file`.
- [ ] **Step 6: Commit** `feat: a plan stops with the token that created it (#110)`.

---

### Task 4: `--write` and `token list`

**Files:** Modify `rustopnsmcp/src/cli.rs`, `startup.rs`, `main.rs`. Create `rustopnsmcp/tests/token_write_limit_cli.rs`.

**Interfaces:**
- Produces:
  - `OpnsCli.write: Vec<String>` with `#[arg(long = "write", value_name = "ENTRY", global = true)]`
  - `startup::write_limit(command: Option<&Command>, entries: &[String]) -> Result<Option<WriteLimit>, String>`
  - `startup::write_limit_lines(store: &TokenStore<WriteLimit>) -> String`

- [ ] **Step 1: Write the failing tests** that run the binary, as `tests/token_device_selector_refused.rs` does:

```rust
add_stores_the_limit                    // tokens.json has "grant": {"allow": ["update alias blocklist"]}; stdout is the secret alone
add_without_write_stores_no_grant       // no "grant" key
two_write_flags_make_two_entries
a_bad_entry_writes_nothing              // exit code != 0, stderr names the entry, the file does not exist
set_scopes_replaces_the_limit_only_with_yes
set_scopes_of_devices_and_rotate_keep_the_limit
write_is_refused_elsewhere              // token list, rotate, revoke, set-provenance, state resolve, and a server start: exit code != 0, stderr contains "--write"
list_shows_each_tokens_limit            // "alias-updater: update alias blocklist" and "reader: no object limit"
```

- [ ] **Step 2: Run** `cargo test -p rustopnsmcp --test token_write_limit_cli`. Expected: FAIL, `unexpected argument '--write'`.
- [ ] **Step 3: Implement.** `main` calls `startup::write_limit` before it looks at any subcommand. The result goes to `run_with_grant` for `add` and `set-scopes`. After a successful `list` of a store that is not empty, print a blank line, `WRITE LIMITS`, then the lines.
  - If clap's `global` flag turns out not to reach the shared nested subcommands, stop and report. Copying the shared `token` command is a design change.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat: token add and set-scopes take --write (#110)`.

---

### Task 5: Documentation and gates

**Files:** Modify `docs/OPERATIONS.md`, `docs/THREAT-MODEL.md`, `docs/AUDIT.md`, `docs/HOW-TO-SETUP-LXC.md`, `docs/HOW-TO-SETUP-DOCKER.md`, `CHANGELOG.md`, `scripts/parity-allowlist.txt`, and the create, approve, apply and direct-commit tool descriptions in `rustopnsmcp/src/server/`.

- [ ] **Step 1: `OPERATIONS.md`:** a "Token write limits" section after "Write policy": the entry table, the checks per call, and all of the design's section 4. State plainly that after the upgrade any pending plan must be made again, and that a plan stops when its token is revoked or expires.
- [ ] **Step 2: The rest.** Threat model: the row on a token changing more than was meant, and the bearer-authority limit. Audit: reason `token_write_limit`. Setup guides: one `--write` example each. Changelog, under Unreleased: Added, Changed (plans end with their token) and the downgrade note. Parity: `flag|only-opns|--write|never|limits a token's change-set writes by object; rustjunosmcp has no per-token write limit`.
- [ ] **Step 3: Run every documented command** against a scratch `tokens.json`.
- [ ] **Step 4: Run the gates.** All must pass:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --locked
scripts/check-mecmcp-pin.sh
scripts/check-docs.sh
scripts/parity-check.sh --junos-src ../rustjunosmcp
```

- [ ] **Step 5: Scan** the change for vulnerabilities, and run the Codex review on each commit.
- [ ] **Step 6: Commit** `docs: token write limits (#110)`.

---

### Task 6: Prove it on the lab firewall

**Needs the owner's go-ahead first:** it writes to `opnsense-lab` through a test server, never the production one.

**Files:** Create `scripts/live/calls/write-limit.json`. Modify `scripts/live/rig-token.sh` (optional fifth argument: one `--write` entry).

- [ ] **Step 1:** With an unlimited token, create two throwaway aliases that no rule uses, and record the starting fingerprint.
- [ ] **Step 2:** With a token limited to `update alias <first>`: update the first (applied), update the second (refused), rename the first (refused), plan as the limited token and apply as the other after narrowing the first (refused).
- [ ] **Step 3:** Delete both aliases, revoke the test tokens, and confirm the fingerprint is the starting one.
- [ ] **Step 4: Commit** `test: live check of token write limits (#110)`.
