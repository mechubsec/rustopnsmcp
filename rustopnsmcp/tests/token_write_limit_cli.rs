//! `--write` sets a token's write limit on `token add` and `token set-scopes`,
//! and is refused everywhere else.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustopnsmcp"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn rustopnsmcp")
}

fn token(action: &str, file: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["token", action, "--tokens-file", file.to_str().unwrap()];
    args.extend_from_slice(extra);
    run(&args)
}

fn add(file: &Path, name: &str, extra: &[&str]) -> Output {
    let mut args = vec!["--name", name, "--devices", "opnsense-lab", "--tools", "*"];
    args.extend_from_slice(extra);
    token("add", file, &args)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn succeeded(output: Output) -> String {
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    String::from_utf8(output.stdout).unwrap()
}

fn tokens_file() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("tokens.json");
    (dir, file)
}

/// The stored `grant` of the first token, `None` when the key is absent.
fn grant(file: &Path) -> Option<serde_json::Value> {
    let store: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    store["tokens"][0].get("grant").cloned()
}

fn allow(entries: &[&str]) -> Option<serde_json::Value> {
    Some(serde_json::json!({ "allow": entries }))
}

const LIMITED: [&str; 2] = ["--write", "update alias blocklist"];

#[test]
fn add_stores_the_limit() {
    let (_dir, file) = tokens_file();
    let stdout = succeeded(add(&file, "alias-updater", &LIMITED));
    assert_eq!(grant(&file), allow(&["update alias blocklist"]));
    let secret = stdout.strip_suffix('\n').expect("one line");
    assert!(!secret.is_empty() && !secret.contains(char::is_whitespace));
}

#[test]
fn add_without_write_stores_no_grant() {
    let (_dir, file) = tokens_file();
    succeeded(add(&file, "reader", &[]));
    assert_eq!(grant(&file), None);
}

#[test]
fn two_write_flags_make_two_entries() {
    let (_dir, file) = tokens_file();
    succeeded(add(
        &file,
        "alias-updater",
        &[
            "--write",
            "update alias blocklist",
            "--write",
            "delete rule",
        ],
    ));
    assert_eq!(
        grant(&file),
        allow(&["update alias blocklist", "delete rule"])
    );
}

#[test]
fn a_bad_entry_writes_nothing() {
    let (_dir, file) = tokens_file();
    let refused = add(&file, "alias-updater", &["--write", "update bogus"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("update bogus"),
        "stderr: {}",
        stderr(&refused)
    );
    assert!(refused.stdout.is_empty());
    assert!(!file.exists(), "refusal must write nothing");
}

#[test]
fn set_scopes_replaces_the_limit_only_with_yes() {
    let (_dir, file) = tokens_file();
    succeeded(add(&file, "alias-updater", &LIMITED));
    let change = ["--name", "alias-updater", "--write", "delete rule"];

    let refused = token("set-scopes", &file, &change);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("--yes"), "{}", stderr(&refused));
    assert_eq!(grant(&file), allow(&["update alias blocklist"]));

    let mut confirmed = change.to_vec();
    confirmed.push("--yes");
    succeeded(token("set-scopes", &file, &confirmed));
    assert_eq!(grant(&file), allow(&["delete rule"]));
}

#[test]
fn set_scopes_of_devices_and_rotate_keep_the_limit() {
    let (_dir, file) = tokens_file();
    succeeded(add(&file, "alias-updater", &LIMITED));

    succeeded(token(
        "set-scopes",
        &file,
        &["--name", "alias-updater", "--devices", "*", "--yes"],
    ));
    assert_eq!(grant(&file), allow(&["update alias blocklist"]));

    succeeded(token("rotate", &file, &["--name", "alias-updater"]));
    assert_eq!(grant(&file), allow(&["update alias blocklist"]));
}

#[test]
fn write_is_refused_elsewhere() {
    let (dir, file) = tokens_file();
    succeeded(add(&file, "alias-updater", &LIMITED));
    let before = std::fs::read(&file).unwrap();
    let inventory = dir.path().join("devices.json");
    let state = dir.path().join("state.json");
    let tokens = file.to_str().unwrap();
    let id = "a".repeat(64);
    let confirmation = format!("RESOLVED {id} AS DISCARDED");

    let commands: [&[&str]; 6] = [
        &["token", "list", "--tokens-file", tokens],
        &[
            "token",
            "rotate",
            "--tokens-file",
            tokens,
            "--name",
            "alias-updater",
        ],
        &[
            "token",
            "revoke",
            "--tokens-file",
            tokens,
            "--name",
            "alias-updater",
        ],
        &[
            "token",
            "set-provenance",
            "--tokens-file",
            tokens,
            "--name",
            "alias-updater",
            "--on-behalf-of",
            "someone",
        ],
        &[
            "state",
            "resolve",
            "--state-file",
            state.to_str().unwrap(),
            "--operation-id",
            &id,
            "--disposition",
            "discarded",
            "--confirmation",
            &confirmation,
        ],
        // A server start. The inventory does not exist, so without the refusal
        // it fails for another reason instead of serving.
        &["--device-mapping", inventory.to_str().unwrap()],
    ];
    for command in commands {
        let mut args = command.to_vec();
        args.extend_from_slice(&LIMITED);
        let refused = run(&args);
        assert!(!refused.status.success(), "{command:?}");
        assert!(
            stderr(&refused).contains("--write"),
            "{command:?}: {}",
            stderr(&refused)
        );
        assert!(refused.stdout.is_empty(), "{command:?}");
        assert_eq!(std::fs::read(&file).unwrap(), before, "{command:?}");
    }

    let mut args = LIMITED.to_vec();
    args.extend_from_slice(commands[0]);
    let refused = run(&args);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("--write"), "{}", stderr(&refused));
    assert!(refused.stdout.is_empty());
}

/// Clap keeps only the deeper level's values of a global flag, so a split
/// `--write` must be refused rather than lose entries.
#[test]
fn write_at_two_levels_adds_nothing() {
    let (_dir, file) = tokens_file();
    let tail = [
        "add",
        "--tokens-file",
        file.to_str().unwrap(),
        "--name",
        "alias-updater",
        "--devices",
        "*",
        "--tools",
        "*",
        "--write",
        "delete rule",
    ];
    for head in [
        ["--write", "bogus", "token"],
        ["token", "--write", "update alias a"],
    ] {
        let mut args = head.to_vec();
        args.extend_from_slice(&tail);
        let refused = run(&args);
        assert!(!refused.status.success(), "{head:?}");
        assert!(
            stderr(&refused).contains("after the subcommand"),
            "{head:?}: {}",
            stderr(&refused)
        );
        assert!(refused.stdout.is_empty(), "{head:?}");
        assert!(!file.exists(), "{head:?}");
    }
}

#[test]
fn write_at_two_levels_changes_no_limit() {
    let (_dir, file) = tokens_file();
    succeeded(add(&file, "alias-updater", &LIMITED));
    let before = std::fs::read(&file).unwrap();
    let refused = run(&[
        "--write=update alias a",
        "token",
        "set-scopes",
        "--tokens-file",
        file.to_str().unwrap(),
        "--name",
        "alias-updater",
        "--write",
        "delete rule",
        "--yes",
    ]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("after the subcommand"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[test]
fn the_equals_spelling_works_after_the_subcommand() {
    let (_dir, file) = tokens_file();
    succeeded(add(
        &file,
        "alias-updater",
        &["--write=update alias blocklist", "--write", "delete rule"],
    ));
    assert_eq!(
        grant(&file),
        allow(&["update alias blocklist", "delete rule"])
    );
}

#[test]
fn list_shows_each_tokens_limit() {
    let (_dir, file) = tokens_file();
    succeeded(add(&file, "alias-updater", &LIMITED));
    succeeded(add(&file, "reader", &[]));
    let stdout = succeeded(token("list", &file, &[]));
    assert!(
        stdout.ends_with(
            "\n\nWRITE LIMITS\nalias-updater: update alias blocklist\nreader: no object limit\n"
        ),
        "{stdout}"
    );
}
