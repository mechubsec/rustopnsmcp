//! Startup decisions that can be tested without running `main`.

use mecmcp_auth::TokenStore;
use mecmcp_runtime::cli::{Command, TokenAction};
use rustopnsmcp_core::write_limit::WriteLimit;

/// Refuse when clap delivered fewer `--write` values than the process was given.
///
/// `args` are the raw process arguments, only counted: a global flag given at
/// two command levels keeps one level's values and silently drops the rest.
///
/// # Errors
///
/// Returns a message naming the flag when the two counts differ.
pub fn check_write_count(
    args: impl IntoIterator<Item = std::ffi::OsString>,
    delivered: usize,
) -> Result<(), String> {
    let given = args
        .into_iter()
        .filter(|arg| arg == "--write" || arg.as_encoded_bytes().starts_with(b"--write="))
        .count();
    if given == delivered {
        return Ok(());
    }
    Err(format!(
        "--write was given {given} times but {delivered} arrived; \
         give every --write after the subcommand"
    ))
}

/// Parse `--write` for the command it was given with; `None` when it is absent.
///
/// # Errors
///
/// Returns a message naming the flag when it was given with anything but
/// `token add` or `token set-scopes`, or naming the entry that does not parse.
pub fn write_limit(
    command: Option<&Command>,
    entries: &[String],
) -> Result<Option<WriteLimit>, String> {
    if entries.is_empty() {
        return Ok(None);
    }
    if !matches!(
        command,
        Some(Command::Token {
            action: TokenAction::Add { .. } | TokenAction::SetScopes { .. }
        })
    ) {
        return Err("--write applies only to `token add` and `token set-scopes`".to_owned());
    }
    WriteLimit::parse(entries)
        .map(Some)
        .map_err(|why| format!("--write: {why}"))
}

/// One line per token for `token list`: its name and what it may write.
#[must_use]
pub fn write_limit_lines(store: &TokenStore<WriteLimit>) -> String {
    store
        .entries()
        .iter()
        .map(|entry| match &entry.grant {
            Some(limit) => format!("{}: {limit}\n", entry.name),
            None => format!("{}: no object limit\n", entry.name),
        })
        .collect()
}

/// Validate `--commit-confirm-default-mins` the way rustjunosmcp does: at
/// least one minute, and convertible to seconds without overflow.
///
/// # Errors
///
/// Returns a message naming the flag when the value is out of range.
pub fn validate_commit_confirm_default_mins(mins: u32) -> Result<u32, String> {
    if mins == 0 {
        return Err("--commit-confirm-default-mins must be >= 1".to_owned());
    }
    mins.checked_mul(60).ok_or_else(|| {
        "--commit-confirm-default-mins is too large to convert to seconds".to_owned()
    })
}

/// Open the device-lease directory for `--device-lease-dir`.
///
/// A held lease is refused at once rather than waited out, so the lock waits
/// for nothing.
///
/// # Errors
///
/// Returns a message naming the flag and the directory when it cannot be
/// created or used, or is a symlink.
pub fn device_leases(
    dir: &std::path::Path,
) -> Result<std::sync::Arc<mecmcp_device::FlockDeviceLock>, String> {
    mecmcp_device::FlockDeviceLock::with_timing(
        dir,
        std::time::Duration::ZERO,
        std::time::Duration::from_millis(100),
    )
    .map(std::sync::Arc::new)
    .map_err(|error| {
        format!(
            "--device-lease-dir {} is not usable ({error}); create it owner-only (0700) for \
             the service user, or point the flag at a directory that is",
            dir.display()
        )
    })
}

/// Create `path` holding 32 random bytes when nothing exists there.
///
/// An existing file is never rewritten, since rotating a good key would break
/// verification of every record already written under it. It is checked with
/// `mecmcp_secret::read_hardened_file` (no symlink, regular file, owner-only
/// mode, owned by the effective uid) and refused if it fails, because the
/// audit reader accepts any non-empty file. Linux only, as are all mechub MCP
/// servers, so there is no fallback entropy source.
///
/// # Errors
///
/// Returns a message naming the file when it cannot be created, an existing
/// file is unsafe, or the entropy source cannot be read. The key is built in
/// a temp file beside `path` and published by hard link, so `path` never holds
/// a partial key; the temp file is always removed.
pub fn ensure_audit_hmac_key(path: &std::path::Path) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;

    let cannot_create = |error: std::io::Error| {
        format!(
            "--audit-hmac-key-file {}: cannot create the key: {error}. The LXC installer \
             (packaging/lxc/install.sh) creates it; in a container mount a writable state \
             directory",
            path.display()
        )
    };
    let validate_existing = || {
        mecmcp_secret::read_hardened_file(path, mecmcp_secret::FileLimits::default())
            .map(drop)
            .map_err(|error| {
                format!(
                    "--audit-hmac-key-file {}: existing key is unsafe: {error}. Make it a \
                     regular file with `chmod 600` owned by the service user (`chown`)",
                    path.display()
                )
            })
    };
    // Check first: the packaged unit has a read-only /etc, where even the
    // temp file below could not be created for a valid installer-made key.
    // A dangling symlink counts as present, and the validation refuses it.
    if std::fs::symlink_metadata(path).is_ok() {
        return validate_existing();
    }
    // 32 key bytes plus 8 for an unpredictable temp-file suffix.
    let mut entropy = [0u8; 40];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut entropy))
        .map_err(|error| {
            format!(
                "--audit-hmac-key-file {}: cannot read entropy for a generated key: {error}",
                path.display()
            )
        })?;
    let (key, suffix) = entropy.split_at(32);
    let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let file_name = path.file_name().map_or_else(
        || "audit-hmac.key".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let temp = path.with_file_name(format!(".{file_name}.tmp-{}-{suffix}", std::process::id()));

    // The final path must never exist half-written, because an existing key is
    // never rewritten: build it under a temp name, then publish it with
    // `hard_link`, which fails rather than replacing whatever is there.
    let published = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut file| {
            file.write_all(key)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::hard_link(&temp, path));
    let _ = std::fs::remove_file(&temp);
    match published {
        Ok(()) => {
            // Best effort: make the new directory entry durable.
            if let Some(Ok(directory)) = path.parent().map(std::fs::File::open) {
                let _ = directory.sync_all();
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => validate_existing(),
        Err(error) => Err(cannot_create(error)),
    }
}

/// The audit subscriber configuration from the shared `--audit-*` and
/// `--otel-*` flags.
///
/// # Errors
///
/// Returns a message when `--audit-redact` does not parse.
pub fn audit_config(args: &mecmcp_runtime::cli::Cli) -> Result<mecmcp_audit::AuditConfig, String> {
    let redaction = if args.audit_redact.trim().is_empty() {
        None
    } else {
        Some(
            mecmcp_audit::AuditRedaction::parse(
                &args.audit_redact,
                args.audit_hmac_key_file.as_deref(),
            )
            .map_err(|error| format!("invalid --audit-redact: {error}"))?,
        )
    };
    Ok(mecmcp_audit::AuditConfig {
        format: mecmcp_audit::AuditFormat::parse(&args.audit_format),
        audit_log_file: args.audit_log_file.clone(),
        redaction,
        journald: args.audit_journald,
        // A build without the `otel` feature makes `init_tracing` refuse this
        // rather than run without the export.
        otel: args
            .otel_endpoint
            .clone()
            .map(|endpoint| mecmcp_audit::OtelConfig {
                endpoint,
                service_name: args.otel_service_name.clone(),
            }),
    })
}

/// The SSDF evidence pipeline configuration, or `None` when
/// `--ssdf-audit-endpoint` is absent.
///
/// # Errors
///
/// Returns the refusal for a half-configured pipeline. A server that starts
/// with one spools evidence it can never deliver.
pub fn evidence_config(
    args: &mecmcp_runtime::cli::Cli,
) -> Result<Option<mecmcp_audit::EvidenceConfig>, String> {
    args.evidence
        .into_config()
        .map_err(|error| format!("SSDF evidence configuration: {error}"))
}

/// The keyed approval-digest key, or `None` when
/// `--approval-digest-key-file` is absent.
///
/// # Errors
///
/// Returns a message naming the file when it fails the hardened read or is
/// shorter than 32 bytes.
pub fn approval_digest_key(
    args: &mecmcp_runtime::cli::Cli,
) -> Result<Option<mecmcp_changeset::ApprovalDigestKey>, String> {
    let Some(path) = args.approval_digest_key_file.as_deref() else {
        return Ok(None);
    };
    mecmcp_changeset::ApprovalDigestKey::load_from_file(path)
        .map(Some)
        .map_err(|error| format!("--approval-digest-key-file {}: {error}", path.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::cli::OpnsCli;
    use clap::Parser as _;

    fn common(args: &[&str]) -> mecmcp_runtime::cli::Cli {
        let mut argv = vec!["rustopnsmcp"];
        argv.extend_from_slice(args);
        OpnsCli::try_parse_from(argv).unwrap().common
    }

    #[test]
    fn otel_endpoint_reaches_the_audit_config() {
        let config = audit_config(&common(&[
            "--otel-endpoint",
            "http://127.0.0.1:4318",
            "--otel-service-name",
            "rustopnsmcp",
        ]))
        .unwrap();
        let otel = config.otel.expect("otel is configured, not dropped");
        assert_eq!(otel.endpoint, "http://127.0.0.1:4318");
        assert_eq!(otel.service_name, "rustopnsmcp");
        assert!(audit_config(&common(&[])).unwrap().otel.is_none());
    }

    #[test]
    fn a_half_configured_evidence_pipeline_refuses_startup() {
        assert!(evidence_config(&common(&[])).unwrap().is_none());
        let error = evidence_config(&common(&[
            "--ssdf-audit-endpoint",
            "https://127.0.0.1:8443",
        ]))
        .unwrap_err();
        assert!(error.contains("SSDF evidence configuration"), "{error}");
    }

    #[test]
    fn the_approval_digest_key_is_loaded_not_ignored() {
        use std::os::unix::fs::PermissionsExt as _;
        assert!(approval_digest_key(&common(&[])).unwrap().is_none());

        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("digest.key");
        std::fs::write(&good, [7u8; 32]).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = approval_digest_key(&common(&[
            "--approval-digest-key-file",
            good.to_str().unwrap(),
        ]))
        .unwrap();
        assert!(loaded.is_some());

        let short = dir.path().join("short.key");
        std::fs::write(&short, [7u8; 16]).unwrap();
        std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            approval_digest_key(&common(&[
                "--approval-digest-key-file",
                short.to_str().unwrap(),
            ]))
            .is_err()
        );
    }

    #[test]
    fn a_usable_lease_directory_opens_and_an_unusable_one_names_the_flag() {
        let dir = tempfile::tempdir().unwrap();
        assert!(device_leases(&dir.path().join("leases")).is_ok());
        let file = dir.path().join("a-file");
        std::fs::write(&file, "").unwrap();
        let refusal = device_leases(&file.join("leases")).unwrap_err();
        assert!(refusal.contains("--device-lease-dir"), "{refusal}");
    }

    #[test]
    fn commit_confirm_default_mins_must_be_at_least_one() {
        assert!(validate_commit_confirm_default_mins(0).is_err());
        assert_eq!(validate_commit_confirm_default_mins(10), Ok(600));
    }

    #[test]
    fn commit_confirm_default_mins_must_convert_to_seconds() {
        assert!(validate_commit_confirm_default_mins(u32::MAX).is_err());
    }

    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn a_missing_key_is_created_32_bytes_and_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-hmac.key");
        ensure_audit_hmac_key(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 32);
        assert_ne!(bytes, vec![0u8; 32], "the key must be random, not zeroed");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn two_generated_keys_differ() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.key");
        let second = dir.path().join("b.key");
        ensure_audit_hmac_key(&first).unwrap();
        ensure_audit_hmac_key(&second).unwrap();
        assert_ne!(
            std::fs::read(first).unwrap(),
            std::fs::read(second).unwrap()
        );
    }

    #[test]
    fn an_existing_key_is_never_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-hmac.key");
        std::fs::write(&path, b"installer-made-key-0123456789abcdef").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        ensure_audit_hmac_key(&path).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"installer-made-key-0123456789abcdef"
        );
    }

    #[test]
    fn a_symlinked_key_is_refused_and_not_created_through() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        let link = dir.path().join("audit-hmac.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let message = ensure_audit_hmac_key(&link).unwrap_err();
        assert!(message.contains("chmod 600"), "{message}");
        assert!(!target.exists(), "must not create through a symlink");
    }

    #[test]
    fn a_world_readable_existing_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-hmac.key");
        std::fs::write(&path, [7u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let message = ensure_audit_hmac_key(&path).unwrap_err();
        assert!(message.contains("chmod 600"), "{message}");
    }

    #[test]
    fn an_empty_temp_named_file_does_not_block_creation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".audit-hmac.key.tmp-1-0000"), b"").unwrap();
        let path = dir.path().join("audit-hmac.key");
        ensure_audit_hmac_key(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), 32);
    }

    #[test]
    fn no_temp_file_remains_after_creation() {
        let dir = tempfile::tempdir().unwrap();
        ensure_audit_hmac_key(&dir.path().join("audit-hmac.key")).unwrap();
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("audit-hmac.key")]);
    }

    #[test]
    fn an_existing_key_in_a_read_only_directory_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit-hmac.key");
        std::fs::write(&path, [7u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let probe = std::fs::File::create(dir.path().join("probe"));
        let outcome = if probe.is_ok() {
            eprintln!("skipped: directory mode does not bind (running as root)");
            None
        } else {
            Some(ensure_audit_hmac_key(&path))
        };
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let Some(outcome) = outcome else { return };
        outcome.unwrap();
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "temp file left"
        );
    }

    #[test]
    fn an_uncreatable_key_names_the_installer() {
        let message = ensure_audit_hmac_key(std::path::Path::new(
            "/nonexistent-dir-for-test/audit-hmac.key",
        ))
        .unwrap_err();
        assert!(message.contains("audit-hmac.key"), "{message}");
        assert!(message.contains("install.sh"), "{message}");
    }

    #[test]
    fn both_spellings_count_and_a_dropped_value_is_refused() {
        let args = ["x", "--write", "a", "--write=b", "--writer"].map(Into::into);
        assert!(check_write_count(args.clone(), 2).is_ok());
        assert!(check_write_count(args, 1).is_err());
    }
}
