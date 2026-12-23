//! `state resolve`: settle a change set a crash left `Applying`.
//!
//! This server stores change sets, not mecmcp operations, so the shared
//! resolver (which settles operations) does not apply. The state file is
//! opened through the coordinator, whose owner lock refuses while a server
//! runs. Same flags and confirmation string as rustjunosmcp.

use mecmcp_changeset::{ApprovalDigestKey, ChangeSetState, ChangesetCoordinator};
use mecmcp_runtime::cli::{StateAction, StateDisposition};
use std::time::Duration;

/// Settle one `Applying` change set as `Applied` (committed) or `Failed`
/// (discarded), after the operator has checked the device.
///
/// # Errors
///
/// Returns the refusal: a missing state file (which is never created), a
/// confirmation that is not exact, an unknown id, a change set that is not
/// `Applying`, a running server, or a keyed state file without its key.
pub async fn run(action: StateAction) -> Result<serde_json::Value, String> {
    let StateAction::Resolve {
        state_file,
        operation_id,
        disposition,
        confirmation,
        approval_digest_key_file,
    } = action;

    let (word, settled_state) = match disposition {
        StateDisposition::Committed => ("COMMITTED", ChangeSetState::Applied),
        StateDisposition::Discarded => ("DISCARDED", ChangeSetState::Failed),
    };
    mecmcp_changeset::OperationId::new(operation_id.clone())
        .map_err(|error| format!("--operation-id: {error}"))?;
    // Exact: no trimming, no case folding.
    if confirmation != format!("RESOLVED {operation_id} AS {word}") {
        return Err(format!(
            "--confirmation must be exactly 'RESOLVED {operation_id} AS {word}'"
        ));
    }
    // The coordinator would start an empty state for a missing path.
    if !state_file.is_file() {
        return Err(format!(
            "--state-file {} does not exist; nothing was created",
            state_file.display()
        ));
    }
    let state_file = crate::changeset_state::absolute_path(&state_file)?;
    let key = approval_digest_key_file
        .as_deref()
        .map(ApprovalDigestKey::load_from_file)
        .transpose()
        .map_err(|error| format!("--approval-digest-key-file: {error}"))?;
    let coordinator = ChangesetCoordinator::load_with_key(
        Some(&state_file),
        crate::changeset_state::limits(),
        Duration::from_secs(3600),
        false,
        key,
    )
    .map_err(|error| {
        format!(
            "{} ({}): {}",
            state_file.display(),
            error.field(),
            error.message()
        )
    })?;

    let mut record = coordinator
        .change_sets()
        .await
        .into_iter()
        .find(|record| record.id == operation_id)
        .ok_or_else(|| format!("no change set {operation_id} in {}", state_file.display()))?;
    if record.state != ChangeSetState::Applying {
        return Err(format!(
            "change set {operation_id} is {}; only a change set left applying can be resolved",
            record.state.as_str()
        ));
    }
    let had_open_window = crate::server::has_confirm_window(&record);
    record.state = settled_state;
    record.task_id = None;
    let device = record.device.clone();
    coordinator
        .update_change_set_from(ChangeSetState::Applying, record)
        .await
        .map_err(|error| {
            format!(
                "could not record it ({}): {}",
                error.field(),
                error.message()
            )
        })?;
    let mut resolved = serde_json::json!({
        "change_set_id": operation_id,
        "device": device,
        "state": settled_state.as_str(),
    });
    if had_open_window {
        resolved["warning"] = "this change set had an open confirm window, and its automatic \
                               revert is now dropped: the change stays on the device unless you \
                               undo it there"
            .into();
    }
    Ok(resolved)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use mecmcp_changeset::{ApplyHandle, ChangeSetRecord, PreviewRecord};
    use rustopnsmcp_core::changeset::{
        Preimage, ResourceKind, StagedMutation, actions_for, fingerprint_of,
    };
    use std::path::{Path, PathBuf};

    /// Write a state file holding one change set claimed for apply, as a
    /// crash leaves it, and return its id.
    async fn crashed_state(path: &Path) -> String {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Alias,
            serde_json::json!({"name": "a", "type": "host", "content": "192.0.2.1"}),
        )];
        let actions = actions_for(&mutations, &Preimage::from_resources(Vec::new()));
        let fingerprint = fingerprint_of(&actions).unwrap();
        let stored: Vec<serde_json::Value> = actions
            .iter()
            .map(|action| serde_json::to_value(action).unwrap())
            .collect();
        let digest =
            mecmcp_changeset::change_set_digest("alice", "fw-1", &fingerprint, &stored).unwrap();
        let id = crate::changeset_state::new_change_set_id();
        let coordinator =
            crate::changeset_state::build_coordinator(Some(path), Duration::from_secs(3600), true)
                .unwrap();
        coordinator
            .insert_change_set(ChangeSetRecord {
                id: id.clone(),
                owner: "alice".to_owned(),
                owner_subject: None,
                owner_verified: false,
                device: "fw-1".to_owned(),
                expected_candidate_fingerprint: fingerprint,
                actions: stored,
                digest: digest.clone(),
                state: ChangeSetState::Planned,
                approver: None,
                approval: None,
                expires_at_unix: u64::MAX / 2,
                operation_id: None,
                policy_signature: String::new(),
                targets: Vec::new(),
                preview: Some(PreviewRecord {
                    digest: mecmcp_changeset::preview_digest("preview"),
                    artifact: "preview".to_owned(),
                    job_id: None,
                }),
                task_id: None,
                apply_without_handle: false,
            })
            .await
            .unwrap();
        coordinator
            .waive_if_lab_mode(id.clone(), "fw-1".to_owned(), "alice".to_owned(), digest)
            .await
            .unwrap();
        coordinator
            .claim_change_set_for_apply(&id, "fw-1", ApplyHandle::None)
            .await
            .unwrap();
        id
    }

    fn resolve(
        path: &Path,
        id: &str,
        disposition: StateDisposition,
        confirmation: &str,
    ) -> StateAction {
        StateAction::Resolve {
            state_file: path.to_path_buf(),
            operation_id: id.to_owned(),
            disposition,
            confirmation: confirmation.to_owned(),
            approval_digest_key_file: None,
        }
    }

    fn state_in(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("state.json")
    }

    async fn state_of(path: &Path, id: &str) -> ChangeSetState {
        let coordinator =
            crate::changeset_state::build_coordinator(Some(path), Duration::from_secs(3600), true)
                .unwrap();
        coordinator.change_set(id, "fw-1").await.unwrap().state
    }

    #[tokio::test]
    async fn committed_settles_applied_and_discarded_settles_failed() {
        for (disposition, word, settled) in [
            (
                StateDisposition::Committed,
                "COMMITTED",
                ChangeSetState::Applied,
            ),
            (
                StateDisposition::Discarded,
                "DISCARDED",
                ChangeSetState::Failed,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = state_in(&dir);
            let id = crashed_state(&path).await;
            assert_eq!(state_of(&path, &id).await, ChangeSetState::Applying);

            let confirmation = format!("RESOLVED {id} AS {word}");
            let resolved = run(resolve(&path, &id, disposition, &confirmation))
                .await
                .unwrap();
            assert_eq!(resolved["state"], settled.as_str());
            assert_eq!(state_of(&path, &id).await, settled);
        }
    }

    #[tokio::test]
    async fn an_inexact_confirmation_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_in(&dir);
        let id = crashed_state(&path).await;
        for confirmation in [
            format!("RESOLVED {id} AS DISCARDED"), // the other disposition
            format!("resolved {id} as committed"),
            format!("RESOLVED {id} AS COMMITTED "),
            String::new(),
        ] {
            let error = run(resolve(
                &path,
                &id,
                StateDisposition::Committed,
                &confirmation,
            ))
            .await
            .unwrap_err();
            assert!(error.contains("--confirmation"), "{error}");
        }
        assert_eq!(state_of(&path, &id).await, ChangeSetState::Applying);
    }

    #[tokio::test]
    async fn a_settled_or_unknown_change_set_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_in(&dir);
        let id = crashed_state(&path).await;
        let confirmation = format!("RESOLVED {id} AS COMMITTED");
        run(resolve(
            &path,
            &id,
            StateDisposition::Committed,
            &confirmation,
        ))
        .await
        .unwrap();
        let error = run(resolve(
            &path,
            &id,
            StateDisposition::Committed,
            &confirmation,
        ))
        .await
        .unwrap_err();
        assert!(error.contains("is applied"), "{error}");
        assert_eq!(state_of(&path, &id).await, ChangeSetState::Applied);

        let unknown = "b".repeat(64);
        let error = run(resolve(
            &path,
            &unknown,
            StateDisposition::Committed,
            &format!("RESOLVED {unknown} AS COMMITTED"),
        ))
        .await
        .unwrap_err();
        assert!(error.contains("no change set"), "{error}");
    }

    #[tokio::test]
    async fn a_running_server_holds_the_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_in(&dir);
        let id = crashed_state(&path).await;
        let _server =
            crate::changeset_state::build_coordinator(Some(&path), Duration::from_secs(3600), true)
                .unwrap();

        let confirmation = format!("RESOLVED {id} AS COMMITTED");
        let error = run(resolve(
            &path,
            &id,
            StateDisposition::Committed,
            &confirmation,
        ))
        .await
        .unwrap_err();
        assert!(error.contains("already holds this state file"), "{error}");
    }

    #[tokio::test]
    async fn a_missing_state_file_is_an_error_and_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_in(&dir);
        let id = "c".repeat(64);
        let error = run(resolve(
            &path,
            &id,
            StateDisposition::Discarded,
            &format!("RESOLVED {id} AS DISCARDED"),
        ))
        .await
        .unwrap_err();
        assert!(error.contains("does not exist"), "{error}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    /// The server accepts a relative `--state-file`, so recovery must too.
    #[tokio::test]
    async fn a_relative_state_file_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_in(&dir);
        let id = crashed_state(&path).await;
        let depth = std::env::current_dir().unwrap().components().count() - 1;
        let relative = Path::new(&"../".repeat(depth)).join(path.strip_prefix("/").unwrap());
        run(resolve(
            &relative,
            &id,
            StateDisposition::Discarded,
            &format!("RESOLVED {id} AS DISCARDED"),
        ))
        .await
        .unwrap();
        assert_eq!(state_of(&path, &id).await, ChangeSetState::Failed);
    }

    /// Settling a change set that still has a window also drops its revert,
    /// which the operator must hear about.
    #[tokio::test]
    async fn dropping_an_open_confirm_window_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_in(&dir);
        let id = crashed_state(&path).await;
        {
            let coordinator = crate::changeset_state::build_coordinator(
                Some(&path),
                Duration::from_secs(3600),
                true,
            )
            .unwrap();
            let mut record = coordinator.change_set(&id, "fw-1").await.unwrap();
            record.task_id =
                Some(r#"{"confirm_deadline_unix":1800000000,"created":{}}"#.to_owned());
            coordinator
                .update_change_set_from(ChangeSetState::Applying, record)
                .await
                .unwrap();
        }
        let resolved = run(resolve(
            &path,
            &id,
            StateDisposition::Discarded,
            &format!("RESOLVED {id} AS DISCARDED"),
        ))
        .await
        .unwrap();
        assert!(
            resolved["warning"]
                .as_str()
                .is_some_and(|warning| warning.contains("stays on the device")),
            "{resolved}"
        );
    }
}
