//! What the evidence export is told about a change set, against the mock
//! device of the confirm-window tests.
#![allow(clippy::unwrap_used)]

use super::confirm::tests::{DEVICE, OWNER, Planned, Rig, rename, rule};
use mecmcp_audit::evidence::{ClosedSegment, EvidenceRecord};
use mecmcp_audit::recorder::{EvidenceRecorder, RecorderConfig, SpoolError};
use mecmcp_changeset::ChangeSetState;
use rustopnsmcp_core::changeset::{ResourceKind, StagedMutation};
use serde_json::json;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LAPSED: &str = "reverted: the confirm window lapsed";
const CANCELLED: &str = "reverted: the confirm window was cancelled";

/// A recorder whose spool is memory, and can be made to fail.
struct Trail {
    recorder: Arc<EvidenceRecorder>,
    spooled: Arc<Mutex<Vec<ClosedSegment>>>,
    refuse: Arc<AtomicBool>,
}

/// One record: kind, principal, digest, and a receipt's error (`""` for success).
type Seen = (&'static str, String, String, String);

fn seen(kind: &'static str, principal: &str, digest: &str, error: &str) -> Seen {
    (
        kind,
        principal.to_owned(),
        digest.to_owned(),
        error.to_owned(),
    )
}

impl Trail {
    fn new() -> Self {
        let spooled: Arc<Mutex<Vec<ClosedSegment>>> = Arc::default();
        let refuse: Arc<AtomicBool> = Arc::default();
        let (sink, failing) = (Arc::clone(&spooled), Arc::clone(&refuse));
        let recorder = EvidenceRecorder::new(RecorderConfig {
            server_id: "test".to_owned(),
            run_id: "run-1".to_owned(),
            resume_from: None,
            records_per_segment: 100,
        })
        .with_spool(move |segment| {
            if failing.load(Ordering::SeqCst) {
                return Err(SpoolError::new("disk full"));
            }
            sink.lock().unwrap().push(segment);
            Ok(())
        });
        Self {
            recorder: Arc::new(recorder),
            spooled,
            refuse,
        }
    }

    async fn rig(&self) -> Rig {
        Rig::new_recording(true, false, Some(Arc::clone(&self.recorder))).await
    }

    /// Every record so far, in order, after checking the segments link and
    /// each record names `id` as both its request and its change set.
    fn records(&self, id: &str) -> Vec<Seen> {
        let mut segments = self.spooled.lock().unwrap().clone();
        segments.extend(self.recorder.take_closed());
        segments.extend(self.recorder.close_current());
        for pair in segments.windows(2) {
            assert_eq!(pair[1].prev_hash, pair[0].head_hash, "segments do not link");
        }
        segments
            .iter()
            .flat_map(|segment| segment.records())
            .map(|record| {
                let (kind, request, change_set, principal, digest, error) = match record {
                    EvidenceRecord::Proposal(r) => (
                        "proposal",
                        &r.request_id,
                        &r.changeset_id,
                        &r.principal,
                        &r.diff_hash,
                        String::new(),
                    ),
                    EvidenceRecord::Approval(r) => (
                        "approval",
                        &r.request_id,
                        &r.changeset_id,
                        &r.principal,
                        &r.diff_hash,
                        String::new(),
                    ),
                    EvidenceRecord::ApplyIntent(r) => (
                        "apply_intent",
                        &r.request_id,
                        &r.changeset_id,
                        &r.principal,
                        &r.diff_hash,
                        String::new(),
                    ),
                    EvidenceRecord::ResultReceipt(r) => {
                        let error = r.error.clone().unwrap_or_default();
                        assert_eq!(r.outcome == "success", error.is_empty());
                        (
                            "receipt",
                            &r.request_id,
                            &r.changeset_id,
                            &r.principal,
                            &r.diff_hash,
                            error,
                        )
                    }
                };
                assert_eq!((request.as_str(), change_set.as_str()), (id, id));
                (kind, principal.clone(), digest.clone(), error)
            })
            .collect()
    }
}

/// A rename planned by `alice`, so a test can tell the owner from the caller
/// that applies (`OWNER`, the principal of a call with no token).
async fn planned_by_alice(trail: &Trail) -> (Rig, Planned, String) {
    planned_by_alice_with(trail, |uuid| rename(uuid, "changed")).await
}

/// [`planned_by_alice`] with the one mutation the test chooses.
async fn planned_by_alice_with(
    trail: &Trail,
    mutation: impl FnOnce(&str) -> StagedMutation,
) -> (Rig, Planned, String) {
    let rig = trail.rig().await;
    let uuid = rig.device.add_rule(rule("original"));
    let planned = rig.plan_as("alice", vec![mutation(&uuid)]).await;
    trail
        .recorder
        .proposal(&planned.id, &planned.id, DEVICE, "alice", &planned.digest);
    // The rig planned behind the create tool's back, so its proposal is
    // recorded here, and both it and the rig's waiver are set aside.
    trail.recorder.close_current();
    trail.recorder.take_closed();
    trail.spooled.lock().unwrap().clear();
    (rig, planned, uuid)
}

#[tokio::test]
async fn creating_a_change_set_records_the_proposal_before_the_waiver() {
    let trail = Trail::new();
    let rig = trail.rig().await;
    let uuid = rig.device.add_rule(rule("original"));
    let client = rig.server.client_for(DEVICE).unwrap();
    let fingerprint = rustopnsmcp_core::changeset::config_fingerprint(&client)
        .await
        .unwrap();

    let (is_error, body, text) = rig
        .call(
            "create_opnsense_change_set",
            json!({"device": DEVICE, "expected_fingerprint": fingerprint, "actions": [
                {"operation": "update", "resource": "rule", "uuid": uuid,
                 "body": {"description": "changed"}}]}),
        )
        .await;
    assert!(!is_error, "{text}");

    let id = body["change_set_id"].as_str().unwrap();
    let digest = body["plan_digest"].as_str().unwrap();
    assert_eq!(
        trail.records(id),
        [
            seen("proposal", OWNER, digest, ""),
            seen("approval", OWNER, digest, ""),
        ]
    );
}

#[tokio::test]
async fn an_apply_records_the_intent_and_one_success_receipt() {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;
    assert!(!is_error, "{text}");
    assert_eq!(
        trail.records(&planned.id),
        [
            seen("apply_intent", OWNER, &planned.digest, ""),
            seen("receipt", OWNER, &planned.digest, ""),
        ]
    );
}

#[tokio::test]
async fn a_failed_apply_records_the_state_word() {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    rig.device.fail_next_apply.store(true, Ordering::SeqCst);
    let (is_error, body, text) = rig.apply(&planned, Some(0)).await;
    assert!(is_error, "{text}");
    let word = body["state"].as_str().unwrap();
    assert_eq!(
        trail.records(&planned.id)[1],
        seen("receipt", OWNER, &planned.digest, word)
    );
}

#[tokio::test]
async fn an_open_window_has_no_receipt_until_it_is_confirmed() {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    let (is_error, _, text) = rig.apply(&planned, Some(30)).await;
    assert!(!is_error, "{text}");
    let intent = seen("apply_intent", OWNER, &planned.digest, "");
    assert_eq!(
        trail.spooled.lock().unwrap().len(),
        1,
        "the intent is on disk, alone"
    );

    rig.server
        .confirm_window(DEVICE, &planned.id, "alice")
        .await
        .unwrap();

    assert_eq!(
        trail.records(&planned.id),
        [intent, seen("receipt", "alice", &planned.digest, "")]
    );
}

#[tokio::test]
async fn a_cancelled_window_records_who_cancelled() {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    rig.apply(&planned, Some(30)).await;
    rig.server
        .cancel_window(DEVICE, &planned.id, "alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        trail.records(&planned.id)[1..],
        [seen("receipt", "alice", &planned.digest, CANCELLED)]
    );
}

#[tokio::test]
async fn a_cancel_finished_after_the_deadline_still_records_a_cancel() {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    rig.apply(&planned, Some(2)).await;
    rig.device.down.store(true, Ordering::SeqCst);
    rig.server
        .cancel_window(DEVICE, &planned.id, "alice")
        .await
        .unwrap()
        .unwrap_err();
    // Past the deadline: a rig minute is a second.
    tokio::time::sleep(Duration::from_millis(3100)).await;
    rig.device.down.store(false, Ordering::SeqCst);
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        trail.records(&planned.id)[1..],
        [seen("receipt", "rustopnsmcp", &planned.digest, CANCELLED)]
    );
}

#[tokio::test]
async fn a_lapsed_window_records_the_server_as_the_one_who_reverted() {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    rig.apply(&planned, Some(1)).await;
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        trail.records(&planned.id)[1..],
        [seen("receipt", "rustopnsmcp", &planned.digest, LAPSED)]
    );
}

/// Apply with a window while the state directory turns read-only during the
/// write, so the window cannot be recorded.
async fn unrecordable_window(revert_fails: bool) {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    rig.device.set_rule_delay_ms.store(400, Ordering::SeqCst);
    let set_mode = |mode| {
        std::fs::set_permissions(rig.dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let device = Arc::clone(&rig.device);
    let writes_reach = async |count| {
        while device.writes() < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let sabotage = async {
        writes_reach(1).await;
        set_mode(0o500);
        writes_reach(2).await;
        if revert_fails {
            rig.device.down.store(true, Ordering::SeqCst);
        } else {
            set_mode(0o700);
        }
    };
    let ((is_error, _, text), ()) = tokio::join!(rig.apply(&planned, Some(30)), sabotage);
    set_mode(0o700);
    assert!(is_error, "{text}");
    let error = if revert_fails {
        "the confirm window could not be recorded and the revert failed"
    } else {
        "the confirm window could not be recorded; the change was reverted"
    };
    assert_eq!(
        trail.records(&planned.id)[1..],
        [seen("receipt", OWNER, &planned.digest, error)]
    );
}

#[tokio::test]
async fn an_unrecordable_window_that_reverts_records_one_receipt() {
    unrecordable_window(false).await;
}

#[tokio::test]
async fn an_unrecordable_window_whose_revert_fails_says_so() {
    unrecordable_window(true).await;
}

#[tokio::test]
async fn an_interrupted_apply_settled_at_startup_records_a_receipt() {
    let trail = Trail::new();
    let (mut rig, planned, _) = planned_by_alice(&trail).await;
    rig.server
        .coordinator
        .claim_change_set_for_apply(&planned.id, DEVICE, mecmcp_changeset::ApplyHandle::None)
        .await
        .unwrap();
    // A restart is a new process: its recorder never saw the proposal, so the
    // receipt has no digest.
    let restarted = Trail::new();
    rig.evidence = Some(Arc::clone(&restarted.recorder));
    let rig = rig.restart(true).await;
    rig.server.resume_after_restart().await;
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        restarted.records(&planned.id),
        [seen(
            "receipt",
            "rustopnsmcp",
            "",
            "interrupted: the device still matches the plan's starting point"
        )]
    );
}

#[tokio::test]
async fn an_unsaved_apply_intent_refuses_the_apply_before_any_write() {
    let trail = Trail::new();
    let (rig, planned, _) = planned_by_alice(&trail).await;
    trail.refuse.store(true, Ordering::SeqCst);

    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;

    assert!(is_error);
    assert!(
        text.contains("the apply-intent evidence record could not be saved"),
        "{text}"
    );
    assert_eq!(rig.device.writes(), 0);
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Failed);
    assert_eq!(
        trail.records(&planned.id),
        [
            seen("apply_intent", OWNER, &planned.digest, ""),
            seen(
                "receipt",
                OWNER,
                &planned.digest,
                "refused: the apply-intent record could not be saved"
            ),
        ]
    );
}

#[tokio::test]
async fn a_claimed_change_set_refused_before_its_apply_gets_a_result() {
    let trail = Trail::new();
    // Staged behind the create tool's back: apply is what refuses the field.
    let (rig, planned, _) = planned_by_alice_with(&trail, |uuid| {
        StagedMutation::update(ResourceKind::Rule, uuid, json!({ "not_writable": "1" }))
    })
    .await;

    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;

    assert!(is_error && text.contains("refuses to write"), "{text}");
    assert_eq!(rig.device.writes(), 0);
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Failed);
    assert_eq!(
        trail.records(&planned.id),
        [seen(
            "receipt",
            OWNER,
            &planned.digest,
            "refused: a staged field is not writable"
        )]
    );
}
