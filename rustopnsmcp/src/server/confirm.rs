//! The confirm window, enforced by this server.
//!
//! OPNsense 26.7 has no savepoint or revert timer, so a filter-rule apply
//! that opens a window leaves the change set `Applying`, with the deadline
//! and the UUIDs of the objects it created in `task_id`. The server reverts
//! when the deadline passes unless the owner or approver confirms first.
//!
//! The limit: this server performs the revert, not the firewall. A rule that
//! cuts this server off from the device also blocks the revert, which is then
//! retried and reported by status until it gets through.
//!
//! Confirm, cancel and lapse all run under the device guard and settle with
//! `update_change_set_from`, so exactly one of them wins.

use super::{OpnsenseServer, unix_seconds_now};
use mecmcp_changeset::{ChangeSetRecord, ChangeSetState};
use mecmcp_device::{DeviceLock as _, DeviceLockGuard};
use rustopnsmcp_core::changeset::{
    ControllerOps, Outcome, Preimage, ResourceKind, StagedMutation, mutations_of, preimage_of,
    rollback::rollback_remaining,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

/// What a device writer holds until the outcome is recorded: the
/// cross-process lease, and the token a stopping server waits for.
pub(super) struct DeviceWork {
    _lease: Option<DeviceLockGuard>,
    _token: tokio_util::task::task_tracker::TaskTrackerToken,
}

/// The principal of a result this server reached on its own.
const SERVER_PRINCIPAL: &str = "rustopnsmcp";

const REVERTED_LAPSED: &str = "reverted: the confirm window lapsed";
const REVERTED_CANCELLED: &str = "reverted: the confirm window was cancelled";

/// The longest window a caller may ask for, in minutes.
const MAX_WINDOW_MINS: u32 = 1440;

/// Server-side settings for the confirm window.
#[derive(Debug, Clone)]
pub struct ConfirmOptions {
    /// `--commit-confirm-default-mins`: the window when the caller omits it.
    pub default_mins: u32,
    /// Whether `--state-file` is set. Without one a restart would lose the
    /// revert, so no window is opened.
    pub state_file_configured: bool,
    /// The length of one window "minute". 60 s; tests shorten it.
    pub minute: Duration,
    /// The wait between revert attempts. 30 s; tests shorten it.
    pub retry: Duration,
    /// How long an apply or config revert stays refused after a firmware
    /// update, upgrade or reboot is first seen to have ended: the job lock is
    /// free between the job's end and the reboot taking the device down.
    /// 60 s; tests shorten it.
    pub firmware_settle: Duration,
}

impl Default for ConfirmOptions {
    fn default() -> Self {
        Self {
            default_mins: 10,
            state_file_configured: false,
            minute: Duration::from_secs(60),
            retry: Duration::from_secs(30),
            firmware_settle: Duration::from_secs(60),
        }
    }
}

/// Decide the window an apply gets: `None` for no window.
///
/// Filter rules default to `default_mins`; `0` opts out and `1..=1440`
/// overrides. Every other kind refuses a value and gets no window.
///
/// # Errors
///
/// Returns the refusal when the value is out of range, is given for a kind
/// that has no window, or a window would open with no `--state-file`.
pub(crate) fn resolve_window(
    kind: ResourceKind,
    requested: Option<u32>,
    options: &ConfirmOptions,
) -> Result<Option<u32>, String> {
    if kind != ResourceKind::Rule {
        if requested.is_some() {
            return Err(format!(
                "confirm_timeout_mins is refused for {}: only firewall filter rules have a \
                 confirm window",
                kind.noun()
            ));
        }
        return Ok(None);
    }
    let mins = match requested {
        Some(0) => return Ok(None),
        Some(mins) if mins > MAX_WINDOW_MINS => {
            return Err(format!(
                "confirm_timeout_mins must be between 1 and {MAX_WINDOW_MINS} (or 0 for no \
                 window), got {mins}"
            ));
        }
        Some(mins) => mins,
        None => options.default_mins,
    };
    if !options.state_file_configured {
        return Err(
            "a confirm window needs --state-file, because a restart would lose the revert; \
             pass confirm_timeout_mins=0 to apply without a window, or configure a state file"
                .to_owned(),
        );
    }
    Ok(Some(mins))
}

/// Whether `record` still has an open confirm window.
pub(crate) fn has_confirm_window(record: &ChangeSetRecord) -> bool {
    Window::of(record).is_some()
}

/// An open window, as kept in the record's `task_id` (compact JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Window {
    /// When the window lapses, Unix seconds.
    pub confirm_deadline_unix: u64,
    /// The UUID of each create, by mutation index.
    pub created: BTreeMap<usize, String>,
    /// Mutations an earlier, partial revert already undid.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub reverted: BTreeSet<usize>,
    /// A revert has started, so the change can no longer be confirmed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reverting: bool,
    /// A cancel started that revert, not the deadline.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cancelled: bool,
}

impl Window {
    /// The window an `Applying` record holds, if any.
    pub(crate) fn of(record: &ChangeSetRecord) -> Option<Self> {
        if record.state != ChangeSetState::Applying {
            return None;
        }
        serde_json::from_str(record.task_id.as_deref()?).ok()
    }

    fn task_id(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// Whether `principal` may confirm or cancel `record`: its owner or approver.
fn may_settle(record: &ChangeSetRecord, principal: &str) -> bool {
    record.owner == principal
        || record.approver.as_deref() == Some(principal)
        || record
            .approval
            .as_ref()
            .and_then(|approval| approval.approver.as_deref())
            == Some(principal)
}

impl OpnsenseServer {
    /// Claim an approved change set, unless anything else on the device is
    /// already applying.
    ///
    /// Check and claim run under the device guard, and a claim moves the
    /// record to `Applying`, so two concurrent applies on one device cannot
    /// both proceed. An open window is an `Applying` record, so it blocks
    /// every other apply too.
    ///
    /// # Errors
    ///
    /// Returns the refusal, naming the blocking change set or the holder of
    /// the device lease. The lease is taken under the guard, so this process
    /// never collides with itself; the caller holds it for the whole apply.
    pub(super) async fn claim_for_apply(
        &self,
        change_set_id: &str,
        device: &str,
    ) -> Result<(ChangeSetRecord, DeviceWork), String> {
        let _guard = self.device_guard(device).await?;
        self.require_firmware_settled(device).await?;
        let blocker = self
            .coordinator
            .change_sets()
            .await
            .into_iter()
            .find(|record| {
                record.device == device
                    && record.state == ChangeSetState::Applying
                    && record.id != change_set_id
            });
        if let Some(record) = blocker {
            return Err(match Window::of(&record) {
                Some(window) => format!(
                    "apply refused: change set {} on '{device}' has a confirm window open until \
                     {}; confirm or cancel it first",
                    record.id, window.confirm_deadline_unix
                ),
                None => format!(
                    "apply refused: change set {} on '{device}' is applying or was interrupted; \
                     wait for it, or settle it with `state resolve`",
                    record.id
                ),
            });
        }
        let work = self.take_lease(device, "apply_opnsense_change_set").await?;
        let claimed = self
            .coordinator
            .claim_change_set_for_apply(change_set_id, device, mecmcp_changeset::ApplyHandle::None)
            .await
            .map_err(|error| format!("apply refused ({}): {}", error.field(), error.message()))?;
        Ok((claimed, work))
    }

    /// Refuse while a firmware update, upgrade or reboot this server started
    /// on `device` may still be going; forget it once it has settled.
    ///
    /// Call under the device guard. A device with no such job costs no
    /// request. Otherwise the job state must read `ready` now and must have
    /// done so `firmware_settle` ago, when a call first saw it: a job can run
    /// for minutes, and the reboot follows its end. An unreadable state starts
    /// the wait again, since a rebooting device cannot answer.
    pub(super) async fn require_firmware_settled(&self, device: &str) -> Result<(), String> {
        let Some(ready_since) = self.firmware_jobs().get(device).copied() else {
            return Ok(());
        };
        let ready = match self.client_for(device) {
            Ok(client) => client
                .get(rustopnsmcp_core::endpoints::FIRMWARE_RUNNING)
                .await
                .is_ok_and(|running| {
                    running.get("status").and_then(serde_json::Value::as_str) == Some("ready")
                }),
            Err(_) => false,
        };
        if !ready {
            self.firmware_jobs().insert(device.to_owned(), None);
            return Err(format!(
                "refused: a firmware job this server started on '{device}' may still be running, \
                 or the device is rebooting (its job state is not ready or cannot be read); try \
                 again when it is back"
            ));
        }
        let settle = self.options.confirm.firmware_settle;
        let since = ready_since.unwrap_or_else(std::time::Instant::now);
        if ready_since.is_none() || since.elapsed() < settle {
            self.firmware_jobs().insert(device.to_owned(), Some(since));
            return Err(format!(
                "refused: a firmware job this server started on '{device}' has only just been \
                 seen to end and a reboot may follow; try again in {} seconds",
                settle.saturating_sub(since.elapsed()).as_secs() + 1
            ));
        }
        self.firmware_jobs().remove(device);
        Ok(())
    }

    /// The firmware jobs this server started, by device.
    pub(super) fn firmware_jobs(&self) -> std::sync::MutexGuard<'_, super::FirmwareJobs> {
        self.firmware_jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take the device's cross-process lease for `operation`, or refuse, as
    /// a stopping server does. Every device write goes through here.
    ///
    /// Call under the device guard: the guard keeps this process from
    /// colliding with its own lease, so a refusal means another holder.
    pub(super) async fn take_lease(
        &self,
        device: &str,
        operation: &str,
    ) -> Result<DeviceWork, String> {
        // Token before the check, so a stop cannot slip in between.
        let token = self.options.device_work.token();
        if self.options.device_work.is_closed() {
            return Err(format!(
                "{operation} refused: the server is stopping; try again when it is back"
            ));
        }
        let lease = match &self.options.device_leases {
            Some(leases) => Some(
                leases
                    .acquire(device, operation, operation)
                    .await
                    .map_err(|error| format!("{operation} refused: {error}"))?,
            ),
            None => None,
        };
        Ok(DeviceWork {
            _lease: lease,
            _token: token,
        })
    }

    /// Record how a change set ended, once. `error` is fixed words, never
    /// device text; empty means success. A failure to save changes nothing:
    /// the device has already acted.
    pub(super) fn record_result(
        &self,
        change_set_id: &str,
        device: &str,
        principal: &str,
        error: &str,
    ) {
        let Some(evidence) = &self.options.evidence else {
            return;
        };
        if let Err(failure) = evidence.result_receipt(
            change_set_id,
            change_set_id,
            device,
            principal,
            error.is_empty(),
            error,
        ) {
            tracing::error!(change_set_id, %failure, "the result receipt could not be saved");
        }
    }

    pub(super) async fn device_guard(
        &self,
        device: &str,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
        self.coordinator
            .device_guard(device, &tokio_util::sync::CancellationToken::new())
            .await
            .map_err(|error| error.message().to_owned())
    }

    /// Record an applied change set as `Applying` with an open window, and
    /// start its timer.
    ///
    /// If the window cannot be recorded, the change is reverted at once: a
    /// window nobody can find after a restart is a change nobody reverts.
    ///
    /// Returns the deadline, Unix seconds.
    ///
    /// # Errors
    ///
    /// Returns what happened when the window could not be recorded.
    pub(super) async fn open_window(
        &self,
        claimed: ChangeSetRecord,
        mins: u32,
        outcome: &Outcome,
        principal: &str,
    ) -> Result<u64, String> {
        let window = Window {
            confirm_deadline_unix: unix_seconds_now().saturating_add(
                u64::from(mins).saturating_mul(self.options.confirm.minute.as_secs()),
            ),
            created: outcome.created_uuids.clone().into_iter().collect(),
            reverted: BTreeSet::new(),
            reverting: false,
            cancelled: false,
        };
        let mut pending = claimed.clone();
        pending.task_id = Some(window.task_id());
        let Err(error) = self
            .coordinator
            .update_change_set_from(ChangeSetState::Applying, pending)
            .await
        else {
            self.spawn_revert_loop(
                claimed.id,
                claimed.device,
                Duration::from_secs(
                    window
                        .confirm_deadline_unix
                        .saturating_sub(unix_seconds_now()),
                ),
                BTreeSet::new(),
            );
            return Ok(window.confirm_deadline_unix);
        };
        let recording = format!("{}: {}", error.field(), error.message());
        let (id, device) = (claimed.id.clone(), claimed.device.clone());
        let mut reverted = BTreeSet::new();
        Err(
            match self.run_revert(&claimed, &window, &mut reverted).await {
                Ok(()) => {
                    self.settle_failed(claimed, "a reverted change set could not be settled")
                        .await;
                    self.record_result(
                        &id,
                        &device,
                        principal,
                        "the confirm window could not be recorded; the change was reverted",
                    );
                    format!(
                        "the confirm window could not be recorded ({recording}), so the change was \
                     reverted"
                    )
                }
                Err(failure) => {
                    self.record_result(
                        &id,
                        &device,
                        principal,
                        "the confirm window could not be recorded and the revert failed",
                    );
                    format!(
                        "the confirm window could not be recorded ({recording}) and the revert \
                         failed; change set {id} stays applying. Check the device, then settle it \
                         with `state resolve`. {}",
                        super::audit::untrusted(&failure, "apply_opnsense_change_set.failure")
                    )
                }
            },
        )
    }

    /// Whether every create of `outcome` has a UUID a revert could delete.
    pub(super) fn creates_are_revertible(
        mutations: &[StagedMutation],
        created: &HashMap<usize, String>,
    ) -> bool {
        mutations.iter().enumerate().all(|(index, mutation)| {
            !matches!(mutation, StagedMutation::Create { .. }) || created.contains_key(&index)
        })
    }

    /// Undo an applied change set: roll back to the pre-image, then run the
    /// kind's commit call. Safe to repeat: `reverted` remembers what an
    /// earlier pass undid.
    async fn run_revert(
        &self,
        record: &ChangeSetRecord,
        window: &Window,
        reverted: &mut BTreeSet<usize>,
    ) -> Result<(), String> {
        let mutations = mutations_of(&record.actions).map_err(|error| error.to_string())?;
        let preimage: Preimage = preimage_of(&record.actions).map_err(|error| error.to_string())?;
        let kind = mutations
            .first()
            .map(StagedMutation::kind)
            .ok_or("the change set has no actions")?;
        let client = self
            .client_for(&record.device)
            .map_err(|_| format!("unknown device '{}'", record.device))?;
        if window.reverting {
            // An earlier pass may have re-created a deleted object and then
            // lost the answer, or this server stopped before recording it.
            // A rule this change set wrote may look like the deleted one until
            // its own revert, so it never counts as the restored copy.
            let touched: BTreeSet<&str> = mutations
                .iter()
                .filter_map(StagedMutation::resource_uuid)
                .chain(window.created.values().map(String::as_str))
                .collect();
            for (index, mutation) in mutations.iter().enumerate() {
                let StagedMutation::Delete { uuid, .. } = mutation else {
                    continue;
                };
                let Some(prior) = preimage.get(uuid).filter(|_| !reverted.contains(&index)) else {
                    continue;
                };
                let restored =
                    client
                        .is_restored(kind, &prior, &touched)
                        .await
                        .map_err(|error| {
                            format!("could not check what is already restored: {error}")
                        })?;
                if restored {
                    reverted.insert(index);
                }
            }
        }
        let created: HashMap<usize, String> = window.created.clone().into_iter().collect();
        rollback_remaining(&client, &preimage, &mutations, &created, reverted)
            .await
            .map_err(|failures| failures.join("; "))?;
        client
            .reconfigure(kind)
            .await
            .map_err(|error| format!("the revert was written but not loaded: {error}"))
    }

    /// Revert an open window and settle the record `Failed`. The caller holds
    /// the device guard.
    ///
    /// On failure the record stays `Applying`, partial progress is saved, and
    /// the failure is logged and kept for status.
    async fn revert_locked(
        &self,
        mut record: ChangeSetRecord,
        window: Window,
        reverted: &mut BTreeSet<usize>,
        principal: &str,
        reason: &str,
    ) -> Result<(), String> {
        reverted.extend(window.reverted.iter().copied());
        // Best effort: after the deadline nothing can confirm the change, and a
        // full disk must not stop the revert. A cancel recorded it already.
        let started = match self.record_reverting(&mut record, &window).await {
            Ok(started) => started,
            Err(_) => Window {
                reverting: true,
                ..window.clone()
            },
        };
        let failure = match self.run_revert(&record, &window, reverted).await {
            Ok(()) => {
                let mut settled = record.clone();
                settled.state = ChangeSetState::Failed;
                settled.task_id = None;
                match self
                    .coordinator
                    .update_change_set_from(ChangeSetState::Applying, settled)
                    .await
                {
                    Ok(()) => {
                        self.set_revert_failure(&record.id, None);
                        self.record_result(&record.id, &record.device, principal, reason);
                        return Ok(());
                    }
                    Err(error) => format!(
                        "reverted, but the settlement could not be recorded ({}): {}",
                        error.field(),
                        error.message()
                    ),
                }
            }
            Err(failure) => failure,
        };
        tracing::error!(
            change_set_id = %record.id,
            device = %record.device,
            %failure,
            "the confirm window revert has not completed; the change set stays applying and the \
             revert is retried"
        );
        self.set_revert_failure(&record.id, Some(failure.clone()));
        if *reverted != window.reverted {
            let mut progress = record;
            progress.task_id = Some(
                Window {
                    reverted: reverted.clone(),
                    ..started
                }
                .task_id(),
            );
            // Best effort: the in-memory set still protects a retry.
            let _ = self
                .coordinator
                .update_change_set_from(ChangeSetState::Applying, progress)
                .await;
        }
        Err(failure)
    }

    /// Record that a revert has started, which refuses any later confirm.
    async fn record_reverting(
        &self,
        record: &mut ChangeSetRecord,
        window: &Window,
    ) -> Result<Window, String> {
        let started = Window {
            reverting: true,
            ..window.clone()
        };
        if window.reverting {
            return Ok(started);
        }
        let mut marked = record.clone();
        marked.task_id = Some(started.task_id());
        self.coordinator
            .update_change_set_from(ChangeSetState::Applying, marked.clone())
            .await
            .map_err(|error| format!("{}: {}", error.field(), error.message()))?;
        *record = marked;
        Ok(started)
    }

    fn set_revert_failure(&self, change_set_id: &str, failure: Option<String>) {
        let Ok(mut failures) = self.confirm_failures.lock() else {
            return;
        };
        match failure {
            Some(failure) => failures.insert(change_set_id.to_owned(), failure),
            None => failures.remove(change_set_id),
        };
    }

    /// The failing reverts, by change-set id, for status.
    pub(super) fn revert_failures(&self) -> HashMap<String, String> {
        self.confirm_failures
            .lock()
            .map(|failures| failures.clone())
            .unwrap_or_default()
    }

    /// Start the timer for an open window: wait `first_wait`, then revert,
    /// retrying every `--retry` until it gets through or the window is
    /// settled some other way.
    pub(super) fn spawn_revert_loop(
        &self,
        change_set_id: String,
        device: String,
        first_wait: Duration,
        mut reverted: BTreeSet<usize>,
    ) {
        let server = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(first_wait).await;
            while !server
                .lapse_once(&change_set_id, &device, &mut reverted)
                .await
            {
                tokio::time::sleep(server.options.confirm.retry).await;
            }
        });
    }

    /// One lapse attempt. `true` when there is nothing left to do.
    async fn lapse_once(
        &self,
        change_set_id: &str,
        device: &str,
        reverted: &mut BTreeSet<usize>,
    ) -> bool {
        let Ok(_guard) = self.device_guard(device).await else {
            return false;
        };
        let Ok(record) = self.coordinator.change_set(change_set_id, device).await else {
            return true;
        };
        let Some(window) = Window::of(&record) else {
            return true;
        };
        // A held lease only delays the revert: the next pass tries again.
        let _work = match self.take_lease(device, "window_revert").await {
            Ok(work) => work,
            Err(refusal) => {
                tracing::warn!(change_set_id, device, %refusal, "the revert waits for the device lease");
                self.set_revert_failure(change_set_id, Some(refusal));
                return false;
            }
        };
        let mut audit = super::audit::open_window_revert(change_set_id, device, &record.owner);
        let reason = if window.cancelled {
            REVERTED_CANCELLED
        } else {
            REVERTED_LAPSED
        };
        match self
            .revert_locked(record, window, reverted, SERVER_PRINCIPAL, reason)
            .await
        {
            Ok(()) => {
                audit.succeed();
                tracing::warn!(
                    %change_set_id,
                    %device,
                    "the confirm window lapsed; the change was reverted"
                );
                true
            }
            Err(_) => {
                audit.fail_kind("revert_failed", "the revert did not complete");
                false
            }
        }
    }

    /// Confirm an open window: keep the change.
    ///
    /// # Errors
    ///
    /// Returns the refusal: a stranger, a wrong device or unknown id, no open
    /// window, or a window that has lapsed.
    pub(super) async fn confirm_window(
        &self,
        device: &str,
        operation_id: &str,
        principal: &str,
    ) -> Result<serde_json::Value, String> {
        self.client_for(device)
            .map_err(|_| format!("unknown device: {device}"))?;
        let _guard = self.device_guard(device).await?;
        let record = self
            .coordinator
            .change_set(operation_id, device)
            .await
            .map_err(|error| format!("confirm refused ({}): {}", error.field(), error.message()))?;
        let window = Window::of(&record).ok_or_else(|| {
            format!(
                "confirm refused: change set {operation_id} on '{device}' has no open confirm \
                 window (it is {})",
                record.state.as_str()
            )
        })?;
        if !may_settle(&record, principal) {
            return Err(
                "confirm refused: only the change set's owner or approver may confirm".to_owned(),
            );
        }
        if window.reverting || self.revert_failures().contains_key(operation_id) {
            return Err(
                "confirm refused: the change is already being reverted; it can no longer be kept"
                    .to_owned(),
            );
        }
        if unix_seconds_now() >= window.confirm_deadline_unix {
            return Err(format!(
                "confirm refused: the window closed at {}; the change is being reverted",
                window.confirm_deadline_unix
            ));
        }
        let _work = self
            .take_lease(device, "confirm_opnsense_change_set")
            .await?;
        let mut settled = record;
        settled.state = ChangeSetState::Applied;
        settled.task_id = None;
        self.coordinator
            .update_change_set_from(ChangeSetState::Applying, settled)
            .await
            .map_err(|error| format!("confirm refused ({}): {}", error.field(), error.message()))?;
        self.set_revert_failure(operation_id, None);
        self.record_result(operation_id, device, principal, "");
        Ok(serde_json::json!({
            "change_set_id": operation_id,
            "operation_id": operation_id,
            "state": "applied",
        }))
    }

    /// Cancel an open window: revert now.
    ///
    /// `None` when the change set has no open window, so the caller falls
    /// back to the ordinary cancel.
    pub(super) async fn cancel_window(
        &self,
        device: &str,
        change_set_id: &str,
        principal: &str,
    ) -> Option<Result<serde_json::Value, String>> {
        self.client_for(device).ok()?;
        let guard = self.device_guard(device).await.ok()?;
        let mut record = self
            .coordinator
            .change_set(change_set_id, device)
            .await
            .ok()?;
        let mut window = Window::of(&record)?;
        window.cancelled |= !window.reverting;
        if !may_settle(&record, principal) {
            return Some(Err(
                "cancel refused: only the change set's owner or approver may cancel".to_owned(),
            ));
        }
        let work = match self.take_lease(device, "cancel_opnsense_change_set").await {
            Ok(work) => work,
            Err(refusal) => return Some(Err(refusal)),
        };
        // A half-done cancel that is not on record could be confirmed after a
        // restart, so nothing is written before this succeeds.
        if let Err(failure) = self.record_reverting(&mut record, &window).await {
            return Some(Err(format!(
                "cancel refused: it could not be recorded ({failure}); nothing was reverted, and \
                 the window still reverts the change at its deadline"
            )));
        }
        let mut reverted = BTreeSet::new();
        let result = self
            .revert_locked(record, window, &mut reverted, principal, REVERTED_CANCELLED)
            .await;
        drop(work);
        drop(guard);
        Some(match result {
            Ok(()) => Ok(serde_json::json!({
                "change_set_id": change_set_id,
                "state": "reverted",
                "recorded_as": "failed",
            })),
            Err(failure) => {
                self.spawn_revert_loop(
                    change_set_id.to_owned(),
                    device.to_owned(),
                    self.options.confirm.retry,
                    reverted,
                );
                Err(format!(
                    "the revert did not complete; the server retries every {} s, and the change \
                     can no longer be confirmed. {}",
                    self.options.confirm.retry.as_secs(),
                    super::audit::untrusted(&failure, "cancel_opnsense_change_set.failure")
                ))
            }
        })
    }

    /// Pick up what a restart left behind. Call once the server is built,
    /// before it serves.
    ///
    /// A window resumes its timer, or reverts at once when the deadline has
    /// passed. An `Applying` record with no window was interrupted: it is
    /// settled `Failed` only when the plan has no create and every touched
    /// object still matches its pre-image; otherwise it is left and logged.
    /// The checks run in the background, so an unreachable device never
    /// delays serving.
    pub async fn resume_after_restart(&self) {
        let mut interrupted = Vec::new();
        for record in self.coordinator.change_sets().await {
            if record.state != ChangeSetState::Applying {
                continue;
            }
            match Window::of(&record) {
                Some(window) => self.spawn_revert_loop(
                    record.id,
                    record.device,
                    Duration::from_secs(
                        window
                            .confirm_deadline_unix
                            .saturating_sub(unix_seconds_now()),
                    ),
                    window.reverted,
                ),
                None => interrupted.push(record),
            }
        }
        if interrupted.is_empty() {
            return;
        }
        let server = self.clone();
        tokio::spawn(async move {
            for record in interrupted {
                server.settle_interrupted(record).await;
            }
        });
    }

    async fn settle_interrupted(&self, record: ChangeSetRecord) {
        let resolve_hint = format!(
            "change set {} on '{}' was interrupted mid-apply and is left applying; check the \
             device, then settle it with `rustopnsmcp state resolve --operation-id {}`",
            record.id, record.device, record.id
        );
        let (Ok(mutations), Ok(preimage)) =
            (mutations_of(&record.actions), preimage_of(&record.actions))
        else {
            tracing::error!("{resolve_hint}: its plan cannot be read");
            return;
        };
        if mutations
            .iter()
            .any(|mutation| matches!(mutation, StagedMutation::Create { .. }))
        {
            tracing::error!("{resolve_hint}: it creates objects, so nothing proves none landed");
            return;
        }
        let Ok(client) = self.client_for(&record.device) else {
            tracing::error!("{resolve_hint}: its device is not in the inventory");
            return;
        };
        match client.preimage_matches(&preimage, &mutations).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::error!("{resolve_hint}: the device no longer matches the pre-image");
                return;
            }
            Err(error) => {
                tracing::error!("{resolve_hint}: the device could not be read ({error})");
                return;
            }
        }
        let Ok(_guard) = self.device_guard(&record.device).await else {
            return;
        };
        // So a stop waits for the receipt; a stopping server leaves the record
        // for the next start.
        let _token = self.options.device_work.token();
        if self.options.device_work.is_closed() {
            return;
        }
        let mut settled = record;
        settled.state = ChangeSetState::Failed;
        match self
            .coordinator
            .update_change_set_from(ChangeSetState::Applying, settled.clone())
            .await
        {
            Ok(()) => {
                tracing::warn!(
                    change_set_id = %settled.id,
                    "an interrupted apply left the device as planned from; recorded as failed"
                );
                self.record_result(
                    &settled.id,
                    &settled.device,
                    SERVER_PRINCIPAL,
                    "interrupted: the device still matches the plan's starting point",
                );
            }
            Err(error) => tracing::error!(
                change_set_id = %settled.id,
                message = error.message(),
                "an interrupted apply could not be recorded as failed"
            ),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
