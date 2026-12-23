//! Best-effort rollback to pre-image state.
//!
//! OPNsense's alias controller has no checkpoint to roll back to, so rollback
//! replays the pre-image as a sequence of `addItem`/`setItem`/`delItem`
//! calls. The rollback itself can fail partway through, and nothing here
//! runs `reconfigure` — a partial apply that got this far never reached the
//! live tables, so there is nothing loaded to unload.

use super::apply::ControllerOps;
use super::preimage::{Preimage, StagedMutation};
use std::collections::BTreeSet;

/// Attempt to roll back to the pre-image state.
///
/// # Errors
///
/// Returns a `Vec` of failure descriptions if any rollback operations fail.
/// An empty `Vec` indicates success; a non-empty one indicates partial
/// rollback.
pub async fn rollback_to_preimage<C>(
    controller: &C,
    preimage: &Preimage,
    succeeded: &[StagedMutation],
    created_uuids: &std::collections::HashMap<usize, String>,
) -> Result<(), Vec<String>>
where
    C: ControllerOps,
{
    let mut already_rolled_back = BTreeSet::new();
    rollback_remaining(
        controller,
        preimage,
        succeeded,
        created_uuids,
        &mut already_rolled_back,
    )
    .await
}

/// [`rollback_to_preimage`] that can be called again after a partial run.
///
/// Mutations whose index is in `rolled_back` are skipped, and every mutation
/// this call undoes is added to it. A caller that retries with the same set
/// never deletes a created object twice or re-creates a deleted one twice.
///
/// # Errors
///
/// As [`rollback_to_preimage`]; the indices that did succeed are still in
/// `rolled_back`.
pub async fn rollback_remaining<C>(
    controller: &C,
    preimage: &Preimage,
    succeeded: &[StagedMutation],
    created_uuids: &std::collections::HashMap<usize, String>,
    rolled_back: &mut BTreeSet<usize>,
) -> Result<(), Vec<String>>
where
    C: ControllerOps,
{
    let mut failures = Vec::new();

    // Roll back in reverse order — last mutation first.
    for (forward_index, mutation) in succeeded.iter().enumerate().rev() {
        if rolled_back.contains(&forward_index) {
            continue;
        }
        let prior_value = match mutation {
            StagedMutation::Create { .. } => None,
            StagedMutation::Update { uuid, .. } | StagedMutation::Delete { uuid, .. } => {
                preimage.get(uuid)
            }
        };

        let created_uuid = created_uuids.get(&forward_index).map(String::as_str);

        match controller
            .rollback_mutation(mutation, prior_value.as_ref(), created_uuid)
            .await
        {
            Ok(()) => {
                rolled_back.insert(forward_index);
            }
            Err(e) => failures.push(format!(
                "rollback failed for {} (mutation {forward_index}): {e}",
                mutation.preview(),
            )),
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}
