//! Governed writes for OPNsense aliases, filter and NAT rules, routes, VLANs,
//! virtual IPs and Dnsmasq hosts, mapped onto `mecmcp-changeset`'s change-set
//! lifecycle.
//!
//! OPNsense's controllers have no candidate configuration, no dry-run
//! validation separate from the write itself, and no checkpoint to roll back
//! to: the add, set and delete calls persist to `config.xml` immediately, and
//! `reconfigure`/`apply` is the only thing standing between that and the live
//! system. [`OpnsenseTransaction`] declares
//! this plainly via [`Atomicity`], so shared code that renders approval
//! prompts can say so rather than offering commit-confirmed semantics the
//! vendor cannot deliver — the same shape `rustunifimcp` and `rustpanosmcp`
//! already gate through.
//!
//! The kinds are the rows of [`ResourceKind::spec`]. A change set stages exactly one resource [`ResourceKind`] at a time —
//! [`validate::check_single_resource_kind`] refuses a mix — because
//! `reconfigure` and `apply` are separate device-side commits and this
//! server's apply lifecycle runs only one commit per batch.

pub mod apply;
pub mod diff;
pub mod fingerprint;
pub mod kinds;
pub mod plan;
pub mod preimage;
pub mod record;
pub mod rollback;
pub mod validate;

pub use apply::{ControllerOps, Outcome, Reconciled, State, apply_sequentially};
pub use diff::{Change, Diff, diff_against_preimage};
pub use fingerprint::{VOLATILE_FIELDS, config_fingerprint, fingerprint_collections};
pub use kinds::{KindSpec, NESTED_SUBKEYS, ProtocolCase};
pub use plan::prepare_plan;
pub use preimage::{Preimage, ResourceKind, StagedMutation, same_configuration};
pub use record::{
    StagedAction, actions_for, actions_of, fingerprint_of, mutations_of, preimage_of,
};
pub use rollback::rollback_to_preimage;
pub use validate::{
    FeedOrigins, canonicalize_mutations, check_single_resource_kind, check_writable_fields,
    flatten_for_write, validate_locally,
};

// The shared crate exports `Atomicity` and `DeviceTransaction::atomicity()`,
// so this crate re-exports the shared type rather than defining an
// incompatible twin. A local copy would not be accepted by shared approval
// renderers.
pub use mecmcp_changeset::Atomicity;

/// OPNsense alias-controller transaction.
///
/// Not a [`mecmcp_changeset::DeviceTransaction`] implementation: that trait's
/// contract (fingerprint the candidate, stage all-or-nothing, diff/validate
/// against a candidate, commit atomically) is written for vendors with a
/// discardable candidate database. OPNsense's alias API has none — writes
/// persist immediately and only `reconfigure` loads them — so this server
/// follows the same pattern `rustunifimcp` uses for its own live-write API:
/// [`ControllerOps`] plus [`apply_sequentially`] drive the lifecycle, and the
/// coordinator's storage, transition policy, and preview-bound approval are
/// used directly rather than through the trait.
pub struct OpnsenseTransaction;

impl OpnsenseTransaction {
    /// What OPNsense's alias controller can guarantee about applying a
    /// change set.
    ///
    /// None of the three. This method exists so a future refactor cannot
    /// quietly make the server claim otherwise.
    #[must_use]
    pub const fn atomicity() -> Atomicity {
        Atomicity::live_writes()
    }
}

#[cfg(test)]
mod tests {
    use super::OpnsenseTransaction;

    /// OPNsense's alias controller promises none of the three. This test
    /// exists so that a future refactor cannot quietly make the server claim
    /// otherwise.
    #[test]
    fn opnsense_declares_no_atomicity_guarantees() {
        let atomicity = OpnsenseTransaction::atomicity();
        assert!(!atomicity.atomic_apply);
        assert!(!atomicity.dry_run_validation);
        assert!(!atomicity.guaranteed_rollback);
    }
}
