//! Change-set lifecycle tools for OPNsense aliases, filter and NAT rules,
//! routes, VLANs, virtual IPs and Dnsmasq hosts.
//!
//! OPNsense's controllers have no candidate configuration,
//! no dry-run validation, and no checkpoint to roll back to. The tools below
//! implement the change-control lifecycle (plan, digest, human approve,
//! apply with drift check) over that immediate-write REST API as a
//! best-effort approximation, and say plainly what cannot be guaranteed.
//! Each change set carries actions against exactly one resource kind; see
//! [`crate::changeset::ResourceKind`].

use crate::changeset::{ResourceKind, StagedMutation};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Arguments for `get_opnsense_config_fingerprint`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FingerprintArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
}

/// Arguments for `create_opnsense_change_set`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateChangeSetArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// The fingerprint from `get_opnsense_config_fingerprint` that this plan
    /// was written against. Refused if the configuration has changed since.
    pub expected_fingerprint: String,
    /// The actions, all against the same resource kind.
    pub actions: Vec<MutationSpec>,
}

/// One action, addressed to one governed resource.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum MutationSpec {
    /// Create a new resource.
    Create {
        /// Which resource controller this action targets.
        resource: ResourceKind,
        /// The resource body, flat, naming only writable fields. A create
        /// must name its kind's required fields (an alias: `name`, `type`; a
        /// rule: `action`, `interface`; a route: `network`, `gateway`) and
        /// should carry a label no other row of the kind has (`name` for an
        /// alias, `description` or `descr` otherwise). A port forward's
        /// `source` and `destination` are objects with `network`, `port` and
        /// `not` only.
        body: serde_json::Value,
    },
    /// Update an existing resource.
    Update {
        /// Which resource controller this action targets.
        resource: ResourceKind,
        /// The resource UUID.
        uuid: String,
        /// The fields to change. For every kind except alias and rule the
        /// server sends the whole object: the fields named here over the
        /// resource's current ones.
        body: serde_json::Value,
    },
    /// Delete an existing resource.
    Delete {
        /// Which resource controller this action targets.
        resource: ResourceKind,
        /// The resource UUID.
        uuid: String,
    },
}

impl MutationSpec {
    /// The staged mutation this action describes.
    #[must_use]
    pub fn into_mutation(self) -> StagedMutation {
        match self {
            Self::Create { resource, body } => StagedMutation::create(resource, body),
            Self::Update {
                resource,
                uuid,
                body,
            } => StagedMutation::update(resource, uuid, body),
            Self::Delete { resource, uuid } => StagedMutation::delete(resource, uuid),
        }
    }
}

/// Arguments for `approve_opnsense_change_set`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveChangeSetArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// The change set ID to approve.
    pub change_set_id: String,
    /// The plan digest the approver read, as create or status reports it.
    /// Required: the approval is refused if the plan's digest is different.
    pub expected_digest: String,
}

/// Arguments for `apply_opnsense_change_set`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyChangeSetArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// The change set ID to apply.
    pub change_set_id: String,
    /// The plan digest that was approved. Required.
    pub expected_digest: String,
    /// The configuration fingerprint the plan was built against. Required;
    /// apply re-reads the live one and refuses on any difference.
    pub expected_fingerprint: String,
    /// Commit-confirmed window, in minutes. Refused for every resource kind
    /// in this build: OPNsense offers commit-confirmed only for filter
    /// rules, through savepoints this build does not use yet.
    #[serde(default)]
    pub confirm_timeout_mins: Option<u32>,
}

/// Arguments for `confirm_opnsense_change_set`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmChangeSetArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// The operation id a commit-confirmed apply returned.
    pub operation_id: String,
}

/// Arguments for `cancel_opnsense_change_set`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelChangeSetArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// The change set ID to cancel.
    pub change_set_id: String,
}

/// Arguments for `get_opnsense_change_set_status`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeSetStatusArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// The change set ID to report.
    pub change_set_id: String,
}

/// Arguments for `list_opnsense_change_sets`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListChangeSetsArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// Page size, 1 to 200. Defaults to 50.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Rows to skip. Defaults to 0.
    #[serde(default)]
    pub offset: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_takes_exactly_device_fingerprint_and_actions() {
        let valid = serde_json::json!({
            "device": "fw-1",
            "expected_fingerprint": "sha256:00",
            "actions": [{ "operation": "delete", "resource": "alias",
                          "uuid": "33333333-3333-3333-3333-333333333333" }],
        });
        assert!(serde_json::from_value::<CreateChangeSetArgs>(valid).is_ok());

        let with_description = serde_json::json!({
            "device": "fw-1", "expected_fingerprint": "sha256:00", "actions": [],
            "description": "old parameter",
        });
        assert!(serde_json::from_value::<CreateChangeSetArgs>(with_description).is_err());
    }

    #[test]
    fn an_unknown_field_inside_an_action_is_refused() {
        let smuggled = serde_json::json!({
            "device": "fw-1", "expected_fingerprint": "sha256:00",
            "actions": [{ "operation": "delete", "resource": "alias",
                          "uuid": "33333333-3333-3333-3333-333333333333",
                          "force": true }],
        });
        assert!(serde_json::from_value::<CreateChangeSetArgs>(smuggled).is_err());
    }

    #[test]
    fn approve_requires_expected_digest() {
        let without = serde_json::json!({
            "device": "fw-1",
            "change_set_id": "0000000000000000000000000000000000000000000000000000000000000000",
        });
        assert!(serde_json::from_value::<ApproveChangeSetArgs>(without).is_err());
    }

    #[test]
    fn apply_requires_expected_digest_and_fingerprint() {
        let valid = serde_json::json!({
            "device": "fw-1",
            "change_set_id": "cs-1",
            "expected_digest": "sha256:00",
            "expected_fingerprint": "sha256:11",
        });
        assert!(serde_json::from_value::<ApplyChangeSetArgs>(valid).is_ok());

        let without_digest = serde_json::json!({
            "device": "fw-1",
            "change_set_id": "cs-1",
            "expected_fingerprint": "sha256:11",
        });
        assert!(serde_json::from_value::<ApplyChangeSetArgs>(without_digest).is_err());

        let without_fingerprint = serde_json::json!({
            "device": "fw-1",
            "change_set_id": "cs-1",
            "expected_digest": "sha256:00",
        });
        assert!(serde_json::from_value::<ApplyChangeSetArgs>(without_fingerprint).is_err());
    }

    #[test]
    fn apply_confirm_timeout_mins_defaults_to_none() {
        let without = serde_json::json!({
            "device": "fw-1",
            "change_set_id": "cs-1",
            "expected_digest": "sha256:00",
            "expected_fingerprint": "sha256:11",
        });
        let args: ApplyChangeSetArgs = serde_json::from_value(without).expect("valid");
        assert_eq!(args.confirm_timeout_mins, None);
    }

    #[test]
    fn list_change_sets_limit_and_offset_default_to_none() {
        let without = serde_json::json!({ "device": "fw-1" });
        let args: ListChangeSetsArgs = serde_json::from_value(without).expect("valid");
        assert_eq!(args.limit, None);
        assert_eq!(args.offset, None);
    }

    #[test]
    fn an_unknown_field_is_refused_on_each_lifecycle_args_type() {
        let base = serde_json::json!({
            "device": "fw-1", "change_set_id": "cs-1", "operation_id": "op-1", "extra": true,
        });
        assert!(serde_json::from_value::<ConfirmChangeSetArgs>(base.clone()).is_err());
        assert!(serde_json::from_value::<CancelChangeSetArgs>(base.clone()).is_err());
        assert!(serde_json::from_value::<ChangeSetStatusArgs>(base).is_err());
    }
}
