//! Planning: the checks that need the device, run once before a change set is
//! persisted for approval.

use super::fingerprint::whole_collection;
use super::preimage::{Preimage, ResourceKind, StagedMutation};
use super::validate::{canonicalize_mutations, flatten_for_write, validate_locally};
use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::OpnsenseError;
use serde_json::Value;

/// Capture the pre-image and finish the plan.
///
/// The caller has already run [`super::check_single_resource_kind`],
/// [`canonicalize_mutations`] and [`super::check_writable_fields`]. This
/// then, in order:
///
/// 1. refuses two actions on one resource and outbound NAT changes unless the device lists manual rules, then
///    captures the pre-image of every updated and deleted resource;
/// 2. completes each update of a kind other than alias and rule with the
///    resource's current fields, because those controllers read fields the
///    caller did not post (a partial VLAN update can rename the device, a
///    partial VIP update blank the address), so what the approver sees and
///    the digest binds is exactly what is sent;
/// 3. refuses any create, update or delete whose resulting or current virtual
///    IP `mode` is `carp`, which needs a password this server never holds;
/// 4. refuses a create whose label already names a row of its kind, or that
///    repeats a label inside the change set, because rollback could otherwise
///    delete an older object that a lost create answer made look like ours;
/// 5. canonicalizes the completed bodies again and checks the pre-image
///    covers every mutation.
///
/// # Errors
///
/// Returns [`OpnsenseError::WriteRefused`] for hidden outbound NAT rules, a
/// carp VIP or a duplicate label, the fetch error of any read, and [`OpnsenseError::Malformed`] for a
/// mutation the pre-image does not cover.
pub async fn prepare_plan(
    client: &OpnsenseClient,
    mut mutations: Vec<StagedMutation>,
) -> Result<(Vec<StagedMutation>, Preimage), OpnsenseError> {
    refuse_repeated_targets(&mutations)?;
    refuse_hidden_outbound_nat(client, &mutations).await?;
    let preimage = Preimage::capture(client, &mutations).await?;
    complete_updates(&preimage, &mut mutations);
    refuse_carp(&preimage, &mutations)?;
    refuse_duplicate_labels(client, &mutations).await?;
    canonicalize_mutations(&mut mutations);
    validate_locally(&preimage, &mutations)?;
    Ok((mutations, preimage))
}

/// Refuse two actions on one resource: each is planned from the same
/// pre-image, so the second would undo the first.
fn refuse_repeated_targets(mutations: &[StagedMutation]) -> Result<(), OpnsenseError> {
    let mut targets = std::collections::BTreeSet::new();
    for mutation in mutations {
        let Some(uuid) = mutation.resource_uuid() else {
            continue;
        };
        if !targets.insert(uuid.to_ascii_lowercase()) {
            return Err(OpnsenseError::WriteRefused(format!(
                "{uuid} is the target of more than one action; combine them into one"
            )));
        }
    }
    Ok(())
}

/// Refuse outbound NAT changes while the device hides manual rules.
///
/// In `automatic` and `disabled` mode the listing leaves out manual rules, so
/// the fingerprint and the duplicate-label check could not see them.
async fn refuse_hidden_outbound_nat(
    client: &OpnsenseClient,
    mutations: &[StagedMutation],
) -> Result<(), OpnsenseError> {
    if !mutations
        .iter()
        .any(|mutation| mutation.kind() == ResourceKind::OutboundNat)
    {
        return Ok(());
    }
    let settings = client.get(endpoints::SOURCE_NAT_SETTINGS).await?;
    let lists_manual_rules = ["hybrid", "advanced"].iter().any(|mode| {
        let selected = &settings["filter"]["general"]["snat_mode"][mode]["selected"];
        selected == 1 || selected == "1" || selected == true
    });
    if lists_manual_rules {
        return Ok(());
    }
    Err(OpnsenseError::WriteRefused(
        "outbound NAT is not in hybrid or manual mode, so the device does not list manual \
         rules and a change to them could not be checked for drift; change the mode in \
         OPNsense first"
            .to_owned(),
    ))
}

/// Merge each staged update over the flattened pre-image (D3).
fn complete_updates(preimage: &Preimage, mutations: &mut [StagedMutation]) {
    for mutation in mutations {
        let StagedMutation::Update { kind, uuid, body } = mutation else {
            continue;
        };
        if matches!(kind, ResourceKind::Alias | ResourceKind::Rule) {
            continue;
        }
        let Some(prior) = preimage.get(uuid) else {
            continue;
        };
        let mut completed = flatten_for_write(*kind, &prior);
        merge_over(&mut completed, body);
        *body = completed;
    }
}

/// Deep-merge `staged` over `base`: objects merge key by key, anything else
/// is replaced.
fn merge_over(base: &mut Value, staged: &Value) {
    let (Some(base_object), Some(staged_object)) = (base.as_object_mut(), staged.as_object())
    else {
        *base = staged.clone();
        return;
    };
    for (key, value) in staged_object {
        match base_object.get_mut(key) {
            Some(existing) => merge_over(existing, value),
            None => {
                base_object.insert(key.clone(), value.clone());
            }
        }
    }
}

/// Refuse a CARP virtual IP in any role (D4).
fn refuse_carp(preimage: &Preimage, mutations: &[StagedMutation]) -> Result<(), OpnsenseError> {
    let is_carp = |body: &Value| {
        body.get("mode")
            .and_then(Value::as_str)
            .is_some_and(|mode| mode.eq_ignore_ascii_case("carp"))
    };
    for mutation in mutations {
        if mutation.kind() != ResourceKind::Vip {
            continue;
        }
        let staged_carp = match mutation {
            StagedMutation::Create { body, .. } | StagedMutation::Update { body, .. } => {
                is_carp(body)
            }
            StagedMutation::Delete { .. } => false,
        };
        let current_carp = mutation
            .resource_uuid()
            .and_then(|uuid| preimage.get(uuid))
            .is_some_and(|prior| is_carp(&flatten_for_write(ResourceKind::Vip, &prior)));
        if staged_carp || current_carp {
            return Err(OpnsenseError::WriteRefused(format!(
                "{} touches a CARP virtual IP; CARP needs a password this server never holds, \
                 so only IP alias and proxy ARP virtual IPs can be changed",
                mutation.preview()
            )));
        }
    }
    Ok(())
}

/// Refuse a create whose label is already taken or repeated (D5).
async fn refuse_duplicate_labels(
    client: &OpnsenseClient,
    mutations: &[StagedMutation],
) -> Result<(), OpnsenseError> {
    // A label an update assigns is as taken as an existing one: a lost create
    // answer would otherwise be matched to the renamed resource.
    let mut staged_labels: Vec<(ResourceKind, &str)> = mutations
        .iter()
        .filter_map(|mutation| match mutation {
            StagedMutation::Update { kind, body, .. } => {
                kind.spec().label_of(body).map(|label| (*kind, label))
            }
            _ => None,
        })
        .collect();
    let mut existing: Option<(ResourceKind, Vec<Value>)> = None;
    for mutation in mutations {
        let StagedMutation::Create { kind, body } = mutation else {
            continue;
        };
        let spec = kind.spec();
        let Some(label) = spec.label_of(body) else {
            continue;
        };
        let refuse = |why: &str| {
            Err(OpnsenseError::WriteRefused(format!(
                "{} refused: {why}",
                mutation.preview()
            )))
        };
        if staged_labels.contains(&(*kind, label)) {
            return refuse("another action in this change set has the same label");
        }
        staged_labels.push((*kind, label));
        // One listing per kind: a change set stages a single kind.
        if existing.as_ref().is_none_or(|(listed, _)| listed != kind) {
            existing = Some((*kind, whole_collection(client, spec.search).await?));
        }
        let rows = existing
            .as_ref()
            .map_or(&[][..], |(_, rows)| rows.as_slice());
        if !spec.uuids_labelled(rows, label).is_empty() {
            return refuse(&format!(
                "a {} with this label already exists; a lost answer could not be told from \
                 it, and rollback could delete it",
                kind.noun()
            ));
        }
    }
    Ok(())
}
