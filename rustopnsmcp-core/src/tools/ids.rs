//! IDS rule updates: plan (GET only) and act.

use crate::client::{OpnsenseClient, validate_uuid};
use crate::endpoints;
use crate::error::OpnsenseError;
use mecmcp_redact::projection::FieldAllowlist;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

/// Fields of one ruleset row.
const RULESET_FIELDS: FieldAllowlist =
    FieldAllowlist::new(&["description", "filename", "enabled", "modified_local"]);

/// Arguments for `update_opnsense_ids_rules`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdsRulesArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// `true` starts the rule download. Omitted or `false` returns a plan and
    /// changes nothing.
    #[serde(default)]
    pub confirm: Option<bool>,
}

fn malformed(message: &str) -> OpnsenseError {
    OpnsenseError::Malformed(message.to_owned())
}

/// The rulesets, projected, and how many are enabled.
async fn read_rulesets(client: &OpnsenseClient) -> Result<(Vec<Value>, usize), OpnsenseError> {
    let raw = client.get(endpoints::IDS_RULESETS).await?;
    let rows = raw
        .get("rows")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("ruleset list has no rows"))?;
    if raw.get("total").and_then(Value::as_u64) != u64::try_from(rows.len()).ok() {
        return Err(malformed("ruleset list is not shown complete"));
    }
    let mut enabled = 0;
    for row in rows {
        match row.get("enabled").and_then(Value::as_str) {
            Some("1") => enabled += 1,
            Some("0") => {}
            _ => return Err(malformed("a ruleset has no enabled flag")),
        }
    }
    Ok((
        rows.iter().map(|row| RULESET_FIELDS.project(row)).collect(),
        enabled,
    ))
}

/// `update_opnsense_ids_rules` without `confirm`: whether IDS is on and each
/// ruleset. Sends only GET requests.
///
/// # Errors
/// Transport errors, or [`OpnsenseError::Malformed`] for settings or a ruleset
/// list that is not in the expected shape.
pub async fn plan_ids_rules_update(
    client: &OpnsenseClient,
    _args: &IdsRulesArgs,
) -> Result<Value, OpnsenseError> {
    let settings = client.get(endpoints::IDS_SETTINGS_GET).await?;
    let ids_enabled = match settings
        .pointer("/ids/general/enabled")
        .and_then(Value::as_str)
    {
        Some("1") => true,
        Some("0") => false,
        _ => return Err(malformed("IDS settings have no general.enabled flag")),
    };
    let (rulesets, enabled) = read_rulesets(client).await?;
    Ok(json!({
        "ids_enabled": ids_enabled,
        "rulesets": rulesets,
        "enabled_rulesets": enabled,
        "update_allowed": enabled > 0,
        "note": "The device reports no result for the download. After confirming, plan again \
                 later and compare modified_local.",
    }))
}

/// `update_opnsense_ids_rules` with `confirm: true`: start the rule download.
///
/// The POST is detached, so the call returns when the job starts, not when it
/// ends. It is sent once and never retried.
///
/// # Errors
/// [`OpnsenseError::WriteRefused`] when `confirm` is not `true` or no ruleset is
/// enabled (the job would do nothing and still answer `OK`);
/// [`OpnsenseError::DeviceText`] when the device does not answer with a job id; [`OpnsenseError::OutcomeUnknown`] when the answer
/// is lost.
pub async fn update_ids_rules(
    client: &OpnsenseClient,
    args: &IdsRulesArgs,
) -> Result<Value, OpnsenseError> {
    if args.confirm != Some(true) {
        return Err(OpnsenseError::WriteRefused(
            "confirm must be true to start the IDS rule update".to_owned(),
        ));
    }
    let (_, enabled) = read_rulesets(client).await?;
    if enabled == 0 {
        return Err(OpnsenseError::WriteRefused(
            "no IDS ruleset is enabled, so the update would download nothing".to_owned(),
        ));
    }
    let answer = client
        .post_once(endpoints::IDS_UPDATE_RULES, &json!({}), "IDS rule update")
        .await?;
    // A detached start answers the job's UUID; every failure answers a word.
    let job = answer.get("status").and_then(Value::as_str).map(str::trim);
    if !job.is_some_and(|job| validate_uuid(job).is_ok()) {
        return Err(OpnsenseError::with_device_text(
            "the device did not confirm that the rule update started; its answer follows, \
             plan again and compare modified_local before retrying",
            &answer.to_string(),
        ));
    }
    Ok(json!({
        "started": true,
        "note": "The download runs on the device and this call has returned. The device \
                 reports no result: plan again later and compare modified_local.",
    }))
}
