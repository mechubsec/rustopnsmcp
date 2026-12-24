//! Firmware actions: plan (GET only) and act.
//!
//! The act re-reads the job lock and the update status immediately before its
//! one POST, so a confirm cannot run against a device that has moved on. It
//! starts the job and returns; an update outlives a request, so progress is
//! read by planning again.

use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::{OpnsenseError, sanitize_detail};
use crate::model::require_object;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

/// Most lines of the last job log a plan returns.
const MAX_LOG_LINES: usize = 40;

/// Longest log line returned, in bytes.
const MAX_LOG_LINE_BYTES: usize = 300;

/// What a firmware action does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareAction {
    /// Start a check for updates. Changes nothing installed.
    Check,
    /// Install the minor update the last check offered.
    Update,
    /// Install the major upgrade the last check offered.
    Upgrade,
    /// Reboot the device now.
    Reboot,
}

/// Arguments for `upgrade_opnsense_firmware`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirmwareArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// `check`, `update`, `upgrade` or `reboot`.
    pub action: FirmwareAction,
    /// `true` runs the action. Omitted or `false` returns a plan and changes
    /// nothing.
    #[serde(default)]
    pub confirm: Option<bool>,
    /// The version the plan offered for `update` or `upgrade`. Required for
    /// those two, and refused for `check` and `reboot`.
    #[serde(default)]
    pub expected_target: Option<String>,
}

impl FirmwareAction {
    fn name(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Update => "update",
            Self::Upgrade => "upgrade",
            Self::Reboot => "reboot",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Check => endpoints::FIRMWARE_CHECK,
            Self::Update => endpoints::FIRMWARE_UPDATE,
            Self::Upgrade => endpoints::FIRMWARE_UPGRADE,
            Self::Reboot => endpoints::FIRMWARE_REBOOT,
        }
    }

    /// What the result says about a reboot.
    fn reboot_note(self) -> &'static str {
        match self {
            Self::Check => "A check does not reboot the device.",
            Self::Update => {
                "The job restarts the web interface, and reboots the device by itself when it \
                 installs a base or kernel update, or when the always-reboot setting is on and \
                 packages changed. The job log ends with ***REBOOT*** or ***DONE***."
            }
            Self::Upgrade => {
                "The job reboots the device by itself when it succeeds, a few seconds after the \
                 job log shows ***REBOOT***. It does not reboot after a failure."
            }
            Self::Reboot => "The device reboots now and is unreachable until it is back.",
        }
    }
}

fn refuse(message: impl Into<String>) -> OpnsenseError {
    OpnsenseError::WriteRefused(message.into())
}

fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

fn count(status: &Value, key: &str) -> usize {
    status
        .get(key)
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

/// The job lock and the update status, read now.
async fn read_state(client: &OpnsenseClient) -> Result<(String, Value), OpnsenseError> {
    let running = client.get(endpoints::FIRMWARE_RUNNING).await?;
    let job_state = text(&running, "/status")
        .ok_or_else(|| OpnsenseError::Malformed("firmware running has no status".to_owned()))?
        .to_owned();
    let status = client.get(endpoints::FIRMWARE_STATUS).await?;
    require_object(&status)?;
    Ok((job_state, status))
}

/// The version `status` offers for `action`, or why it offers none.
///
/// A minor update is offered only while `status` is `update`; its target is the
/// new version of the core package (`product.product_id`) in `upgrade_packages`
/// or `downgrade_packages`,
/// or the installed version when the update changes only other packages. A
/// major upgrade is offered only while `status` is `upgrade`; its target is
/// `upgrade_major_version`. `check` and `reboot` have no target.
fn offered_target(
    action: FirmwareAction,
    job_state: &str,
    status: &Value,
) -> Result<Option<String>, OpnsenseError> {
    if job_state != "ready" {
        return Err(OpnsenseError::with_device_text(
            "a firmware job holds the lock; its state follows, plan again when it is ready",
            job_state,
        ));
    }
    let offered = text(status, "/status").unwrap_or_default();
    let wanted = match action {
        FirmwareAction::Check | FirmwareAction::Reboot => return Ok(None),
        FirmwareAction::Update => "update",
        FirmwareAction::Upgrade => "upgrade",
    };
    if offered != wanted {
        return Err(OpnsenseError::with_device_text(
            format!(
                "the last check does not offer a {wanted}; the status follows, run action \
                 check and plan again"
            ),
            offered,
        ));
    }
    let target = match action {
        FirmwareAction::Upgrade => text(status, "/upgrade_major_version"),
        _ => {
            let core = text(status, "/product/product_id");
            // A repository can offer an older core: that is a downgrade.
            let new_core = ["upgrade_packages", "downgrade_packages"]
                .iter()
                .filter_map(|key| status.get(*key).and_then(Value::as_array))
                .flatten()
                .find(|package| core.is_some() && text(package, "/name") == core)
                .and_then(|package| text(package, "/new_version"));
            new_core.or_else(|| text(status, "/product/product_version"))
        }
    };
    match target.map(str::trim).filter(|version| !version.is_empty()) {
        Some(version) => Ok(Some(sanitize_detail(version))),
        None => Err(refuse(format!(
            "the status names no target for the {wanted}"
        ))),
    }
}

/// The last `MAX_LOG_LINES` lines of a job log, redacted and bounded.
fn log_tail(log: &str) -> Vec<String> {
    let redacted = mecmcp_redact::redact_text(log);
    let lines: Vec<&str> = redacted.lines().collect();
    lines[lines.len().saturating_sub(MAX_LOG_LINES)..]
        .iter()
        .map(|line| {
            let clean: String = line.chars().filter(|c| !c.is_control()).collect();
            let mut end = clean.len().min(MAX_LOG_LINE_BYTES);
            while !clean.is_char_boundary(end) {
                end -= 1;
            }
            clean[..end].to_owned()
        })
        .collect()
}

/// `upgrade_opnsense_firmware` without `confirm`: what the device offers and
/// whether the action would be allowed now. Sends only GET requests.
///
/// # Errors
/// Transport errors, or [`OpnsenseError::Malformed`] for a status that has no
/// `status` field or a job lock answer that is not text.
pub async fn plan_firmware_action(
    client: &OpnsenseClient,
    args: &FirmwareArgs,
) -> Result<Value, OpnsenseError> {
    let (job_state, status) = read_state(client).await?;
    let update_status = text(&status, "/status")
        .ok_or_else(|| OpnsenseError::Malformed("firmware status has no status".to_owned()))?;
    let job = client.get(endpoints::FIRMWARE_UPGRADE_STATUS).await?;
    require_object(&job)?;

    let decision = offered_target(args.action, &job_state, &status);
    let (allowed, expected_target, refusal) = match &decision {
        Ok(target) => (true, target.clone(), None),
        Err(error) => (false, None, Some(error.to_string())),
    };
    // Report each offer on its own, whatever action was asked about.
    let offer = |action| {
        offered_target(action, "ready", &status)
            .ok()
            .flatten()
            .map_or(Value::Null, Value::String)
    };
    Ok(json!({
        "action": args.action.name(),
        "action_allowed": allowed,
        "refusal": refusal,
        "expected_target": expected_target,
        "installed_version": text(&status, "/product/product_version"),
        "update_status": update_status,
        "update_status_message": text(&status, "/status_msg").map(sanitize_detail),
        "last_check": text(&status, "/last_check").map(sanitize_detail),
        "target_update": offer(FirmwareAction::Update),
        "target_upgrade": offer(FirmwareAction::Upgrade),
        "needs_reboot": text(&status, "/status_reboot") == Some("1"),
        "package_counts": {
            "new": count(&status, "new_packages"),
            "reinstall": count(&status, "reinstall_packages"),
            "upgrade": count(&status, "upgrade_packages"),
            "downgrade": count(&status, "downgrade_packages"),
            "remove": count(&status, "remove_packages"),
            "sets": count(&status, "upgrade_sets"),
        },
        "job_state": job_state,
        "last_job_status": text(&job, "/status"),
        "last_job_log_tail": log_tail(text(&job, "/log").unwrap_or_default()),
        "reboot_behaviour": args.action.reboot_note(),
    }))
}

/// `upgrade_opnsense_firmware` with `confirm: true`: start the action.
///
/// Every refusal happens before the one POST. A lost answer is an
/// [`OpnsenseError::OutcomeUnknown`]; the POST is never retried.
///
/// # Errors
/// [`OpnsenseError::WriteRefused`] when `confirm` is not `true` or the target
/// argument does not fit the action; [`OpnsenseError::DeviceText`] (our message,
/// the device's text apart) when the device is busy, the last check does not
/// offer this action, `expected_target` is not the offered target, or the
/// device does not answer `status: ok` with a job id;
/// [`OpnsenseError::OutcomeUnknown`] when the answer to the POST is lost.
pub async fn run_firmware_action(
    client: &OpnsenseClient,
    args: &FirmwareArgs,
) -> Result<Value, OpnsenseError> {
    if args.confirm != Some(true) {
        return Err(refuse("confirm must be true to run a firmware action"));
    }
    let needs_target = matches!(
        args.action,
        FirmwareAction::Update | FirmwareAction::Upgrade
    );
    match (&args.expected_target, needs_target) {
        (None, true) => {
            return Err(refuse(format!(
                "{} needs expected_target, the version the plan offered",
                args.action.name()
            )));
        }
        (Some(_), false) => {
            return Err(refuse(format!(
                "{} takes no expected_target",
                args.action.name()
            )));
        }
        _ => {}
    }
    let (job_state, status) = read_state(client).await?;
    let target = offered_target(args.action, &job_state, &status)?;
    if target != args.expected_target {
        return Err(OpnsenseError::with_device_text(
            "expected_target is not what the device offers now; the offer follows, plan again",
            target.as_deref().unwrap_or("none"),
        ));
    }

    let what = format!("firmware {}", args.action.name());
    let answer = client
        .post_once(args.action.path(), &json!({}), &what)
        .await?;
    let job_id = text(&answer, "/msg_uuid")
        .map(str::trim)
        .unwrap_or_default();
    if text(&answer, "/status") != Some("ok") || job_id.is_empty() {
        return Err(OpnsenseError::with_device_text(
            format!(
                "the device did not confirm that {what} started; its answer follows, plan \
                 again to read its state before retrying"
            ),
            &answer.to_string(),
        ));
    }
    Ok(json!({
        "action": args.action.name(),
        "started": true,
        "target": target,
        "reboot_behaviour": args.action.reboot_note(),
        "next": "The job runs on the device and this call has returned. Plan again to read \
                 its job state and log.",
    }))
}
