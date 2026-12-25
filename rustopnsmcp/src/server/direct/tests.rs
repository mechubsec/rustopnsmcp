//! The direct-commit tools and the device lease, against the stateful mock
//! device over TLS (see `confirm/tests.rs`).
#![allow(clippy::unwrap_used)]

use super::*;
use crate::server::confirm::tests::{DEVICE, DeviceState, OWNER, Rig, rename};
use mecmcp_device::DeviceLock as _;
use rustopnsmcp_core::endpoints;
use rustopnsmcp_core::write_limit::WriteLimit;
use serde_json::{Value, json};
use std::time::Duration;

const OLDER: &str = "config-1700000000.1.xml";
const NEWEST: &str = "config-1700000100.2.xml";

/// The mock device's API key is `test-key`.
const BACKUP_BODY: &str = "<opnsense><user><name>root</name><uid>0</uid>\
    <apikeys>test-key|hash</apikeys></user></opnsense>";

pub(crate) fn serve_firmware(device: &DeviceState) {
    device.can(endpoints::FIRMWARE_RUNNING, json!({"status": "ready"}));
    device.can(
        endpoints::FIRMWARE_STATUS,
        json!({"status": "update", "status_msg": "1 update", "product":
            {"product_id": "opnsense", "product_version": "26.7.5_1"},
            "upgrade_packages": [{"name": "curl", "new_version": "8.1"}]}),
    );
    device.can(
        endpoints::FIRMWARE_UPGRADE_STATUS,
        json!({"status": "done", "log": "ok"}),
    );
    device.can(
        endpoints::FIRMWARE_UPDATE,
        json!({"status": "ok", "msg_uuid": "job-1"}),
    );
}

fn serve_backups(device: &DeviceState) {
    device.can(
        endpoints::CONFIG_BACKUPS,
        json!({"items": [{"id": NEWEST}, {"id": OLDER}]}),
    );
    device.can(
        &endpoints::config_backup_download(OLDER),
        json!(BACKUP_BODY),
    );
    device.can(
        &endpoints::config_backup_download(NEWEST),
        // The mock lists the same newest backup after a revert, so reading
        // it back must equal the restored one.
        json!(BACKUP_BODY),
    );
    device.can(
        &endpoints::config_backup_diff(NEWEST, OLDER),
        json!({"items": ["-new", "+old"]}),
    );
    device.can(
        &endpoints::config_backup_revert(OLDER),
        json!({"status": "reverted"}),
    );
}

fn serve_ids(device: &DeviceState) {
    device.can(
        endpoints::IDS_SETTINGS_GET,
        json!({"ids": {"general": {"enabled": "1"}}}),
    );
    device.can(
        endpoints::IDS_RULESETS,
        json!({"total": 1, "rows": [{"filename": "a.rules", "enabled": "1",
            "modified_local": "2026/12/01 4:05"}]}),
    );
    device.can(
        endpoints::IDS_UPDATE_RULES,
        json!({"status": "00000000-0000-4000-8000-000000000001"}),
    );
}

fn serve_all(device: &DeviceState) {
    serve_firmware(device);
    serve_backups(device);
    serve_ids(device);
}

fn posts(device: &DeviceState) -> Vec<String> {
    device
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(method, _)| method == "POST")
        .map(|(_, path)| path.clone())
        .collect()
}

fn update_args(target: &str) -> Value {
    json!({"device": DEVICE, "action": "update", "confirm": true, "expected_target": target})
}

fn revert_args(expected_newest: &str) -> Value {
    json!({"device": DEVICE, "backup": OLDER, "confirm": true,
        "expected_newest_backup": expected_newest})
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_flag_every_confirmed_tool_is_refused_before_the_device() {
    let rig = Rig::new(true).await;
    serve_all(&rig.device);
    let calls = [
        ("upgrade_opnsense_firmware", update_args("26.7.5_1")),
        ("revert_opnsense_config_backup", revert_args(NEWEST)),
        (
            "update_opnsense_ids_rules",
            json!({"device": DEVICE, "confirm": true}),
        ),
    ];
    for (tool, arguments) in calls {
        let (is_error, _, text) = rig.call(tool, arguments).await;
        assert!(
            is_error && text.contains("--allow-direct-commit"),
            "{tool}: {text}"
        );
    }
    assert!(rig.device.seen.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plan_needs_no_flag_and_sends_no_post() {
    let rig = Rig::new(true).await;
    serve_all(&rig.device);
    let plans = [
        (
            "upgrade_opnsense_firmware",
            json!({"device": DEVICE, "action": "update"}),
            "expected_target",
        ),
        (
            "revert_opnsense_config_backup",
            json!({"device": DEVICE, "backup": OLDER}),
            "newest_backup",
        ),
        (
            "update_opnsense_ids_rules",
            json!({"device": DEVICE, "confirm": false}),
            "rulesets",
        ),
    ];
    for (tool, arguments, field) in plans {
        let (is_error, body, text) = rig.call(tool, arguments).await;
        assert!(!is_error && !body[field].is_null(), "{tool}: {text}");
    }
    assert!(posts(&rig.device).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_expected_target_is_refused_and_the_offered_one_runs() {
    let rig = Rig::new_with(true, true).await;
    serve_firmware(&rig.device);
    let (is_error, _, text) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.4"))
        .await;
    assert!(is_error && text.contains("plan again"), "{text}");
    assert!(posts(&rig.device).is_empty());

    let (is_error, body, text) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.5_1"))
        .await;
    assert!(!is_error && body["started"] == true, "{text}");
    assert_eq!(posts(&rig.device), [endpoints::FIRMWARE_UPDATE]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_expected_newest_backup_is_refused_and_the_current_one_reverts() {
    let rig = Rig::new_with(true, true).await;
    serve_backups(&rig.device);
    let (is_error, _, text) = rig
        .call("revert_opnsense_config_backup", revert_args(OLDER))
        .await;
    assert!(is_error && text.contains("plan again"), "{text}");
    assert!(posts(&rig.device).is_empty());

    let (is_error, body, text) = rig
        .call("revert_opnsense_config_backup", revert_args(NEWEST))
        .await;
    assert!(!is_error && body["status"] == "reverted", "{text}");
    assert_eq!(posts(&rig.device), [endpoints::config_backup_revert(OLDER)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_direct_commit_is_refused_while_a_window_is_open_but_the_ids_update_is_not() {
    let rig = Rig::new_with(true, true).await;
    let uuid = rig
        .device
        .add_rule(json!({"description": "original", "action": "pass"}));
    serve_all(&rig.device);
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    let (is_error, _, text) = rig.apply(&planned, Some(5)).await;
    assert!(!is_error, "{text}");

    for (tool, arguments) in [
        ("upgrade_opnsense_firmware", update_args("26.7.5_1")),
        ("revert_opnsense_config_backup", revert_args(NEWEST)),
    ] {
        let (is_error, _, text) = rig.call(tool, arguments).await;
        assert!(
            is_error && text.contains("confirm window open"),
            "{tool}: {text}"
        );
    }
    assert!(
        !posts(&rig.device)
            .iter()
            .any(|path| path.contains("/firmware/") || path.contains("revertBackup")),
        "{:?}",
        posts(&rig.device)
    );

    let (is_error, _, text) = rig
        .call(
            "update_opnsense_ids_rules",
            json!({"device": DEVICE, "confirm": true}),
        )
        .await;
    assert!(!is_error, "{text}");

    // Settled, the window no longer stands in the way.
    rig.server
        .confirm_window(DEVICE, &planned.id, OWNER)
        .await
        .unwrap();
    let (is_error, _, text) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.5_1"))
        .await;
    assert!(!is_error, "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_apply_cannot_start_while_a_direct_commit_runs() {
    let rig = Rig::new_with(true, true).await;
    let uuid = rig
        .device
        .add_rule(json!({"description": "original", "action": "pass"}));
    serve_all(&rig.device);
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    // The revert POST takes 600 ms to answer.
    rig.device
        .set_rule_delay_ms
        .store(600, std::sync::atomic::Ordering::SeqCst);

    let rig = std::sync::Arc::new(rig);
    let reverting = {
        let rig = std::sync::Arc::clone(&rig);
        tokio::spawn(async move {
            rig.call("revert_opnsense_config_backup", revert_args(NEWEST))
                .await
        })
    };
    while posts(&rig.device).is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let applying = {
        let rig = std::sync::Arc::clone(&rig);
        let args = (
            planned.id.clone(),
            planned.digest.clone(),
            planned.fingerprint.clone(),
        );
        tokio::spawn(async move {
            rig.call(
                "apply_opnsense_change_set",
                json!({"device": DEVICE, "change_set_id": args.0, "expected_digest": args.1,
                    "expected_fingerprint": args.2, "confirm_timeout_mins": 0}),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rig.device.writes(), 0, "the apply wrote during the revert");

    let (is_error, _, text) = reverting.await.unwrap();
    assert!(!is_error, "{text}");
    let (is_error, _, text) = applying.await.unwrap();
    assert!(!is_error, "{text}");
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_lease_refuses_a_direct_commit_and_it_runs_once_released() {
    let rig = Rig::new_with(true, true).await;
    serve_firmware(&rig.device);
    let held = rig
        .other_holder()
        .acquire(DEVICE, "another server", "x")
        .await
        .unwrap();
    let (is_error, _, text) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.5_1"))
        .await;
    assert!(is_error && text.contains("lock held"), "{text}");
    assert!(posts(&rig.device).is_empty());
    drop(held);
    let (is_error, _, text) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.5_1"))
        .await;
    assert!(!is_error, "{text}");
}

/// A caller for a token with the given tool scope, on every device.
fn caller(tools: &[&str]) -> mecmcp_auth::CallerCtx<WriteLimit> {
    let entry: mecmcp_auth::TokenEntry<WriteLimit> = serde_json::from_value(json!({
        "name": "scoped",
        "digest": mecmcp_auth::TokenDigest::from_secret("secret").as_str(),
        "tools": tools,
        "created_at_unix": 1_700_000_000,
    }))
    .unwrap();
    mecmcp_auth::CallerCtx::from(&entry)
}

#[test]
fn only_a_token_that_names_a_direct_commit_tool_may_call_it() {
    for tool in DIRECT_COMMIT_TOOLS {
        for tools in [vec!["*"], vec!["list_opnsense_aliases", "get_device_list"]] {
            let caller = caller(&tools);
            assert!(
                authorize_call(Some(&caller), tool, Some(DEVICE), WRITE_TOOLS).is_err(),
                "{tools:?} may call {tool}"
            );
        }
        let caller = caller(&[tool]);
        assert!(authorize_call(Some(&caller), tool, Some(DEVICE), WRITE_TOOLS).is_ok());
    }
}

#[test]
fn the_descriptions_state_what_a_confirm_does_and_does_not_give() {
    let tools = OpnsenseServer::opns_tool_router().list_all();
    for name in DIRECT_COMMIT_TOOLS {
        let tool = tools.iter().find(|tool| tool.name == name).unwrap();
        let text = tool.description.as_deref().unwrap();
        for phrase in [
            "returns a plan and changes nothing",
            "--allow-direct-commit",
            "no approval step",
            "no automatic rollback",
            "without awaiting it",
        ] {
            assert!(
                name == "revert_opnsense_config_backup" && phrase == "without awaiting it"
                    || text.contains(phrase),
                "{name} lacks {phrase:?}: {text}"
            );
        }
        assert!(!text.contains("atomic"), "{name}: {text}");
        let extra = match name {
            "upgrade_opnsense_firmware" => "may reboot the device",
            "revert_opnsense_config_backup" => "restores config.xml but not running services",
            _ => "compare modified_local",
        };
        assert!(text.contains(extra), "{name} lacks {extra:?}: {text}");
    }
}

/// Whether a revert or an apply is refused for a firmware job right now.
async fn refused_for_firmware(rig: &Rig, planned: &crate::server::confirm::tests::Planned) -> bool {
    let (revert_error, _, revert_text) = rig
        .call("revert_opnsense_config_backup", revert_args(NEWEST))
        .await;
    let (apply_error, _, apply_text) = rig.apply(planned, Some(0)).await;
    let refused = |is_error: bool, text: &str| is_error && text.contains("firmware job");
    assert_eq!(
        refused(revert_error, &revert_text),
        refused(apply_error, &apply_text),
        "revert: {revert_text} / apply: {apply_text}"
    );
    refused(revert_error, &revert_text)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_apply_and_a_revert_wait_for_a_firmware_job_this_server_started() {
    let rig = Rig::new_with(true, true).await;
    let uuid = rig
        .device
        .add_rule(json!({"description": "original", "action": "pass"}));
    serve_all(&rig.device);
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    // No job started here: no extra request to the firmware endpoints.
    assert_eq!(rig.device.requests_to("/firmware/running"), 0);

    let (is_error, _, text) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.5_1"))
        .await;
    assert!(!is_error, "{text}");

    // A job longer than the settle time: the lock is held, or cannot be read.
    tokio::time::sleep(Duration::from_millis(600)).await;
    for state in [json!({"status": "busy"}), json!({})] {
        rig.device.can(endpoints::FIRMWARE_RUNNING, state);
        assert!(refused_for_firmware(&rig, &planned).await);
    }
    assert_eq!(
        rig.device.requests_to("revertBackup") + rig.device.writes(),
        0
    );

    // The lock is free, but a reboot may follow the end of the job.
    rig.device
        .can(endpoints::FIRMWARE_RUNNING, json!({"status": "ready"}));
    assert!(refused_for_firmware(&rig, &planned).await);
    assert_eq!(
        rig.device.requests_to("revertBackup") + rig.device.writes(),
        0
    );

    // Still ready a settle time later: the entry is dropped and the revert runs.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let (is_error, _, text) = rig
        .call("revert_opnsense_config_backup", revert_args(NEWEST))
        .await;
    assert!(!is_error, "{text}");
    let after = rig.device.requests_to("/firmware/running");
    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;
    assert!(!is_error, "{text}");
    assert_eq!(rig.device.requests_to("/firmware/running"), after);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_firmware_job_that_never_started_leaves_no_entry_but_an_unknown_outcome_does() {
    let rig = Rig::new_with(true, true).await;
    serve_all(&rig.device);
    rig.device
        .can(endpoints::FIRMWARE_UPDATE, json!({"status": "failure"}));
    let (is_error, _, text) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.5_1"))
        .await;
    assert!(is_error, "{text}");
    let (is_error, _, text) = rig
        .call("revert_opnsense_config_backup", revert_args(NEWEST))
        .await;
    assert!(!is_error, "{text}");

    rig.device
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (is_error, _, _) = rig
        .call("upgrade_opnsense_firmware", update_args("26.7.5_1"))
        .await;
    assert!(is_error);
    rig.device
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (is_error, _, text) = rig
        .call("revert_opnsense_config_backup", revert_args(NEWEST))
        .await;
    assert!(is_error && text.contains("firmware job"), "{text}");
}
