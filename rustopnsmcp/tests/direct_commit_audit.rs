#![allow(clippy::unwrap_used)]
#![allow(missing_docs)]
//! The audit record of a direct-commit tool call (spec §3.3, plan D1).
//!
//! The server is driven in process, as in `audit_coverage.rs`. The device is
//! absent from the inventory, so a call that gets past the policy fails at the
//! device lookup: these tests read the audit record, not the device.

use mecmcp_audit::testutil::run_with_capture;
use rmcp::ServiceExt as _;
use rmcp::model::CallToolRequestParams;
use rustopnsmcp::server::{OpnsenseServer, ServerOptions};
use rustopnsmcp_core::inventory::DeviceRegistry;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

const TOOLS: [&str; 3] = [
    "upgrade_opnsense_firmware",
    "revert_opnsense_config_backup",
    "update_opnsense_ids_rules",
];

/// Call `tool` once, with the flag as given, and return the audit output.
fn audited_call(tool: &str, allow_direct_commit: bool, confirm: Option<bool>) -> String {
    audited_call_with(tool, allow_direct_commit, confirm, serde_json::json!({}))
}

/// As [`audited_call`], with `extra` arguments added to the defaults.
fn audited_call_with(
    tool: &str,
    allow_direct_commit: bool,
    confirm: Option<bool>,
    extra: serde_json::Value,
) -> String {
    run_with_capture(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("devices.json");
            std::fs::write(&path, r#"{"version":1,"devices":{}}"#).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let coordinator = rustopnsmcp::changeset_state::build_coordinator(
                None,
                Duration::from_secs(3600),
                false,
            )
            .unwrap();
            let options = ServerOptions {
                direct_commit: mecmcp_audit::DirectCommitPolicy::new(allow_direct_commit),
                ..ServerOptions::default()
            };
            let server = OpnsenseServer::new(
                Arc::new(DeviceRegistry::load(&path).unwrap()),
                options,
                coordinator,
            )
            .unwrap();
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let serving = tokio::spawn(async move {
                let running = server.serve(tokio::io::split(server_io)).await.unwrap();
                let _ = running.waiting().await;
            });
            let client = ().serve(tokio::io::split(client_io)).await.unwrap();
            let mut arguments = serde_json::json!({
                "device": "absent", "action": "check", "backup": "config-1.xml",
            });
            if let Some(confirm) = confirm {
                arguments["confirm"] = confirm.into();
            }
            arguments
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            // Only the arguments the tool takes: the others are unknown fields.
            let wanted: &[&str] = match tool {
                "upgrade_opnsense_firmware" => &["device", "action", "confirm", "expected_target"],
                "revert_opnsense_config_backup" => &[
                    "device",
                    "backup",
                    "confirm",
                    "expected_newest_backup",
                    "allow_web_access_change",
                ],
                _ => &["device", "confirm"],
            };
            arguments
                .as_object_mut()
                .unwrap()
                .retain(|name, _| wanted.contains(&name.as_str()));
            let serde_json::Value::Object(arguments) = arguments else {
                unreachable!()
            };
            let _ = client
                .call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments))
                .await;
            client.cancel().await.unwrap();
            let _ = serving.await;
        });
    })
}

#[test]
fn a_confirmed_call_without_the_flag_is_audited_as_denied_with_the_reason() {
    for tool in TOOLS {
        let captured = audited_call(tool, false, Some(true));
        assert!(captured.contains(&format!("tool={tool}")), "{captured}");
        assert!(captured.contains("result=denied"), "{tool}: {captured}");
        assert!(
            captured.contains("reason=direct_commit_disabled"),
            "{tool}: {captured}"
        );
    }
}

#[test]
fn a_plan_is_never_denied_by_the_flag() {
    for tool in TOOLS {
        for confirm in [None, Some(false)] {
            let captured = audited_call(tool, false, confirm);
            assert!(captured.contains(&format!("tool={tool}")), "{captured}");
            assert!(!captured.contains("direct_commit_disabled"), "{captured}");
        }
    }
}

#[test]
fn a_confirmed_call_under_the_flag_is_audited_as_allowed() {
    for tool in TOOLS {
        let captured = audited_call(tool, true, Some(true));
        assert!(
            captured.contains("direct_commit_allowed=true"),
            "{tool}: {captured}"
        );
        assert!(!captured.contains("direct_commit_disabled"), "{captured}");
    }
}

#[test]
fn a_confirmed_call_records_what_it_acts_on_bounded() {
    let long = "x".repeat(500);
    let captured = audited_call_with(
        "upgrade_opnsense_firmware",
        true,
        Some(true),
        serde_json::json!({"action": "update", "expected_target": long}),
    );
    assert!(captured.contains("firmware_action=update"), "{captured}");
    assert!(
        captured.contains(&format!("expected_target={}", "x".repeat(128))),
        "{captured}"
    );
    assert!(!captured.contains(&"x".repeat(129)), "{captured}");

    let captured = audited_call_with(
        "revert_opnsense_config_backup",
        false,
        Some(true),
        serde_json::json!({"backup": "config-1.xml", "expected_newest_backup": "config-2.xml"}),
    );
    assert!(captured.contains("backup_id=config-1.xml"), "{captured}");
    assert!(
        captured.contains("expected_newest_backup=config-2.xml"),
        "{captured}"
    );

    // A plan is not a commit, and a value that is not a string is not recorded.
    let captured = audited_call_with(
        "revert_opnsense_config_backup",
        true,
        Some(false),
        serde_json::json!({"backup": "config-1.xml"}),
    );
    assert!(!captured.contains("backup_id="), "{captured}");
    let captured = audited_call_with(
        "upgrade_opnsense_firmware",
        true,
        Some(true),
        serde_json::json!({"expected_target": 7}),
    );
    assert!(!captured.contains("expected_target="), "{captured}");
}
