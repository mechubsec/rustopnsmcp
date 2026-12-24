#![allow(clippy::unwrap_used)]
//! IDS rule update against the mock device.

mod common;

use common::{Reply, mock};
use rustopnsmcp_core::endpoints as ep;
use rustopnsmcp_core::error::OpnsenseError;
use rustopnsmcp_core::tools::ids::{IdsRulesArgs, plan_ids_rules_update, update_ids_rules};
use serde_json::{Value, json};

const JOB: &str = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b";

fn args(confirm: Option<bool>) -> IdsRulesArgs {
    serde_json::from_value(json!({"device": "fw-1", "confirm": confirm})).unwrap()
}

fn rulesets(flags: &[&str]) -> Reply {
    let rows: Vec<Value> = flags
        .iter()
        .enumerate()
        .map(|(index, enabled)| {
            json!({
                "description": format!("set {index}"), "filename": format!("set{index}.rules"),
                "enabled": enabled, "modified_local": "2026/12/01 4:05",
                "documentation_url": "https://example.org/MARKDOC",
            })
        })
        .collect();
    Reply::Json(json!({"total": rows.len(), "rowCount": rows.len(), "current": 1, "rows": rows}))
}

fn settings(enabled: &str) -> Reply {
    Reply::Json(json!({"ids": {"general": {"enabled": enabled, "MARKFIELD": "x"}}}))
}

fn posts(device: &common::Mock) -> Vec<String> {
    let seen = device.seen.lock().unwrap();
    seen.iter()
        .filter(|(method, _, _)| method == "POST")
        .map(|(_, path, _)| path.clone())
        .collect()
}

#[tokio::test]
async fn the_plan_lists_rulesets_without_a_post() {
    let device = mock(vec![
        (ep::IDS_SETTINGS_GET, settings("1")),
        (ep::IDS_RULESETS, rulesets(&["1", "0"])),
    ])
    .await;
    let plan = plan_ids_rules_update(&device.client, &args(None))
        .await
        .unwrap();
    assert_eq!(plan["ids_enabled"], true);
    assert_eq!(plan["update_allowed"], true);
    assert_eq!(plan["enabled_rulesets"], 1);
    assert_eq!(plan["rulesets"][0]["filename"], "set0.rules");
    assert_eq!(plan["rulesets"][0]["modified_local"], "2026/12/01 4:05");
    assert!(!plan.to_string().contains("MARK"), "{plan}");
    assert!(posts(&device).is_empty());
}

#[tokio::test]
async fn confirm_is_required_and_checked_before_any_request() {
    let device = mock(vec![]).await;
    for confirm in [None, Some(false)] {
        let error = update_ids_rules(&device.client, &args(confirm))
            .await
            .unwrap_err();
        assert!(matches!(error, OpnsenseError::WriteRefused(_)), "{error}");
    }
    assert!(device.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_enabled_ruleset_is_refused_before_the_post() {
    let device = mock(vec![
        (ep::IDS_RULESETS, rulesets(&["0", "0"])),
        (ep::IDS_UPDATE_RULES, Reply::Json(json!({"status": JOB}))),
    ])
    .await;
    let error = update_ids_rules(&device.client, &args(Some(true)))
        .await
        .unwrap_err();
    assert!(matches!(error, OpnsenseError::WriteRefused(_)), "{error}");
    assert!(posts(&device).is_empty());
}

#[tokio::test]
async fn a_job_uuid_is_the_only_started_answer_and_the_post_goes_to_the_detached_path() {
    let device = mock(vec![
        (ep::IDS_RULESETS, rulesets(&["1"])),
        (
            ep::IDS_UPDATE_RULES,
            Reply::Json(json!({"status": format!("{JOB}\n")})),
        ),
    ])
    .await;
    let result = update_ids_rules(&device.client, &args(Some(true)))
        .await
        .unwrap();
    assert_eq!(result["started"], true);
    let seen = device.seen.lock().unwrap();
    let writes: Vec<_> = seen
        .iter()
        .filter(|(method, _, _)| method == "POST")
        .collect();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].1, "/api/ids/service/updateRules/1");
}

#[tokio::test]
async fn every_other_answer_is_an_error() {
    for answer in [
        json!({"status": "failed"}),
        json!({"status": "template error"}),
        json!({"status": ""}),
        json!({"status": "OK"}),
        json!({"status": 7}),
        json!({}),
        json!([]),
    ] {
        let device = mock(vec![
            (ep::IDS_RULESETS, rulesets(&["1"])),
            (ep::IDS_UPDATE_RULES, Reply::Json(answer.clone())),
        ])
        .await;
        let error = update_ids_rules(&device.client, &args(Some(true)))
            .await
            .unwrap_err();
        assert!(
            matches!(error, OpnsenseError::DeviceText { .. }),
            "{answer}: {error}"
        );
    }
}

#[tokio::test]
async fn a_lost_answer_says_the_outcome_is_unknown_and_is_not_retried() {
    let device = mock(vec![
        (ep::IDS_RULESETS, rulesets(&["1"])),
        (ep::IDS_UPDATE_RULES, Reply::Status(503)),
    ])
    .await;
    let error = update_ids_rules(&device.client, &args(Some(true)))
        .await
        .unwrap_err();
    assert!(matches!(error, OpnsenseError::OutcomeUnknown(_)), "{error}");
    assert!(error.to_string().contains("plan again"), "{error}");
    assert_eq!(posts(&device).len(), 1);
}

#[tokio::test]
async fn a_partial_or_odd_ruleset_list_is_an_error() {
    let partial = Reply::Json(json!({"total": 3, "rows": [{"enabled": "1"}]}));
    let odd = Reply::Json(json!({"total": 1, "rows": [{"enabled": "maybe"}]}));
    for reply in [partial, odd] {
        let device = mock(vec![(ep::IDS_RULESETS, reply)]).await;
        let error = update_ids_rules(&device.client, &args(Some(true)))
            .await
            .unwrap_err();
        assert!(matches!(error, OpnsenseError::Malformed(_)), "{error}");
        assert!(posts(&device).is_empty());
    }
}
