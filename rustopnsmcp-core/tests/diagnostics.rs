//! P4 diagnostics reads against the mock device.
#![allow(clippy::unwrap_used)]

mod common;

use common::{Reply, envelope, list_args, mock};
use rustopnsmcp_core::endpoints;
use rustopnsmcp_core::tools::diagnostics;
use serde_json::{Value, json};

const SECRET_MARKER: &str = "hunter2-marker-7f3a";

fn args(extra: Value) -> rustopnsmcp_core::tools::read::ListArgs {
    let mut value = json!({"device": "fw-1"});
    value
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
async fn pf_state_search_is_a_post() {
    let device = mock(vec![(
        endpoints::PF_STATES_SEARCH,
        envelope(json!([{"id": "1"}])),
    )])
    .await;
    let out = diagnostics::list_pf_states(&device.client, &list_args())
        .await
        .unwrap();
    assert_eq!(out["rows"][0]["id"], "1");
    assert_eq!(device.seen.lock().unwrap()[0].0, "POST");
}

#[tokio::test]
async fn arp_and_ndp_are_paged_searches() {
    let device = mock(vec![
        (
            endpoints::ARP_SEARCH,
            envelope(json!([{"ip": "192.0.2.1"}])),
        ),
        (
            endpoints::NDP_SEARCH,
            envelope(json!([{"ip": "2001:db8::1"}])),
        ),
    ])
    .await;
    let arp = diagnostics::list_arp(&device.client, &list_args())
        .await
        .unwrap();
    let ndp = diagnostics::list_ndp(&device.client, &list_args())
        .await
        .unwrap();
    assert_eq!(arp["rows"][0]["ip"], "192.0.2.1");
    assert_eq!(ndp["rows"][0]["ip"], "2001:db8::1");
}

#[tokio::test]
async fn pf_statistics_requires_the_info_object() {
    let good = mock(vec![(
        endpoints::PF_STATISTICS_INFO,
        Reply::Json(json!({"info": {"states": 3}})),
    )])
    .await;
    let out = diagnostics::pf_statistics(&good.client).await.unwrap();
    assert_eq!(out["info"]["states"], 3);

    let bad = mock(vec![(
        endpoints::PF_STATISTICS_INFO,
        Reply::Json(json!({"x": 1})),
    )])
    .await;
    assert!(diagnostics::pf_statistics(&bad.client).await.is_err());
}

fn log_rows(count: usize) -> Value {
    Value::Array(
        (0..count)
            .map(|index| json!({"n": index, "__spec__": "s", "__digest__": "d"}))
            .collect(),
    )
}

#[tokio::test]
async fn firewall_log_slices_from_offset_and_drops_internal_keys() {
    // The client currently percent-encodes the `?` of `endpoints::firewall_log`
    // (a defect outside this task); answer the encoded form too so this test
    // covers the slicing either way.
    let device = mock(vec![
        (endpoints::firewall_log(4).leak(), Reply::Json(log_rows(4))),
        (
            "/api/diagnostics/firewall/log%3Flimit=4",
            Reply::Json(log_rows(4)),
        ),
    ])
    .await;
    let out =
        diagnostics::list_firewall_log(&device.client, &args(json!({"limit": 2, "offset": 2})))
            .await
            .unwrap();
    assert_eq!(out["rows"], json!([{"n": 2}, {"n": 3}]));
    assert!(out["total"].is_null());
    assert_eq!(device.seen.lock().unwrap()[0].0, "GET");
}

#[tokio::test]
async fn firewall_log_refuses_search_phrase_and_the_5000_bound_before_any_request() {
    let device = mock(vec![]).await;
    let phrase = args(json!({"search_phrase": "x"}));
    assert!(
        diagnostics::list_firewall_log(&device.client, &phrase)
            .await
            .is_err()
    );
    let over = args(json!({"limit": 1000, "offset": 5000}));
    assert!(
        diagnostics::list_firewall_log(&device.client, &over)
            .await
            .is_err()
    );
    let ok_edge = args(json!({"limit": 1000, "offset": 3000}));
    let _ = diagnostics::list_firewall_log(&device.client, &ok_edge).await; // 404 from mock, but sent
    let seen = device.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].1.ends_with("limit=4000"), "{}", seen[0].1);
}

#[tokio::test]
async fn firewall_log_non_array_is_an_error() {
    let device = mock(vec![
        (
            endpoints::firewall_log(200).leak(),
            Reply::Json(json!({"rows": []})),
        ),
        (
            "/api/diagnostics/firewall/log%3Flimit=200",
            Reply::Json(json!({"rows": []})),
        ),
    ])
    .await;
    assert!(
        diagnostics::list_firewall_log(&device.client, &list_args())
            .await
            .is_err()
    );
}

fn process(command: &str) -> Value {
    json!({
        "C": "0", "PID": "10", "THR": "1", "USERNAME": "root", "PRI": "20", "NICE": "0",
        "SIZE": "1M", "RES": "1M", "STATE": "sleep", "TIME": "0:01", "WCPU": "0.00%",
        "COMMAND": command,
    })
}

#[tokio::test]
async fn activity_keeps_only_the_executable_and_leaks_no_arguments() {
    let device = mock(vec![(
        endpoints::ACTIVITY,
        Reply::Json(json!({
            "headers": ["last pid: 1"],
            "details": [
                process(&format!("/usr/local/bin/python3 /x/y.py --password {SECRET_MARKER} (python3.13)")),
                process("[idle{idle: cpu0}]"),
                process(&format!("sshd: {SECRET_MARKER}@pts/0 (sshd)")),
            ],
        })),
    )])
    .await;
    let out = diagnostics::activity(&device.client).await.unwrap();
    let commands: Vec<&str> = out["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["COMMAND"].as_str().unwrap())
        .collect();
    assert_eq!(
        commands,
        ["/usr/local/bin/python3", "[idle{idle: cpu0}]", "sshd:"]
    );
    assert!(!out.to_string().contains(SECRET_MARKER));
    assert_eq!(out["headers"][0], "last pid: 1");
    assert!(out["processes"][0].get("C").is_none());
}

#[tokio::test]
async fn activity_malformed_shapes_are_errors() {
    for body in [
        json!({"headers": [], "details": "x"}),
        json!({"headers": [], "details": [1]}),
        json!({"details": []}),
        json!({"headers": [], "details": [{"COMMAND": 5}]}),
    ] {
        let device = mock(vec![(endpoints::ACTIVITY, Reply::Json(body))]).await;
        assert!(diagnostics::activity(&device.client).await.is_err());
    }
}

#[tokio::test]
async fn carp_status_posts_row_count_and_returns_vips_and_carp() {
    let device = mock(vec![(
        endpoints::VIP_STATUS,
        Reply::Json(json!({"rows": [{"interface": "lan"}], "carp": {"allow": "1"}})),
    )])
    .await;
    let out = diagnostics::carp_status(&device.client).await.unwrap();
    assert_eq!(
        out,
        json!({"vips": [{"interface": "lan"}], "carp": {"allow": "1"}})
    );
    let seen = device.seen.lock().unwrap();
    assert_eq!(seen[0].0, "POST");
    assert!(seen[0].2.contains(r#""rowCount":-1"#));
}

#[tokio::test]
async fn carp_status_malformed_is_an_error() {
    for body in [
        json!({"rows": {}, "carp": {}}),
        json!({"rows": []}),
        json!([]),
    ] {
        let device = mock(vec![(endpoints::VIP_STATUS, Reply::Json(body))]).await;
        assert!(diagnostics::carp_status(&device.client).await.is_err());
    }
}
