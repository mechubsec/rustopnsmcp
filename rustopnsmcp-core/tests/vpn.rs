//! `vpn_report` against the mock device.
#![allow(clippy::unwrap_used)]

mod common;

use common::{Reply, envelope, mock};
use rustopnsmcp_core::error::OpnsenseError;
use rustopnsmcp_core::tools::vpn::vpn_report;
use serde_json::{Value, json};

const P1: &str = "/api/ipsec/sessions/search_phase1";
const P2: &str = "/api/ipsec/sessions/search_phase2";
const OVPN: &str = "/api/openvpn/service/search_sessions";
const WG: &str = "/api/wireguard/service/show";

fn secrets() -> Value {
    json!({
        "private-key": "MARK-PRIVATE", "preshared-key": "MARK-PRESHARED",
        "psk": "MARK-PSK", "password": "MARK-PASSWORD", "x-extra": "MARK-EXTRA",
    })
}

/// `base` merged with the secret-bearing extra fields.
fn with_secrets(base: Value) -> Value {
    let mut row = base;
    row.as_object_mut()
        .unwrap()
        .extend(secrets().as_object().unwrap().clone());
    row
}

fn healthy() -> Vec<(&'static str, Reply)> {
    vec![
        (
            P1,
            envelope(json!([
                with_secrets(json!({"name": "con1", "connected": true, "ikeid": "1"})),
                with_secrets(json!({"name": "con2", "connected": false})),
            ])),
        ),
        (
            P2,
            envelope(json!([with_secrets(
                json!({"name": "child", "reqid": "7"})
            )])),
        ),
        (
            OVPN,
            envelope(json!([with_secrets(json!({"id": "s1", "type": "server"}))])),
        ),
        (
            WG,
            envelope(json!([with_secrets(
                json!({"if": "wg0", "public-key": "pub"})
            )])),
        ),
    ]
}

#[tokio::test]
async fn secret_markers_in_unknown_fields_never_reach_the_output() {
    let device = mock(healthy()).await;
    let report = vpn_report(&device.client).await.unwrap();
    let text = report.to_string();
    assert!(!text.contains("MARK-"), "leaked: {text}");
    assert_eq!(
        report["ipsec"]["rows"][0]["children"]["rows"][0]["reqid"],
        "7"
    );
    assert_eq!(report["openvpn"]["rows"][0]["id"], "s1");
    assert_eq!(report["wireguard"]["rows"][0]["public-key"], "pub");
}

#[tokio::test]
async fn phase2_is_requested_only_for_connected_rows_with_their_name() {
    let device = mock(healthy()).await;
    vpn_report(&device.client).await.unwrap();
    let seen = device.seen.lock().unwrap();
    let phase2: Vec<Value> = seen
        .iter()
        .filter(|(_, path, _)| path == P2)
        .map(|(_, _, body)| serde_json::from_str(body).unwrap())
        .collect();
    assert_eq!(phase2.len(), 1);
    assert_eq!(phase2[0]["id"], "con1");
}

#[tokio::test]
async fn a_404_section_is_unavailable_and_the_rest_still_report() {
    let mut routes = healthy();
    routes.retain(|(path, _)| *path != OVPN);
    let report = vpn_report(&mock(routes).await.client).await.unwrap();
    assert_eq!(report["openvpn"], json!({"available": false}));
    assert_eq!(report["wireguard"]["total"], 1);
}

#[tokio::test]
async fn a_500_in_any_section_fails_the_report() {
    for broken in [P1, P2, OVPN, WG] {
        let mut routes = healthy();
        routes.retain(|(path, _)| *path != broken);
        routes.push((broken, Reply::Status(500)));
        let error = vpn_report(&mock(routes).await.client).await.unwrap_err();
        assert!(
            matches!(error, OpnsenseError::Upstream { status: 500, .. }),
            "{broken}: {error:?}"
        );
    }
}

#[tokio::test]
async fn rows_beyond_200_are_cut_with_the_real_total() {
    let rows: Vec<Value> = (0..250)
        .map(|index| json!({"id": format!("s{index}")}))
        .collect();
    let mut routes = healthy();
    routes.retain(|(path, _)| *path != OVPN);
    routes.push((
        OVPN,
        Reply::Json(json!({"rows": rows, "rowCount": 250, "total": 250, "current": 1})),
    ));
    let report = vpn_report(&mock(routes).await.client).await.unwrap();
    assert_eq!(report["openvpn"]["rows"].as_array().unwrap().len(), 200);
    assert_eq!(report["openvpn"]["total"], 250);
    assert_eq!(report["openvpn"]["truncated"], true);
    assert_eq!(report["wireguard"]["truncated"], false);
}

#[tokio::test]
async fn malformed_shapes_are_errors() {
    let mut routes = healthy();
    routes.retain(|(path, _)| *path != WG);
    routes.push((WG, Reply::Json(json!({"rows": ["not-an-object"]}))));
    assert!(matches!(
        vpn_report(&mock(routes).await.client).await.unwrap_err(),
        OpnsenseError::Malformed(_)
    ));

    let mut routes = healthy();
    routes.retain(|(path, _)| *path != OVPN);
    routes.push((OVPN, Reply::Json(json!({"nope": 1}))));
    assert!(matches!(
        vpn_report(&mock(routes).await.client).await.unwrap_err(),
        OpnsenseError::Malformed(_)
    ));
}
