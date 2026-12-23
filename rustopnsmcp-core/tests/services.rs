//! DHCPv6, Unbound and FRR reads against the mock device.
#![allow(clippy::unwrap_used)]

mod common;

use common::{Reply, envelope, list_args, mock};
use rustopnsmcp_core::error::OpnsenseError;
use rustopnsmcp_core::tools::read::ListArgs;
use rustopnsmcp_core::tools::services::*;
use serde_json::{Value, json};

const KEA6: &str = "/api/kea/dhcpv6/get";
const LEASES6: &str = "/api/kea/leases6/search";
const HOSTS: &str = "/api/unbound/settings/search_host_override";
const FORWARDS: &str = "/api/unbound/settings/search_forward";
const STATS: &str = "/api/unbound/diagnostics/stats";
const BGP: &str = "/api/quagga/diagnostics/bgpneighbors";
const ROUTES4: &str = "/api/quagga/diagnostics/search_generalroute4";
const ROUTES6: &str = "/api/quagga/diagnostics/search_generalroute6";

fn config_message(error: OpnsenseError) -> String {
    match error {
        OpnsenseError::Config(message) => message,
        other => panic!("expected Config, got {other:?}"),
    }
}

#[tokio::test]
async fn dhcpv6_reads_kea_when_enabled() {
    let device = mock(vec![
        (
            KEA6,
            Reply::Json(json!({"dhcpv6": {"general": {"enabled": "1"}}})),
        ),
        (LEASES6, envelope(json!([{"address": "2001:db8::10"}]))),
    ])
    .await;
    let leases = list_dhcpv6_leases(&device.client, &list_args())
        .await
        .unwrap();
    assert_eq!(leases["rows"][0]["address"], "2001:db8::10");
}

#[tokio::test]
async fn dhcpv6_with_kea_off_or_absent_names_kea() {
    for kea in [
        Reply::Json(json!({"dhcpv6": {"general": {"enabled": "0"}}})),
        Reply::Status(404),
    ] {
        let device = mock(vec![(KEA6, kea)]).await;
        let error = list_dhcpv6_leases(&device.client, &list_args())
            .await
            .unwrap_err();
        assert!(config_message(error).contains("Kea"));
    }
}

#[tokio::test]
async fn unbound_overrides_return_both_collections() {
    let device = mock(vec![
        (HOSTS, envelope(json!([{"hostname": "a"}]))),
        (
            FORWARDS,
            envelope(json!([{"server": "192.0.2.53"}, {"server": "198.51.100.53"}])),
        ),
    ])
    .await;
    let result = list_unbound_overrides(&device.client, &list_args())
        .await
        .unwrap();
    assert_eq!(result["host_overrides"]["rows"][0]["hostname"], "a");
    assert_eq!(result["forwards"]["total"], 2);
}

#[tokio::test]
async fn unbound_stats_returns_data_and_refuses_a_non_ok_status() {
    let ok = mock(vec![(
        STATS,
        Reply::Json(json!({"status": "ok", "data": {"total.num.queries": "5"}})),
    )])
    .await;
    assert_eq!(
        unbound_stats(&ok.client).await.unwrap()["total.num.queries"],
        "5"
    );

    for body in [
        json!({"status": "failed", "data": {}}),
        json!({"data": {}}),
        json!({"status": "ok"}),
    ] {
        let bad = mock(vec![(STATS, Reply::Json(body))]).await;
        assert!(matches!(
            unbound_stats(&bad.client).await.unwrap_err(),
            OpnsenseError::Malformed(_)
        ));
    }
}

#[tokio::test]
async fn bgp_secret_markers_in_unknown_fields_never_reach_the_output() {
    let device = mock(vec![(
        BGP,
        Reply::Json(json!({"response": {
            "192.0.2.1": {
                "remoteAs": 64500, "bgpState": "Established",
                "password": "MARK-PASSWORD", "md5-password": "MARK-MD5",
                "private-key": "MARK-PRIVATE", "preshared-key": "MARK-PRESHARED",
                "psk": "MARK-PSK", "authKey": "MARK-AUTH",
            }
        }})),
    )])
    .await;
    let result = list_frr_bgp_neighbors(&device.client, &list_args())
        .await
        .unwrap();
    let text = result.to_string();
    assert!(!text.contains("MARK-"), "leaked: {text}");
    assert_eq!(result["rows"][0]["neighbor"], "192.0.2.1");
    assert_eq!(result["rows"][0]["remoteAs"], 64500);
    assert_eq!(result["total"], 1);
}

#[tokio::test]
async fn an_empty_php_array_means_no_neighbours() {
    let device = mock(vec![(BGP, Reply::Json(json!({"response": []})))]).await;
    let result = list_frr_bgp_neighbors(&device.client, &list_args())
        .await
        .unwrap();
    assert_eq!(result["rows"], json!([]));
    assert_eq!(result["total"], 0);
}

#[tokio::test]
async fn bgp_refuses_search_phrase_and_malformed_shapes() {
    let device = mock(vec![(BGP, Reply::Json(json!({"response": "oops"})))]).await;
    let searching: ListArgs =
        serde_json::from_value(json!({"device": "fw-1", "search_phrase": "x"})).unwrap();
    assert!(matches!(
        list_frr_bgp_neighbors(&device.client, &searching)
            .await
            .unwrap_err(),
        OpnsenseError::Config(_)
    ));
    assert!(matches!(
        list_frr_bgp_neighbors(&device.client, &list_args())
            .await
            .unwrap_err(),
        OpnsenseError::Malformed(_)
    ));
    for body in [
        json!({}),
        json!({"response": {"192.0.2.1": "x"}}),
        json!({"response": [1]}),
    ] {
        let bad = mock(vec![(BGP, Reply::Json(body))]).await;
        assert!(matches!(
            list_frr_bgp_neighbors(&bad.client, &list_args())
                .await
                .unwrap_err(),
            OpnsenseError::Malformed(_)
        ));
    }
}

#[tokio::test]
async fn frr_404_says_os_frr_is_not_installed() {
    let device = mock(vec![]).await;
    let neighbors = list_frr_bgp_neighbors(&device.client, &list_args())
        .await
        .unwrap_err();
    assert!(config_message(neighbors).contains("os-frr is not installed"));
    let routes = list_frr_routes(&device.client, &list_args())
        .await
        .unwrap_err();
    assert!(config_message(routes).contains("os-frr is not installed"));
}

#[tokio::test]
async fn frr_routes_return_both_families() {
    let device = mock(vec![
        (ROUTES4, envelope(json!([{"route": "192.0.2.0/24"}]))),
        (ROUTES6, envelope(json!([{"route": "2001:db8::/32"}]))),
    ])
    .await;
    let result: Value = list_frr_routes(&device.client, &list_args()).await.unwrap();
    assert_eq!(result["ipv4"]["rows"][0]["route"], "192.0.2.0/24");
    assert_eq!(result["ipv6"]["rows"][0]["route"], "2001:db8::/32");
}
