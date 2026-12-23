#![allow(clippy::unwrap_used)]
//! Identity reads against the mock device. Secret fields hold `MARK…` values
//! that must never reach the output.

mod common;

use common::{envelope, list_args, mock};
use rustopnsmcp_core::endpoints as ep;
use rustopnsmcp_core::tools::identity::{cert_expiry_report, list_groups, list_users};
use rustopnsmcp_core::tools::read::list_aliases;
use serde_json::{Value, json};

fn assert_no_markers(output: &Value) {
    let text = output.to_string();
    assert!(!text.contains("MARK"), "a hidden value reached the output");
}

#[tokio::test]
async fn users_drop_every_secret_and_report_flags() {
    let rows = json!([
        {
            "uuid": "u-1", "uid": "0", "name": "root", "descr": "Root User", "email": "root@example.org",
            "password": "$2y$10$MARKPASSWORD", "scrambled_password": "0", "otp_seed": "MARKOTP",
            "apikeys": "MARKAPIKEY", "authorizedkeys": "MARKAUTHKEY", "future_secret": "MARKFUTURE",
            "group_memberships": "admins", "is_admin": "1"
        },
        {
            "uuid": "u-2", "uid": "1", "name": "guest", "password": "", "otp_seed": "",
            "apikeys": "", "authorizedkeys": ""
        },
        {"uuid": "u-3", "name": "mixed", "otp_seed": "MARKOTP", "apikeys": [], "authorizedkeys": null},
    ]);
    let device = mock(vec![(ep::USERS_SEARCH, envelope(rows))]).await;
    let output = list_users(&device.client, &list_args()).await.unwrap();
    assert_no_markers(&output);
    let users = output["rows"].as_array().unwrap();
    assert_eq!(users[0]["name"], "root");
    assert_eq!(users[0]["descr"], "Root User");
    assert_eq!(users[0]["email"], "root@example.org");
    assert_eq!(
        (
            users[0]["has_otp"].as_bool(),
            users[0]["has_api_access"].as_bool(),
            users[0]["has_authorized_keys"].as_bool()
        ),
        (Some(true), Some(true), Some(true))
    );
    assert_eq!(
        (
            users[1]["has_otp"].as_bool(),
            users[1]["has_api_access"].as_bool(),
            users[1]["has_authorized_keys"].as_bool()
        ),
        (Some(false), Some(false), Some(false))
    );
    assert_eq!(
        (
            users[2]["has_otp"].as_bool(),
            users[2]["has_api_access"].as_bool(),
            users[2]["has_authorized_keys"].as_bool()
        ),
        (Some(true), Some(false), Some(false))
    );
    for hidden_field in [
        "password",
        "scrambled_password",
        "otp_seed",
        "apikeys",
        "authorizedkeys",
        "future_secret",
    ] {
        assert!(users[0].get(hidden_field).is_none());
    }
}

#[tokio::test]
async fn groups_keep_only_listed_fields() {
    let rows = json!([{"uuid": "g-1", "gid": "1999", "name": "admins", "description": "Admins", "priv": "page-all", "member": "0", "future_secret": "MARKFUTURE"}]);
    let device = mock(vec![(ep::GROUPS_SEARCH, envelope(rows))]).await;
    let output = list_groups(&device.client, &list_args()).await.unwrap();
    assert_no_markers(&output);
    assert_eq!(output["rows"][0]["name"], "admins");
    assert_eq!(output["rows"][0]["priv"], "page-all");
}

fn cert_row(name: &str, valid_to: Value) -> Value {
    json!({
        "uuid": format!("c-{name}"), "refid": format!("ref-{name}"), "descr": name,
        "commonname": "fw-1.example.org", "valid_from": "1", "valid_to": valid_to, "in_use": "1",
        "prv": "MARKPRV", "prv_payload": "MARKPRVPAYLOAD", "crt": "MARKCRT", "crt_payload": "MARKCRTPAYLOAD",
        "csr": "MARKCSR", "future_secret": "MARKFUTURE"
    })
}

#[tokio::test]
async fn cert_report_has_no_key_material_and_sorts_soonest_first() {
    let certs = json!([
        cert_row("far", json!("4102444800")),
        cert_row("past", json!(86_400)),
        cert_row("garbled", json!("not-a-date")),
    ]);
    let cas = json!([cert_row("ca-soon", json!("4000000000"))]);
    let device = mock(vec![
        (ep::CERTS_SEARCH, envelope(certs)),
        (ep::CAS_SEARCH, envelope(cas)),
    ])
    .await;
    let output = cert_expiry_report(&device.client).await.unwrap();
    assert_no_markers(&output);
    let items = output["items"].as_array().unwrap();
    let order: Vec<&str> = items
        .iter()
        .map(|item| item["descr"].as_str().unwrap())
        .collect();
    assert_eq!(order, ["garbled", "past", "ca-soon", "far"]);
    assert!(items[0]["days_remaining"].is_null() && items[0]["expired"].is_null());
    assert_eq!(items[1]["expired"], true);
    assert!(items[1]["days_remaining"].as_i64().unwrap() < -1000);
    assert_eq!(items[2]["kind"], "ca");
    assert_eq!(items[2]["expired"], false);
    let ca_days = items[2]["days_remaining"].as_i64().unwrap();
    assert!(ca_days > 1000 && items[3]["days_remaining"].as_i64().unwrap() > ca_days);
    assert_eq!(items[3]["kind"], "certificate");
    assert_eq!(items[3]["commonname"], "fw-1.example.org");
}

/// The server's last redaction pass masks any field with a secret-like name,
/// which would turn a harmless flag into "[REDACTED]".
#[tokio::test]
async fn no_returned_field_name_is_masked_by_the_shared_redactor() {
    let user = json!([{"uuid": "u-1", "name": "root", "apikeys": "MARKAPIKEY"}]);
    let device = mock(vec![
        (ep::USERS_SEARCH, envelope(user)),
        (
            ep::CERTS_SEARCH,
            envelope(json!([cert_row("a", json!("1"))])),
        ),
        (ep::CAS_SEARCH, envelope(json!([]))),
    ])
    .await;
    let users = list_users(&device.client, &list_args()).await.unwrap();
    let certs = cert_expiry_report(&device.client).await.unwrap();
    for row in [&users["rows"][0], &certs["items"][0]] {
        for name in row.as_object().unwrap().keys() {
            assert!(!mecmcp_redact::denylist::is_denylisted_key(name), "{name}");
        }
    }
}

/// The device matches a phrase against hidden fields too, so sending it would
/// let a caller confirm a password hash or a feed password prefix by prefix.
#[tokio::test]
async fn a_search_never_matches_or_sends_a_hidden_secret() {
    let users = json!([
        {"uuid": "u-1", "name": "root", "descr": "Root User", "password": "$2y$10$MARKPASSWORD", "otp_seed": "MARKOTP"},
        {"uuid": "u-2", "name": "ops", "descr": "Night Shift", "password": "$2y$10$OTHER"},
    ]);
    let aliases =
        json!([{"uuid": "a-1", "name": "feed", "type": "urltable", "password": "MARKFEEDPASS"}]);
    let device = mock(vec![
        (ep::USERS_SEARCH, envelope(users)),
        (ep::ALIASES_SEARCH, envelope(aliases)),
    ])
    .await;
    let search = |phrase: &str| {
        let mut args = list_args();
        args.search_phrase = Some(phrase.to_owned());
        args
    };
    for guess in ["$2y$10$MARK", "MARKOTP"] {
        let found = list_users(&device.client, &search(guess)).await.unwrap();
        assert_eq!(found["total"], 0, "{guess}");
    }
    let found = list_aliases(&device.client, &search("MARKFEED"))
        .await
        .unwrap();
    assert_eq!(found["total"], 0);
    let found = list_users(&device.client, &search("shift NIGHT"))
        .await
        .unwrap();
    assert_eq!(found["total"], 1);
    assert_eq!(found["rows"][0]["name"], "ops");
    let found = list_aliases(&device.client, &search("Feed")).await.unwrap();
    assert_eq!(found["total"], 1);
    for (_, _, body) in device.seen.lock().unwrap().iter() {
        assert!(body.contains(r#""searchPhrase":"""#), "phrase sent: {body}");
    }
}

/// The byte bound measures the returned fields, not the dropped secrets.
#[tokio::test]
async fn a_large_hidden_field_does_not_drop_the_user() {
    let users = json!([{"uuid": "u-1", "name": "ops", "authorizedkeys": "MARK".repeat(1000)}]);
    let device = mock(vec![(ep::USERS_SEARCH, envelope(users))]).await;
    let mut args = list_args();
    args.max_bytes = Some(1024);
    let output = list_users(&device.client, &args).await.unwrap();
    assert_eq!(output["rows"][0]["name"], "ops");
    assert_eq!(output["truncated_to_fit_max_bytes"], false);
}
