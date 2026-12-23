#![allow(clippy::unwrap_used)]
//! Config backup reads against the mock device. Secret-shaped values are
//! obviously fake `MARK…` strings; none may reach the output.

mod common;

use common::{Reply, list_args, mock};
use rustopnsmcp_core::endpoints as ep;
use rustopnsmcp_core::error::OpnsenseError;
use rustopnsmcp_core::tools::backup::{
    BackupArgs, BackupDiffArgs, config_backup, config_backup_diff, list_config_backups,
    validate_backup_id,
};
use serde_json::{Value, json};

const OLDER: &str = "config-1700000000.1.xml";
const NEWER: &str = "config-1700000100.2.xml";

/// Every secret-bearing form the redactor must stop.
const MARKERS: [&str; 24] = [
    "MARKPASSWORD",
    "MARKOTP",
    "MARKAPIKEY",
    "MARKAPISECRET",
    "MARKAUTHKEY",
    "MARKCRT",
    "MARKPRV",
    "MARKLDAP",
    "MARKTLS",
    "MARKPSK",
    "MARKCOMMUNITY",
    "MARKPASSPHRASE",
    "MARKURLPASS",
    "MARKCREDENTIAL",
    "MARKCRYPT",
    "MARKLONGTOKEN",
    "MARKMULTILINE",
    "MARKENTITY",
    "MARKCDATA",
    "MARKATTR",
    "MARKDOUBLEESC",
    "MARKTAGATTR",
    "MARKINLINECDATA",
    "MARKSHARED",
];

/// A config.xml covering every secret form, plus harmless lines.
fn config_xml() -> String {
    let long_token = format!("{}MARKLONGTOKEN", "A".repeat(48));
    format!(
        r#"<?xml version="1.0"?>
<opnsense>
  <system>
    <hostname>fw-1</hostname>
    <user uuid="11111111-2222-3333-4444-555555555555">
      <name>root</name>
      <password>$2y$10$MARKPASSWORD</password>
      <otp_seed>MARKOTP</otp_seed>
      <apikeys>
        <item>
          <key>MARKAPIKEY</key>
          <secret>MARKAPISECRET</secret>
        </item>
      </apikeys>
      <authorizedkeys>MARKAUTHKEY</authorizedkeys>
    </user>
  </system>
  <cert uuid="u-1" token="MARKATTR">
    <descr>Web cert for example.org</descr>
    <crt>MARKCRT</crt>
    <prv>MARKPRV</prv>
  </cert>
  <auth>
    <ldap_bindpw>MARKLDAP</ldap_bindpw>
    <tls>MARKTLS</tls>
    <psk>MARKPSK</psk>
    <shared_key>MARKSHARED</shared_key>
    <community>MARKCOMMUNITY</community>
    <passphrase>MARKPASSPHRASE</passphrase>
    <feedurl>http://u:MARKURLPASS@h.example.org</feedurl>
    <mmonitRegisterCredentials>MARKCREDENTIAL</mmonitRegisterCredentials>
    <custom>$6$MARKCRYPT</custom>
    <blob>{long_token}</blob>
    <descr>first line of a note
MARKMULTILINE second line
last line</descr>
    <descr>&lt;password&gt;MARKENTITY&lt;/password&gt;</descr>
    <descr>&amp;lt;password&amp;gt;MARKDOUBLEESC</descr>
    <note><![CDATA[
MARKCDATA
<x>MARKCDATA</x>
]]></note>
    <inline><![CDATA[MARKINLINECDATA]]></inline>
    <thing uuid="u-2" bad="MARKTAGATTR">ok</thing>
    <rule><descr>Allow DNS to resolver</descr><interface>lan</interface></rule>
  </auth>
  <rule>
    <descr>Allow DNS to resolver</descr>
    <interface>lan</interface>
    <source>
      <address>192.0.2.10</address>
    </source>
  </rule>
</opnsense>
"#
    )
}

fn backup_args(backup: &str) -> BackupArgs {
    serde_json::from_value(json!({"device": "fw-1", "backup": backup})).unwrap()
}

fn diff_args(older: &str, newer: &str) -> BackupDiffArgs {
    serde_json::from_value(json!({"device": "fw-1", "older": older, "newer": newer})).unwrap()
}

fn assert_no_markers(output: &Value) {
    let text = output.to_string();
    for marker in MARKERS {
        assert!(!text.contains(marker), "{marker} leaked: {text}");
    }
}

fn listing() -> Reply {
    Reply::Json(json!({"items": [
        {"id": NEWER, "time": "1700000100", "time_iso": "x", "description": "second", "username": "root", "filesize": 10, "secret": "MARKATTR"},
        {"id": OLDER, "time": "1700000000", "time_iso": "y", "description": "first", "username": "root", "filesize": 9},
    ]}))
}

#[tokio::test]
async fn body_never_shows_secrets_but_keeps_harmless_values() {
    let download = ep::config_backup_download(OLDER);
    let device = mock(vec![(download.as_str(), Reply::Text(config_xml()))]).await;
    let output = config_backup(&device.client, &backup_args(OLDER))
        .await
        .unwrap();
    assert_no_markers(&output);
    let text = output.to_string();
    for harmless in [
        "<hostname>fw-1</hostname>",
        "Web cert for example.org",
        "Allow DNS to resolver",
        "<interface>lan</interface>",
        "192.0.2.10",
        r#"uuid=\"11111111-2222-3333-4444-555555555555\""#,
        "<password>[REDACTED]</password>",
    ] {
        assert!(text.contains(harmless), "{harmless} missing: {text}");
    }
}

#[tokio::test]
async fn diff_never_shows_secrets_but_keeps_harmless_values() {
    let escaped = |line: &str| {
        line.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let items: Vec<String> = [
        "--- /conf/backup/config-1700000000.1.xml\t2026-01-01 00:00:00",
        "+++ /conf/backup/config-1700000100.2.xml\t2026-01-01 00:01:00",
        "@@ -1,5 +1,5 @@",
        " <hostname>fw-1</hostname>",
        "-<password>$2y$10$MARKPASSWORD</password>",
        "+<otp_seed>MARKOTP</otp_seed>",
        "+MARKMULTILINE bare context line",
        "+<descr>&lt;password&gt;MARKENTITY&lt;/password&gt;</descr>",
        "-<apikeys uuid=\"u-1\" key=\"MARKATTR\">",
        "+--- MARKDOUBLEESC",
        " <descr>Allow DNS to resolver</descr>",
        "\\ No newline at end of file",
    ]
    .iter()
    .map(|line| escaped(line))
    .collect();
    let path = ep::config_backup_diff(OLDER, NEWER);
    let device = mock(vec![
        (ep::CONFIG_BACKUPS, listing()),
        (path.as_str(), Reply::Json(json!({"items": items}))),
    ])
    .await;
    let output = config_backup_diff(&device.client, &diff_args(OLDER, NEWER))
        .await
        .unwrap();
    assert_no_markers(&output);
    let text = output.to_string();
    for kept in [
        "@@ -1,5 +1,5 @@",
        "<hostname>fw-1</hostname>",
        "Allow DNS to resolver",
        "+++ /conf/backup/config-1700000100.2.xml",
    ] {
        assert!(text.contains(kept), "{kept} missing: {text}");
    }
}

#[tokio::test]
async fn bad_ids_are_refused_before_any_request() {
    let long = format!("config-{}.xml", "1".repeat(80));
    let bad = [
        "",
        "config-.xml",
        "../config-1.xml",
        "config-1/../2.xml",
        "config-1..2.xml",
        "config-1/2.xml",
        "config-1\\2.xml",
        "config-1.xml?x=1",
        "config-1%2e.xml",
        "config-abc.xml",
        "config-1.xml/",
        "config-1.XML",
        "x-config-1.xml",
        long.as_str(),
    ];
    let device = mock(vec![]).await;
    for id in bad {
        assert!(validate_backup_id(id).is_err(), "{id:?} accepted");
        assert!(
            config_backup(&device.client, &backup_args(id))
                .await
                .is_err()
        );
        assert!(
            config_backup_diff(&device.client, &diff_args(id, NEWER))
                .await
                .is_err()
        );
        assert!(
            config_backup_diff(&device.client, &diff_args(OLDER, id))
                .await
                .is_err()
        );
    }
    assert!(device.seen.lock().unwrap().is_empty());
    assert!(validate_backup_id("config-1700000000.1_2.xml").is_ok());
}

#[tokio::test]
async fn empty_body_is_an_error() {
    let download = ep::config_backup_download(OLDER);
    let device = mock(vec![(download.as_str(), Reply::Text(String::new()))]).await;
    let error = config_backup(&device.client, &backup_args(OLDER))
        .await
        .unwrap_err();
    assert!(matches!(error, OpnsenseError::Malformed(_)), "{error}");
}

#[tokio::test]
async fn unknown_diff_id_is_an_error_and_makes_no_diff_request() {
    let path = ep::config_backup_diff(OLDER, "config-1.xml");
    let device = mock(vec![
        (ep::CONFIG_BACKUPS, listing()),
        (path.as_str(), Reply::Json(json!({"items": []}))),
    ])
    .await;
    let error = config_backup_diff(&device.client, &diff_args(OLDER, "config-1.xml"))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no such backup"), "{error}");
    assert!(
        device
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|(_, path, _)| !path.contains("/diff/"))
    );
}

#[tokio::test]
async fn body_pages_by_offset_line() {
    let body = format!(
        "<opnsense>\n{}</opnsense>\n",
        "  <hostname>fw-1</hostname>\n".repeat(300)
    );
    let download = ep::config_backup_download(OLDER);
    let device = mock(vec![(download.as_str(), Reply::Text(body))]).await;
    let mut args = backup_args(OLDER);
    args.max_bytes = Some(1024);
    let first = config_backup(&device.client, &args).await.unwrap();
    let first_lines = first["lines"].as_array().unwrap().len();
    assert!(first_lines > 1 && first_lines < 302);
    assert_eq!(first["total_lines"], 302);
    assert_eq!(first["next_offset_line"], first_lines);

    args.offset_line = Some(first_lines);
    let second = config_backup(&device.client, &args).await.unwrap();
    assert_eq!(second["offset_line"], first_lines);
    assert_eq!(second["lines"][0], "  <hostname>fw-1</hostname>");

    args.offset_line = Some(302);
    let past_end = config_backup(&device.client, &args).await.unwrap();
    assert!(past_end["lines"].as_array().unwrap().is_empty());
    assert!(past_end["next_offset_line"].is_null());

    args.max_bytes = Some(10);
    assert!(matches!(
        config_backup(&device.client, &args).await,
        Err(OpnsenseError::Config(_))
    ));
}

#[tokio::test]
async fn backup_list_is_allow_listed_and_refuses_search() {
    let device = mock(vec![(ep::CONFIG_BACKUPS, listing())]).await;
    let output = list_config_backups(&device.client, &list_args())
        .await
        .unwrap();
    assert_eq!(output["rows"][0]["id"], NEWER);
    assert_eq!(output["total"], 2);
    assert!(!output.to_string().contains("MARKATTR"));
    let mut args = list_args();
    args.search_phrase = Some("x".to_owned());
    assert!(list_config_backups(&device.client, &args).await.is_err());
}
