#![allow(clippy::unwrap_used)]
//! Config backup reads against the mock device. Secret-shaped values are
//! obviously fake `MARK…` strings; none may reach the output.

mod common;

use common::{Mock, Reply, list_args, mock};
use rustopnsmcp_core::endpoints as ep;
use rustopnsmcp_core::error::OpnsenseError;
use rustopnsmcp_core::tools::backup::{
    BackupArgs, BackupDiffArgs, RevertBackupArgs, config_backup, config_backup_diff,
    list_config_backups, plan_config_revert, revert_config_backup, validate_backup_id,
};
use serde_json::{Value, json};

const OLDER: &str = "config-1700000000.1.xml";
const NEWER: &str = "config-1700000100.2.xml";

/// Every secret-bearing form the redactor must stop.
const MARKERS: [&str; 26] = [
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
    "MARKSUBSCRIPTION",
    "MARKSIMPIN",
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
    <subscription>MARKSUBSCRIPTION</subscription>
    <simpin>MARKSIMPIN</simpin>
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
    let sides = [OLDER, NEWER].map(ep::config_backup_download);
    let plain = || Reply::Text("<opnsense>\n</opnsense>\n".to_owned());
    let device = mock(vec![
        (ep::CONFIG_BACKUPS, listing()),
        (sides[0].as_str(), plain()),
        (sides[1].as_str(), plain()),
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

/// A hunk can start inside a CDATA section it does not show, so its text
/// would pass as harmless markup.
#[tokio::test]
async fn a_diff_of_a_backup_with_cdata_is_refused() {
    let path = ep::config_backup_diff(OLDER, NEWER);
    let sides = [OLDER, NEWER].map(ep::config_backup_download);
    let hunk = json!({"items": ["@@ -5,1 +5,1 @@", "+&lt;x&gt;MARKCDATA&lt;/x&gt;"]});
    let device = mock(vec![
        (ep::CONFIG_BACKUPS, listing()),
        (sides[0].as_str(), Reply::Text("<opnsense/>\n".to_owned())),
        (
            sides[1].as_str(),
            Reply::Text("<note><![CDATA[\n<x>MARKCDATA</x>\n]]></note>\n".to_owned()),
        ),
        (path.as_str(), Reply::Json(hunk)),
    ])
    .await;
    let error = config_backup_diff(&device.client, &diff_args(OLDER, NEWER))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("CDATA"), "{error}");
}

#[tokio::test]
async fn cdata_reopened_on_the_closing_line_stays_hidden() {
    let body = "<note><![CDATA[\na\n]]><![CDATA[\n<x>MARKCDATA</x>\n]]></note>\n<hostname>fw-1</hostname>\n";
    let download = ep::config_backup_download(OLDER);
    let device = mock(vec![(download.as_str(), Reply::Text(body.to_owned()))]).await;
    let output = config_backup(&device.client, &backup_args(OLDER))
        .await
        .unwrap();
    assert_no_markers(&output);
    assert!(output.to_string().contains("<hostname>fw-1</hostname>"));
}

/// The bound covers the JSON form, and a line no window can hold is named
/// rather than returned or allowed to stop the paging.
#[tokio::test]
async fn returned_lines_never_exceed_max_bytes() {
    let long = format!("<descr>{}</descr>\n", "a b ".repeat(1500));
    let quoted = "    <item uuid=\"0\" version=\"1\">\n".repeat(100);
    let download = ep::config_backup_download(OLDER);
    let device = mock(vec![(
        download.as_str(),
        Reply::Text(format!("{long}{quoted}")),
    )])
    .await;
    let mut args = backup_args(OLDER);
    args.max_bytes = Some(1024);
    let mut seen = 0;
    loop {
        let output = config_backup(&device.client, &args).await.unwrap();
        assert!(output["lines"].to_string().len() <= 1025);
        seen += output["lines"].as_array().unwrap().len();
        let Some(next) = output["next_offset_line"].as_u64() else {
            break;
        };
        args.offset_line = usize::try_from(next).ok();
    }
    assert_eq!(seen, 101);
}

// ---- revert -------------------------------------------------------------

/// The mock client's own API key id.
const OWN_KEY: &str = "test-key";
const THIRD: &str = "config-1700000200.3.xml";

fn revert_args(
    backup: &str,
    confirm: Option<bool>,
    expected_newest: Option<&str>,
) -> RevertBackupArgs {
    serde_json::from_value(json!({
        "device": "fw-1", "backup": backup, "confirm": confirm,
        "expected_newest_backup": expected_newest,
    }))
    .unwrap()
}

fn config_with_keys(apikeys: &str) -> String {
    format!("<opnsense>\n<system><user><name>root</name>{apikeys}</user></system>\n</opnsense>\n")
}

fn config_holding_own_key() -> String {
    config_with_keys(&format!(
        "<apikeys>other|MARKHASH\n{OWN_KEY}|MARKHASH</apikeys>"
    ))
}

fn writes(device: &Mock) -> Vec<String> {
    let seen = device.seen.lock().unwrap();
    seen.iter()
        .filter(|(method, _, _)| method != "GET")
        .map(|(method, path, _)| format!("{method} {path}"))
        .collect()
}

/// A device with two backups whose older one is `older_body`.
async fn revert_device(older_body: String, revert: Reply) -> Mock {
    let revert_path = ep::config_backup_revert(OLDER);
    let diff_path = ep::config_backup_diff(NEWER, OLDER);
    let older = ep::config_backup_download(OLDER);
    let newer = ep::config_backup_download(NEWER);
    let diff = json!({"items": ["--- a", "+++ b", "@@ -1 +1 @@", "-<hostname>fw-1</hostname>"]});
    mock(vec![
        (ep::CONFIG_BACKUPS, listing()),
        (older.as_str(), Reply::Text(older_body)),
        (newer.as_str(), Reply::Text(config_holding_own_key())),
        (diff_path.as_str(), Reply::Json(diff)),
        (revert_path.as_str(), revert),
    ])
    .await
}

fn reverted() -> Reply {
    Reply::Json(json!({"status": "reverted"}))
}

#[tokio::test]
async fn only_a_whole_listed_key_counts_as_the_own_key() {
    let device = mock(vec![]).await;
    let holds = |apikeys: &str| device.client.holds_own_api_key(&config_with_keys(apikeys));
    // A different key.
    assert!(!holds("<apikeys>other|MARKHASH</apikeys>"));
    // The own key is a prefix, a suffix or a substring of what is listed.
    assert!(!holds(&format!(
        "<apikeys>{OWN_KEY}-longer|MARKHASH</apikeys>"
    )));
    assert!(!holds(&format!("<apikeys>x{OWN_KEY}|MARKHASH</apikeys>")));
    assert!(!holds(&format!("<apikeys>x{OWN_KEY}x|MARKHASH</apikeys>")));
    // The own key sits in the hash part, or the entry is malformed.
    assert!(!holds(&format!("<apikeys>other|{OWN_KEY}</apikeys>")));
    assert!(!holds(&format!(
        "<apikeys>other|{OWN_KEY}|{OWN_KEY}</apikeys>"
    )));
    assert!(!holds(&format!("<apikeys>{OWN_KEY}</apikeys>")));
    // Outside an apikeys element.
    assert!(!holds(&format!("<name>{OWN_KEY}|MARKHASH</name>")));
    assert!(!holds(&format!("<apikeysX>{OWN_KEY}|MARKHASH</apikeysX>")));
    assert!(!holds("<apikeys/>"));
    assert!(!holds(""));
    // The own key, alone, among others, and in the older item form.
    assert!(holds(&format!("<apikeys>{OWN_KEY}|MARKHASH</apikeys>")));
    assert!(holds(&format!("<apikeys>a|h\n{OWN_KEY}|h\nb|h</apikeys>")));
    assert!(holds(&format!(
        "<apikeys><item><key>{OWN_KEY}</key><secret>MARKHASH</secret></item></apikeys>"
    )));
    assert!(!holds(&format!(
        "<apikeys><item><key>{OWN_KEY}x</key><secret>MARKHASH</secret></item></apikeys>"
    )));
    // A later element still counts after an empty one.
    assert!(holds(&format!("<apikeys/><apikeys>{OWN_KEY}|h</apikeys>")));
}

#[tokio::test]
async fn the_plan_diffs_from_the_newest_and_makes_no_post() {
    let device = revert_device(config_holding_own_key(), reverted()).await;
    let plan = plan_config_revert(&device.client, &revert_args(OLDER, None, None))
        .await
        .unwrap();
    assert_eq!(plan["newest_backup"], NEWER);
    assert_eq!(plan["backup"], OLDER);
    assert_eq!(plan["diff"]["older"], NEWER);
    assert_eq!(plan["diff"]["newer"], OLDER);
    assert!(
        plan["scope"].as_str().unwrap().contains("services"),
        "{plan}"
    );
    assert!(!plan.to_string().contains("MARK"), "{plan}");
    assert!(!plan.to_string().contains(OWN_KEY), "{plan}");
    assert!(writes(&device).is_empty());
    // The shared redactor masks field names that look like a secret's.
    let mut shown = plan.clone();
    mecmcp_redact::redact_json_value(&mut shown);
    assert_eq!(shown["server_keeps_access"], true);
}

#[tokio::test]
async fn the_plan_refuses_unknown_newest_and_foreign_key_backups() {
    let foreign = config_with_keys(&format!("<apikeys>{OWN_KEY}-longer|MARKHASH</apikeys>"));
    let device = revert_device(foreign, reverted()).await;
    for backup in ["config-1.1.xml", NEWER, OLDER] {
        let error = plan_config_revert(&device.client, &revert_args(backup, None, None))
            .await
            .unwrap_err();
        assert!(
            matches!(error, OpnsenseError::WriteRefused(_)),
            "{backup}: {error}"
        );
        assert!(!error.to_string().contains(OWN_KEY), "{error}");
    }
    assert!(writes(&device).is_empty());
}

#[tokio::test]
async fn the_act_needs_confirm_and_the_newest_backup_before_any_request() {
    let device = revert_device(config_holding_own_key(), reverted()).await;
    for (confirm, expected) in [
        (None, Some(NEWER)),
        (Some(false), Some(NEWER)),
        (Some(true), None),
    ] {
        let error = revert_config_backup(&device.client, &revert_args(OLDER, confirm, expected))
            .await
            .unwrap_err();
        assert!(matches!(error, OpnsenseError::WriteRefused(_)), "{error}");
    }
    assert!(device.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_act_refuses_a_newest_backup_that_moved_on() {
    let device = revert_device(config_holding_own_key(), reverted()).await;
    let error = revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(THIRD)))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("plan again"), "{error}");
    assert!(writes(&device).is_empty());
}

#[tokio::test]
async fn the_act_refuses_unknown_newest_and_foreign_key_backups_before_the_post() {
    let foreign = config_with_keys(&format!("<apikeys>other|{OWN_KEY}</apikeys>"));
    let device = revert_device(foreign, reverted()).await;
    for backup in ["config-1.1.xml", NEWER, OLDER] {
        let error = revert_config_backup(
            &device.client,
            &revert_args(backup, Some(true), Some(NEWER)),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, OpnsenseError::WriteRefused(_)),
            "{backup}: {error}"
        );
    }
    assert!(writes(&device).is_empty());
}

#[tokio::test]
async fn a_revert_posts_once_and_returns_the_new_newest_backup() {
    let revert_path = ep::config_backup_revert(OLDER);
    let device = mock(vec![
        (
            ep::CONFIG_BACKUPS,
            Reply::Sequence(std::sync::Mutex::new(vec![
                json!({"items": [{"id": NEWER}, {"id": OLDER}]}),
                json!({"items": [{"id": THIRD}, {"id": NEWER}, {"id": OLDER}]}),
            ])),
        ),
        (
            ep::config_backup_download(OLDER).as_str(),
            Reply::Text(config_holding_own_key()),
        ),
        (
            ep::config_backup_download(NEWER).as_str(),
            Reply::Text(config_holding_own_key()),
        ),
        (
            ep::config_backup_download(THIRD).as_str(),
            Reply::Text(config_holding_own_key()),
        ),
        (
            ep::config_backup_diff(NEWER, OLDER).as_str(),
            Reply::Json(json!({"items": ["--- a", "+++ b"]})),
        ),
        (revert_path.as_str(), reverted()),
    ])
    .await;
    let result = revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(NEWER)))
        .await
        .unwrap();
    assert_eq!(result["status"], "reverted");
    assert_eq!(result["verified"], true);
    assert_eq!(result["previous_newest_backup"], NEWER);
    assert_eq!(result["newest_backup"], THIRD);
    assert!(
        result["scope"].as_str().unwrap().contains("reconfigured"),
        "{result}"
    );
    assert_eq!(
        writes(&device),
        vec![format!("POST /api/core/backup/revertBackup/{OLDER}")]
    );
}

#[tokio::test]
async fn anything_but_reverted_is_an_error() {
    for answer in [
        json!({"status": "not_found"}),
        json!({"status": "failed"}),
        json!({"status": "Reverted"}),
        json!({"status": 1}),
        json!({}),
        json!([]),
    ] {
        let device = revert_device(config_holding_own_key(), Reply::Json(answer.clone())).await;
        let error =
            revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(NEWER)))
                .await
                .unwrap_err();
        assert!(
            matches!(error, OpnsenseError::DeviceText { .. }),
            "{answer}: {error}"
        );
        assert_eq!(writes(&device).len(), 1);
    }
}

#[tokio::test]
async fn a_lost_revert_answer_says_the_outcome_is_unknown_and_is_never_retried() {
    let device = revert_device(config_holding_own_key(), Reply::Status(503)).await;
    let error = revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(NEWER)))
        .await
        .unwrap_err();
    assert!(matches!(error, OpnsenseError::OutcomeUnknown(_)), "{error}");
    assert!(error.to_string().contains("plan again"), "{error}");
    // The body the device sent is its own text: only the status is named.
    assert!(error.to_string().contains("HTTP 503"), "{error}");
    assert!(!error.to_string().contains("errorMessage"), "{error}");
    assert_eq!(writes(&device).len(), 1);
}

// ---- the confirmed path runs the plan's checks ---------------------------

#[tokio::test]
async fn confirm_with_cdata_on_either_side_sends_no_post() {
    let cdata = format!("{}<!-- -->\n<x><![CDATA[a]]></x>", config_holding_own_key());
    for (older_body, newer_body) in [
        (cdata.clone(), config_holding_own_key()),
        (config_holding_own_key(), cdata.clone()),
    ] {
        let revert_path = ep::config_backup_revert(OLDER);
        let device = mock(vec![
            (ep::CONFIG_BACKUPS, listing()),
            (
                ep::config_backup_download(OLDER).as_str(),
                Reply::Text(older_body),
            ),
            (
                ep::config_backup_download(NEWER).as_str(),
                Reply::Text(newer_body),
            ),
            (revert_path.as_str(), reverted()),
        ])
        .await;
        let error =
            revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(NEWER)))
                .await
                .unwrap_err();
        assert!(matches!(error, OpnsenseError::Malformed(_)), "{error}");
        assert!(writes(&device).is_empty());
    }
}

// ---- the server's own access ---------------------------------------------

/// A config with one user holding `OWN_KEY` and one group.
fn account_config(user_extra: &str, group_extra: &str, web: &str) -> String {
    format!(
        "<opnsense>\n<system>\n<webgui>{web}</webgui>\n<user>\n<name>svc</name>\n<uid>7</uid>\n\
         <apikeys>{OWN_KEY}|MARKHASH</apikeys>\n{user_extra}</user>\n\
         <group><name>g</name><member>3,7</member>{group_extra}</group>\n</system>\n</opnsense>\n"
    )
}

async fn own_access_after(live: &str, target: &str) -> Result<Value, String> {
    let device = mock(vec![]).await;
    device
        .client
        .own_access_after(live, target)
        .map(|summary| {
            json!({
                "accounts_changed": summary.accounts_changed,
                "total": summary.accounts_changed_total,
                "web": summary.web_access_changed,
            })
        })
        .map_err(|error| error.to_string())
}

#[tokio::test]
async fn the_target_must_give_the_own_key_the_live_access() {
    let live = account_config(
        "<priv>page-a</priv><priv>page-b</priv><expires>2030</expires>",
        "<priv>page-g</priv>",
        "x",
    );
    assert!(own_access_after(&live, &live).await.is_ok());
    let refused = [
        // The key is only in a comment, or the comment never ends.
        live.replace("<apikeys>", "<apikeys></apikeys><!-- <apikeys>")
            .replace("</apikeys>\n<priv>", "</apikeys> -->\n<priv>"),
        format!("{live}<!-- never ends"),
        // An entity could hide markup from the scan.
        format!("<!DOCTYPE x [<!ENTITY e \"y\">]>{live}"),
        // The owner is disabled, expires differently, has another uid or privs.
        live.replace("<uid>7</uid>", "<uid>7</uid><disabled>1</disabled>"),
        live.replace("2030", "2031"),
        live.replace("<uid>7</uid>", "<uid>8</uid>"),
        live.replace("<priv>page-b</priv>", ""),
        live.replace(
            "<priv>page-a</priv>",
            "<priv>page-a</priv><priv>page-c</priv>",
        ),
        // The group's privileges, or the owner's membership, changed.
        live.replace("<priv>page-g</priv>", "<priv>page-h</priv>"),
        live.replace("<member>3,7</member>", "<member>3</member>"),
    ];
    for target in &refused {
        let error = own_access_after(&live, target).await.unwrap_err();
        assert!(
            !error.contains(OWN_KEY) && !error.contains("MARK"),
            "{error}"
        );
    }
    // Live without the key, or with it only in a comment, cannot be compared.
    assert!(own_access_after(&refused[0], &live).await.is_err());
    assert!(own_access_after("<opnsense/>", &live).await.is_err());
    // A group listing the uid in repeated tags counts like a comma list.
    let repeated = live.replace(
        "<member>3,7</member>",
        "<member>3</member><member>7</member>",
    );
    assert!(own_access_after(&live, &repeated).await.is_ok());
    // OPNsense splits each priv on commas, so this grants the same.
    let listed = live.replace(
        "<priv>page-a</priv><priv>page-b</priv>",
        "<priv>page-b,page-a</priv>",
    );
    assert!(own_access_after(&live, &listed).await.is_ok());
}

#[tokio::test]
async fn the_summary_names_changed_accounts_and_web_access() {
    let live = account_config("", "", "x");
    let target = live
        .replace("<webgui>x", "<webgui>y")
        .replace(
            "</system>",
            "<user><name>zed</name></user><user><name>amy</name></user></system>",
        )
        .replace("<name>svc</name>", "<name>svc</name><descr>d</descr>");
    let summary = own_access_after(&live, &target).await.unwrap();
    assert_eq!(summary["accounts_changed"], json!(["amy", "svc", "zed"]));
    // Another user joining a group is a change to the group.
    let joined = live.replace("<member>3,7</member>", "<member>3,7,9</member>");
    let summary_joined = own_access_after(&live, &joined).await.unwrap();
    assert_eq!(summary_joined["accounts_changed"], json!(["group:g"]));
    assert_eq!(summary["web"], true);
    let same = own_access_after(&live, &live).await.unwrap();
    assert_eq!(same["accounts_changed"], json!([]));
    assert_eq!(same["web"], false);
    // Indentation alone changes nothing.
    let indented = live.replace("<name>svc", "  <name>svc");
    assert_eq!(
        own_access_after(&live, &indented).await.unwrap()["web"],
        false
    );
    // At most 100 names, and the total says so.
    let many: String = (0..130)
        .map(|index| format!("<user><name>u{index:03}</name></user>"))
        .collect();
    let target = live.replace("</system>", &format!("{many}</system>"));
    let capped = own_access_after(&live, &target).await.unwrap();
    assert_eq!(capped["accounts_changed"].as_array().unwrap().len(), 100);
    assert_eq!(capped["total"], 130);
}

#[tokio::test]
async fn the_plan_lists_changed_accounts_and_the_redactor_leaves_them_readable() {
    let live = account_config("", "", "x");
    let target = live
        .replace("<webgui>x", "<webgui>y")
        .replace("</system>", "<user><name>guest</name></user></system>");
    let device = mock(vec![
        (ep::CONFIG_BACKUPS, listing()),
        (
            ep::config_backup_download(OLDER).as_str(),
            Reply::Text(target),
        ),
        (
            ep::config_backup_download(NEWER).as_str(),
            Reply::Text(live),
        ),
        (
            ep::config_backup_diff(NEWER, OLDER).as_str(),
            Reply::Json(json!({"items": ["--- a", "+++ b"]})),
        ),
    ])
    .await;
    let plan = plan_config_revert(&device.client, &revert_args(OLDER, None, None))
        .await
        .unwrap();
    assert_eq!(plan["accounts_changed"], json!(["guest"]));
    assert_eq!(plan["web_access_changed"], true);
    let mut shown = plan.clone();
    mecmcp_redact::redact_json_value(&mut shown);
    assert_eq!(shown["accounts_changed"], json!(["guest"]));
    assert_eq!(shown["web_access_changed"], true);
}

// ---- reading the restore back ---------------------------------------------

/// `config_holding_own_key` with a top-level `<revision>` block.
fn with_revision(inner: &str) -> String {
    config_holding_own_key().replace(
        "</opnsense>",
        &format!("<revision>{inner}</revision>\n</opnsense>"),
    )
}

/// A device whose backup list shows `THIRD` after the revert.
async fn verifying_device(third_body: Option<String>) -> Mock {
    let older = with_revision("<time>1</time>");
    let mut routes = vec![
        (
            ep::CONFIG_BACKUPS.to_owned(),
            Reply::Sequence(std::sync::Mutex::new(vec![
                json!({"items": [{"id": NEWER}, {"id": OLDER}]}),
                json!({"items": [{"id": NEWER}, {"id": OLDER}]}),
                json!({"items": [{"id": THIRD}, {"id": NEWER}, {"id": OLDER}]}),
            ])),
        ),
        (ep::config_backup_download(OLDER), Reply::Text(older)),
        (
            ep::config_backup_download(NEWER),
            Reply::Text(config_holding_own_key()),
        ),
        (
            ep::config_backup_diff(NEWER, OLDER),
            Reply::Json(json!({"items": ["--- a", "+++ b"]})),
        ),
        (ep::config_backup_revert(OLDER), reverted()),
    ];
    if let Some(body) = third_body {
        routes.push((ep::config_backup_download(THIRD), Reply::Text(body)));
    }
    mock(
        routes
            .iter()
            .map(|(path, reply)| (path.as_str(), clone_reply(reply)))
            .collect(),
    )
    .await
}

fn clone_reply(reply: &Reply) -> Reply {
    match reply {
        Reply::Json(value) => Reply::Json(value.clone()),
        Reply::Text(text) => Reply::Text(text.clone()),
        Reply::Status(status) => Reply::Status(*status),
        Reply::Sequence(bodies) => {
            Reply::Sequence(std::sync::Mutex::new(bodies.lock().unwrap().clone()))
        }
    }
}

#[tokio::test]
async fn a_restore_that_reads_back_equal_is_verified_whatever_the_revision() {
    let restored = with_revision("<time>2</time><description>x</description>");
    let device = verifying_device(Some(restored)).await;
    let result = revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(NEWER)))
        .await
        .unwrap();
    assert_eq!(result["verified"], true);
}

#[tokio::test]
async fn a_reverted_answer_with_another_live_configuration_is_an_error() {
    let device = verifying_device(Some(config_holding_own_key().replace("root", "other"))).await;
    let error = revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(NEWER)))
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("answered reverted but its live configuration is not the requested backup"),
        "{error}"
    );
    assert_eq!(writes(&device).len(), 1);
}

#[tokio::test]
async fn a_restore_that_cannot_be_read_back_succeeds_unverified_with_a_note() {
    let device = verifying_device(None).await;
    let result = revert_config_backup(&device.client, &revert_args(OLDER, Some(true), Some(NEWER)))
        .await
        .unwrap();
    assert_eq!(result["status"], "reverted");
    assert_eq!(result["verified"], false);
    assert!(
        result["note"].as_str().unwrap().contains("Check"),
        "{result}"
    );
}

#[tokio::test]
async fn a_web_interface_change_needs_its_own_consent() {
    let older = config_holding_own_key().replace("<system>", "<system><webgui>y</webgui>");
    assert_ne!(older, config_holding_own_key());
    let device = revert_device(older, reverted()).await;
    let mut args = revert_args(OLDER, Some(true), Some(NEWER));
    for consent in [None, Some(false)] {
        args.allow_web_access_change = consent;
        let error = revert_config_backup(&device.client, &args)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("allow_web_access_change"),
            "{error}"
        );
        assert!(writes(&device).is_empty());
    }
    args.allow_web_access_change = Some(true);
    // The mock keeps serving the old configuration, so only the POST matters.
    let _ = revert_config_backup(&device.client, &args).await;
    assert_eq!(writes(&device).len(), 1);
}
