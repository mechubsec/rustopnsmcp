//! A token's write limit, end to end: over HTTP, where a call has a caller.
#![allow(clippy::unwrap_used)]

use super::confirm::tests::{DEVICE, Rig, rule, write_private};
use super::direct::tests::serve_firmware;
use mecmcp_audit::testutil::run_with_capture;
use mecmcp_auth::{KnownNames, ScopeSet, TokenStoreFile};
use rustopnsmcp_core::changeset::config_fingerprint;
use rustopnsmcp_core::tools::TOOL_NAMES;
use rustopnsmcp_core::write_limit::WriteLimit;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const CREATE: &str = "create_opnsense_change_set";
const APPROVE: &str = "approve_opnsense_change_set";
const APPLY: &str = "apply_opnsense_change_set";
const CANCEL: &str = "cancel_opnsense_change_set";
const CONFIRM: &str = "confirm_opnsense_change_set";
const WRITER: &[&str] = &[CREATE, APPLY, CANCEL, CONFIRM];
const DIRECT: &[&str] = &[
    "upgrade_opnsense_firmware",
    "revert_opnsense_config_backup",
    "update_opnsense_ids_rules",
];

/// The rig's server behind the real HTTP router, with its own token store.
pub(crate) struct HttpRig {
    pub(crate) tokens_file: PathBuf,
    pub(crate) store: Arc<TokenStoreFile<WriteLimit>>,
    address: SocketAddr,
    secrets: HashMap<String, String>,
    serving: tokio::task::JoinHandle<()>,
}

impl Drop for HttpRig {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

impl HttpRig {
    /// Mint `(name, tools, limit entries)` tokens and serve on a loopback port.
    #[allow(clippy::type_complexity)]
    pub(crate) async fn start(rig: &Rig, tokens: &[(&str, &[&str], Option<&[&str]>)]) -> HttpRig {
        let tokens_file = rig.dir.path().join("tokens.json");
        write_private(&tokens_file, r#"{"version":1,"tokens":[]}"#);
        let known = KnownNames {
            devices: None,
            tools: TOOL_NAMES,
        };
        let mut secrets = HashMap::new();
        for (name, tools, limit) in tokens {
            let grant = limit.map(|entries| {
                let entries: Vec<String> = entries.iter().map(|e| (*e).to_owned()).collect();
                WriteLimit::parse(&entries).unwrap()
            });
            let secret = TokenStoreFile::<WriteLimit>::add_with_options(
                &tokens_file,
                name,
                ScopeSet::Wildcard,
                ScopeSet::Allowlist(tools.iter().map(|t| (*t).to_owned()).collect()),
                None,
                grant,
                None,
                None,
                None,
                None,
                None,
                &known,
            )
            .unwrap();
            secrets.insert((*name).to_owned(), secret.expose_secret().to_owned());
        }
        let store = Arc::new(TokenStoreFile::<WriteLimit>::load(&tokens_file).unwrap());
        let mut server = rig.server.clone();
        server.options.token_store = Some(Arc::clone(&store));
        let plan = crate::http_transport::build_http_router(
            server,
            vec![],
            vec![],
            mecmcp_transport::LimitsConfig::default(),
            false,
            false,
            tokio_util::sync::CancellationToken::new(),
        )
        .unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let serving = tokio::spawn(async move {
            let _ =
                mecmcp_transport::serve_router(plan, address, None, Duration::from_secs(1)).await;
        });
        let mut attempts = 0;
        while tokio::net::TcpStream::connect(address).await.is_err() {
            attempts += 1;
            assert!(attempts < 100, "router never listened");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        HttpRig {
            tokens_file,
            store,
            address,
            secrets,
            serving,
        }
    }

    /// One `POST /mcp`; returns the session id and the JSON-RPC reply, if any.
    async fn post(&self, token: &str, session: &str, message: Value) -> (String, Value) {
        let body = message.to_string();
        let session_header = if session.is_empty() {
            String::new()
        } else {
            format!("Mcp-Session-Id: {session}\r\n")
        };
        // HTTP/1.0, so the reply is not chunked and ends when the socket closes.
        let request = format!(
            "POST /mcp HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             {session_header}Content-Length: {}\r\n\r\n{body}",
            self.secrets[token],
            body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(self.address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status = head.split_whitespace().nth(1).unwrap();
        assert!(status.starts_with('2'), "{raw}");
        let session = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
            .map(|(_, value)| value.trim().to_owned())
            .unwrap_or_default();
        let reply = body
            .lines()
            .map(|line| line.strip_prefix("data:").unwrap_or(line))
            .find_map(|line| {
                serde_json::from_str::<Value>(line.trim())
                    .ok()
                    .filter(|value| value.get("id").is_some())
            })
            .unwrap_or(Value::Null);
        (session, reply)
    }

    /// Call a tool as `token`; the same shape as [`Rig::call`].
    pub(crate) async fn call(
        &self,
        token: &str,
        tool: &str,
        arguments: Value,
    ) -> (bool, Value, String) {
        let (session, _) = self
            .post(
                token,
                "",
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"}}}),
            )
            .await;
        self.post(
            token,
            &session,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await;
        let (_, reply) = self
            .post(
                token,
                &session,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": tool, "arguments": arguments}}),
            )
            .await;
        let result = &reply["result"];
        assert!(result.is_object(), "{tool}: {reply}");
        let text: String = result["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|block| block["text"].as_str())
            .collect();
        let json = text
            .find('{')
            .and_then(|start| {
                serde_json::Deserializer::from_str(&text[start..])
                    .into_iter::<Value>()
                    .next()
            })
            .and_then(Result::ok)
            .unwrap_or(Value::Null);
        (result["isError"] == true, json, text)
    }
}

/// A rig holding the rules `mine` and `other`, and the limit `update rule <mine>`.
async fn two_rules() -> (Rig, String, String, String) {
    let rig = Rig::new(true).await;
    let mine = rig.device.add_rule(rule("original"));
    let other = rig.device.add_rule(rule("theirs"));
    let entry = format!("update rule {mine}");
    (rig, mine, other, entry)
}

async fn create_args(rig: &Rig, uuids: &[&str]) -> Value {
    let client = rig.server.client_for(DEVICE).unwrap();
    let actions: Vec<Value> = uuids
        .iter()
        .map(|uuid| {
            json!({"operation": "update", "resource": "rule", "uuid": uuid,
                "body": {"description": "changed"}})
        })
        .collect();
    json!({"device": DEVICE, "actions": actions,
        "expected_fingerprint": config_fingerprint(&client).await.unwrap()})
}

/// The `apply` arguments for what `create` returned.
fn apply_args(created: &Value, window_mins: u32) -> Value {
    json!({"device": DEVICE, "change_set_id": created["change_set_id"],
        "expected_digest": created["plan_digest"],
        "expected_fingerprint": created["expected_fingerprint"],
        "confirm_timeout_mins": window_mins})
}

#[tokio::test(flavor = "multi_thread")]
async fn create_outside_the_limit_is_refused_and_stores_nothing() {
    let (rig, mine, other, entry) = two_rules().await;
    let http = HttpRig::start(&rig, &[("limited", WRITER, Some(&[&entry]))]).await;
    let (is_error, _, text) = http
        .call("limited", CREATE, create_args(&rig, &[&mine, &other]).await)
        .await;
    assert!(
        is_error && text.contains("action 2") && text.contains("write limit"),
        "{text}"
    );
    assert!(rig.server.coordinator.change_sets().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn create_inside_the_limit_is_accepted() {
    let (rig, mine, _, entry) = two_rules().await;
    let http = HttpRig::start(&rig, &[("limited", WRITER, Some(&[&entry]))]).await;
    let (is_error, _, text) = http
        .call("limited", CREATE, create_args(&rig, &[&mine]).await)
        .await;
    assert!(!is_error, "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_without_a_limit_may_write_both() {
    let (rig, mine, other, _) = two_rules().await;
    let http = HttpRig::start(&rig, &[("free", WRITER, None)]).await;
    let (is_error, _, text) = http
        .call("free", CREATE, create_args(&rig, &[&mine, &other]).await)
        .await;
    assert!(!is_error, "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn approve_outside_the_callers_limit_is_refused() {
    let (rig, mine, other, entry) = two_rules().await;
    let http = HttpRig::start(
        &rig,
        &[
            ("first", WRITER, None),
            ("second", WRITER, None),
            ("limited", &[APPROVE], Some(&[&entry])),
        ],
    )
    .await;
    for (creator, uuid, expected) in [
        ("first", &other, "write limit"),
        ("second", &mine, "nothing to approve"),
    ] {
        let (is_error, created, text) = http
            .call(creator, CREATE, create_args(&rig, &[uuid]).await)
            .await;
        assert!(!is_error, "{text}");
        let (is_error, _, text) = http
            .call(
                "limited",
                APPROVE,
                json!({"device": DEVICE, "change_set_id": created["change_set_id"],
                    "expected_digest": created["plan_digest"]}),
            )
            .await;
        assert!(is_error && text.contains(expected), "{creator}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_outside_the_callers_limit_is_refused_before_the_device() {
    let (rig, _, other, entry) = two_rules().await;
    let http = HttpRig::start(
        &rig,
        &[("free", WRITER, None), ("limited", WRITER, Some(&[&entry]))],
    )
    .await;
    let (is_error, created, text) = http
        .call("free", CREATE, create_args(&rig, &[&other]).await)
        .await;
    assert!(!is_error, "{text}");
    rig.device.seen.lock().unwrap().clear();
    let (is_error, _, text) = http.call("limited", APPLY, apply_args(&created, 0)).await;
    assert!(is_error && text.contains("write limit"), "{text}");
    assert!(rig.device.seen.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_device_policy_still_applies_to_a_limited_token() {
    let (rig, mine, _, _) = two_rules().await;
    let inventory = std::fs::read_to_string(&rig.registry_file).unwrap();
    write_private(
        &rig.registry_file,
        &inventory.replace(r#"["create","update","delete"]"#, r#"["create rule"]"#),
    );
    let (failed, _, text) = rig.call("reload_devices", json!({})).await;
    assert!(!failed, "{text}");
    let http = HttpRig::start(&rig, &[("limited", WRITER, Some(&["update rule"]))]).await;
    let (is_error, _, text) = http
        .call("limited", CREATE, create_args(&rig, &[&mine]).await)
        .await;
    assert!(is_error && text.contains("devices.json"), "{text}");
}

fn confirmed_direct_commits() -> [(&'static str, Value); 3] {
    [
        (
            DIRECT[0],
            json!({"device": DEVICE, "action": "update", "confirm": true,
                "expected_target": "26.7.5_1"}),
        ),
        (
            DIRECT[1],
            json!({"device": DEVICE, "backup": "config-1.xml", "confirm": true,
                "expected_newest_backup": "config-2.xml"}),
        ),
        (DIRECT[2], json!({"device": DEVICE, "confirm": true})),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limited_token_cannot_direct_commit() {
    let rig = Rig::new_with(true, true).await;
    let http = HttpRig::start(&rig, &[("limited", DIRECT, Some(&["update"]))]).await;
    for (tool, arguments) in confirmed_direct_commits() {
        let (is_error, _, text) = http.call("limited", tool, arguments).await;
        assert!(is_error && text.contains("write limit"), "{tool}: {text}");
    }
    assert!(rig.device.seen.lock().unwrap().is_empty());
}

#[test]
fn a_change_set_waived_by_lab_mode_says_so_in_its_audit_record() {
    let mut id = String::new();
    let captured = run_with_capture(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        id = runtime.block_on(async {
            let (rig, uuid, _, _) = two_rules().await;
            let args = create_args(&rig, &[&uuid]).await;
            let (is_error, body, text) = rig.call(CREATE, args).await;
            assert!(!is_error, "{text}");
            body["change_set_id"].as_str().unwrap().to_owned()
        });
    });
    assert!(captured.contains("approval_waiver=lab-mode"), "{captured}");
    assert!(
        captured.contains(&format!("change_set_id={id}")),
        "{captured}"
    );
}

#[test]
fn a_refused_direct_commit_is_audited_with_the_reason() {
    let captured = run_with_capture(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let rig = Rig::new_with(true, true).await;
            let http = HttpRig::start(&rig, &[("limited", DIRECT, Some(&["update"]))]).await;
            let (tool, arguments) = confirmed_direct_commits()[2].clone();
            http.call("limited", tool, arguments).await;
        });
    });
    assert!(captured.contains("result=denied"), "{captured}");
    assert!(captured.contains("reason=token_write_limit"), "{captured}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limited_token_may_still_plan_a_direct_commit() {
    let rig = Rig::new_with(true, true).await;
    serve_firmware(&rig.device);
    let http = HttpRig::start(&rig, &[("limited", DIRECT, Some(&["update"]))]).await;
    let (is_error, _, text) = http
        .call(
            "limited",
            DIRECT[0],
            json!({"device": DEVICE, "action": "check"}),
        )
        .await;
    assert!(!is_error, "{text}");
}

/// A limited token renames `mine` under a confirm window of `window_mins`.
async fn renamed_in_a_window(window_mins: u32) -> (Rig, HttpRig, String, Value) {
    let (rig, mine, _, entry) = two_rules().await;
    let http = HttpRig::start(&rig, &[("limited", WRITER, Some(&[&entry]))]).await;
    let (is_error, created, text) = http
        .call("limited", CREATE, create_args(&rig, &[&mine]).await)
        .await;
    assert!(!is_error, "{text}");
    let (is_error, applied, text) = http
        .call("limited", APPLY, apply_args(&created, window_mins))
        .await;
    assert!(!is_error, "{text}");
    assert_eq!(applied["state"], "applied_pending_confirm", "{text}");
    assert_eq!(rig.device.description_of(&mine).as_deref(), Some("changed"));
    (rig, http, mine, created)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limited_token_can_cancel_its_open_window_and_it_reverts() {
    let (rig, http, mine, created) = renamed_in_a_window(5).await;
    let (is_error, _, text) = http
        .call(
            "limited",
            CANCEL,
            json!({"device": DEVICE, "change_set_id": created["change_set_id"]}),
        )
        .await;
    assert!(!is_error, "{text}");
    assert_eq!(
        rig.device.description_of(&mine).as_deref(),
        Some("original")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_window_of_a_limited_token_reverts() {
    let (rig, _http, mine, created) = renamed_in_a_window(1).await;
    rig.wait_for_state(
        created["change_set_id"].as_str().unwrap(),
        mecmcp_changeset::ChangeSetState::Failed,
    )
    .await;
    assert_eq!(
        rig.device.description_of(&mine).as_deref(),
        Some("original")
    );
}

const KNOWN: KnownNames<'static> = KnownNames {
    devices: None,
    tools: TOOL_NAMES,
};

/// `limited` plans an update of its own rule under `limit` = that rule, and
/// `free` is there to apply it.
async fn planned_by_limited() -> (Rig, HttpRig, Value) {
    let (rig, mine, _, entry) = two_rules().await;
    let http = HttpRig::start(
        &rig,
        &[("limited", WRITER, Some(&[&entry])), ("free", WRITER, None)],
    )
    .await;
    let (is_error, created, text) = http
        .call("limited", CREATE, create_args(&rig, &[&mine]).await)
        .await;
    assert!(!is_error, "{text}");
    rig.device.seen.lock().unwrap().clear();
    (rig, http, created)
}

/// Replace `limited`'s limit on disk with one that no longer covers the plan.
fn narrow(http: &HttpRig) {
    let limit = WriteLimit::parse(&["delete rule".to_owned()]).unwrap();
    TokenStoreFile::<WriteLimit>::set_scopes(
        &http.tokens_file,
        "limited",
        None,
        None,
        Some(limit),
        &KNOWN,
    )
    .unwrap();
}

fn revoke_limited(http: &HttpRig) {
    assert!(TokenStoreFile::<WriteLimit>::revoke(&http.tokens_file, "limited", &KNOWN).unwrap());
}

/// Revoke `limited` and mint an unlimited token under the same name.
fn replace_limited(http: &HttpRig) {
    revoke_limited(http);
    TokenStoreFile::<WriteLimit>::add_with_options(
        &http.tokens_file,
        "limited",
        ScopeSet::Wildcard,
        ScopeSet::Wildcard,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        &KNOWN,
    )
    .unwrap();
}

/// `free` applies; the refusal reaches it whole, and nothing happened.
async fn assert_apply_refused(rig: &Rig, http: &HttpRig, created: &Value, message: &str) {
    let (is_error, _, text) = http.call("free", APPLY, apply_args(created, 0)).await;
    assert!(is_error, "{text}");
    assert!(
        text.contains(message) && !text.contains("[REDACTED]"),
        "{text}"
    );
    assert!(rig.device.seen.lock().unwrap().is_empty());
    let id = created["change_set_id"].as_str().unwrap();
    assert_eq!(
        rig.state_of(id).await,
        mecmcp_changeset::ChangeSetState::Approved
    );
}

async fn assert_apply_works(http: &HttpRig, created: &Value) {
    let (is_error, applied, text) = http.call("free", APPLY, apply_args(created, 0)).await;
    assert!(!is_error, "{text}");
    assert_eq!(applied["state"], "applied", "{text}");
}

const GONE: &str = "apply refused: the creator of this change set is gone, expired or was not \
                    recorded; plan it again";
const NARROWED: &str = "is outside the write limit of the creator of this change set";

#[tokio::test(flavor = "multi_thread")]
async fn apply_works_while_the_creator_covers_the_plan() {
    let (_rig, http, created) = planned_by_limited().await;
    assert_apply_works(&http, &created).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_is_refused_after_the_creator_is_narrowed() {
    let (rig, http, created) = planned_by_limited().await;
    narrow(&http);
    http.store.reload().unwrap();
    assert_apply_refused(&rig, &http, &created, NARROWED).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_is_refused_after_the_creator_is_revoked() {
    let (rig, http, created) = planned_by_limited().await;
    revoke_limited(&http);
    http.store.reload().unwrap();
    assert_apply_refused(&rig, &http, &created, GONE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_is_refused_after_revoke_and_add_under_the_same_name() {
    let (rig, http, created) = planned_by_limited().await;
    replace_limited(&http);
    http.store.reload().unwrap();
    assert_apply_refused(&rig, &http, &created, GONE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_works_after_the_creator_is_rotated() {
    let (_rig, http, created) = planned_by_limited().await;
    TokenStoreFile::<WriteLimit>::rotate(&http.tokens_file, "limited", &KNOWN).unwrap();
    http.store.reload().unwrap();
    assert_apply_works(&http, &created).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_reload_keeps_the_previous_limits() {
    let (rig, http, created) = planned_by_limited().await;
    narrow(&http);
    http.store.reload().unwrap();
    write_private(
        &http.tokens_file,
        r#"{"version":1,"tokens":[{"name":"bad"}]}"#,
    );
    assert!(http.store.reload().is_err());
    assert_apply_refused(&rig, &http, &created, NARROWED).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limited_token_can_confirm_its_own_open_window() {
    let (rig, http, mine, created) = renamed_in_a_window(5).await;
    let (is_error, _, text) = http
        .call(
            "limited",
            CONFIRM,
            json!({"device": DEVICE, "operation_id": created["change_set_id"]}),
        )
        .await;
    assert!(!is_error, "{text}");
    let id = created["change_set_id"].as_str().unwrap();
    assert_eq!(
        rig.state_of(id).await,
        mecmcp_changeset::ChangeSetState::Applied
    );
    assert_eq!(rig.device.description_of(&mine).as_deref(), Some("changed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_replaced_during_create_does_not_inherit_the_plan() {
    let (rig, mine, _, entry) = two_rules().await;
    let http = HttpRig::start(
        &rig,
        &[("limited", WRITER, Some(&[&entry])), ("free", WRITER, None)],
    )
    .await;
    let arguments = create_args(&rig, &[&mine]).await;
    rig.device.seen.lock().unwrap().clear();
    rig.device.search_delay_ms.store(500, Ordering::SeqCst);
    let replace_mid_create = async {
        while rig.device.seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        replace_limited(&http);
        http.store.reload().unwrap();
    };
    let ((is_error, created, text), ()) =
        tokio::join!(http.call("limited", CREATE, arguments), replace_mid_create);
    assert!(!is_error, "{text}");
    rig.device.search_delay_ms.store(0, Ordering::SeqCst);
    rig.device.seen.lock().unwrap().clear();
    assert_apply_refused(&rig, &http, &created, GONE).await;
}
