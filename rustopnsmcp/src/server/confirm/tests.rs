//! The confirm window against a stateful mock device over TLS.
//!
//! One minute of window is one second here, and a failed revert is retried
//! after 100 ms, so no test waits for real minutes. The mock keeps filter
//! rules by UUID and speaks the paths the client uses.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::server::ServerOptions;
use mecmcp_changeset::{PreviewRecord, change_set_digest, preview_digest};
use rmcp::ServiceExt as _;
use rmcp::model::CallToolRequestParams;
use rustopnsmcp_core::changeset::{actions_for, config_fingerprint};
use rustopnsmcp_core::inventory::DeviceRegistry;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

pub(crate) const DEVICE: &str = "fw-1";
pub(crate) const OWNER: &str = "unknown"; // the principal of a call with no token (stdio)

// ---- the mock device ------------------------------------------------------

#[derive(Default)]
pub(crate) struct DeviceState {
    pub(crate) rules: Mutex<std::collections::BTreeMap<String, Value>>,
    pub(crate) next_uuid: AtomicUsize,
    /// Every request answers 503: the device cannot be reached.
    pub(crate) down: AtomicBool,
    /// The next filter `apply` reports failure, once.
    pub(crate) fail_next_apply: AtomicBool,
    /// The next `addRule` lands, but its answer is lost, once.
    pub(crate) lose_next_add_answer: AtomicBool,
    /// `setRule` takes this long to answer, in milliseconds.
    pub(crate) set_rule_delay_ms: AtomicUsize,
    /// `search_rule` takes this long to answer, in milliseconds.
    pub(crate) search_delay_ms: AtomicUsize,
    /// Replies by path, for endpoints the filter-rule mock does not speak.
    pub(crate) canned: Mutex<std::collections::HashMap<String, Value>>,
    /// `(method, path)` of every request.
    pub(crate) seen: Mutex<Vec<(String, String)>>,
}

impl DeviceState {
    pub(crate) fn uuid(&self) -> String {
        let number = self.next_uuid.fetch_add(1, Ordering::SeqCst) + 1;
        format!("00000000-0000-4000-8000-{number:012}")
    }

    pub(crate) fn add_rule(&self, fields: Value) -> String {
        let uuid = self.uuid();
        self.rules.lock().unwrap().insert(uuid.clone(), fields);
        uuid
    }

    pub(crate) fn descriptions(&self) -> Vec<String> {
        let mut found: Vec<String> = self
            .rules
            .lock()
            .unwrap()
            .values()
            .map(|rule| rule["description"].as_str().unwrap().to_owned())
            .collect();
        found.sort();
        found
    }

    pub(crate) fn description_of(&self, uuid: &str) -> Option<String> {
        self.rules
            .lock()
            .unwrap()
            .get(uuid)
            .map(|rule| rule["description"].as_str().unwrap().to_owned())
    }

    pub(crate) fn can(&self, path: &str, reply: Value) {
        self.canned.lock().unwrap().insert(path.to_owned(), reply);
    }

    pub(crate) fn requests_to(&self, suffix: &str) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, path)| path.contains(suffix))
            .count()
    }

    pub(crate) fn writes(&self) -> usize {
        ["/setRule/", "/addRule", "/delRule/"]
            .iter()
            .map(|path| self.requests_to(path))
            .sum()
    }

    pub(crate) fn answer(&self, path: &str, body: &Value) -> (u16, Value) {
        if self.down.load(Ordering::SeqCst) {
            return (503, json!({"errorMessage": "down"}));
        }
        if let Some(reply) = self.canned.lock().unwrap().get(path) {
            return (200, reply.clone());
        }
        let rules = || self.rules.lock().unwrap();
        match path {
            "/api/firewall/filter/search_rule" => {
                let rows: Vec<Value> = rules()
                    .iter()
                    .map(|(uuid, fields)| {
                        let mut row = fields.clone();
                        row["uuid"] = uuid.clone().into();
                        row
                    })
                    .collect();
                let count = rows.len();
                (
                    200,
                    json!({"rows": rows, "rowCount": count, "total": count, "current": 1}),
                )
            }
            // Every other governed collection is empty.
            _ if ResourceKind::ALL
                .iter()
                .any(|kind| kind.spec().search == path) =>
            {
                (
                    200,
                    json!({"rows": [], "rowCount": 0, "total": 0, "current": 1}),
                )
            }
            "/api/firewall/filter/addRule" => {
                let uuid = self.add_rule(body["rule"].clone());
                if self.lose_next_add_answer.swap(false, Ordering::SeqCst) {
                    return (503, json!({"errorMessage": "lost"}));
                }
                (200, json!({"result": "saved", "uuid": uuid}))
            }
            "/api/firewall/filter/apply" => {
                if self.fail_next_apply.swap(false, Ordering::SeqCst) {
                    return (200, json!({"status": "failed"}));
                }
                (200, json!({"status": "ok"}))
            }
            _ => {
                if let Some(uuid) = path.strip_prefix("/api/firewall/filter/getRule/") {
                    return match rules().get(uuid) {
                        Some(fields) => (200, json!({"rule": fields})),
                        None => (200, json!([])),
                    };
                }
                if let Some(uuid) = path.strip_prefix("/api/firewall/filter/setRule/") {
                    let mut rules = rules();
                    let Some(rule) = rules.get_mut(uuid) else {
                        return (200, json!({"result": "failed"}));
                    };
                    for (key, value) in body["rule"].as_object().unwrap() {
                        rule[key] = value.clone();
                    }
                    return (200, json!({"result": "saved"}));
                }
                if let Some(uuid) = path.strip_prefix("/api/firewall/filter/delRule/") {
                    let removed = rules().remove(uuid).is_some();
                    return (
                        200,
                        json!({"result": if removed { "deleted" } else { "not found" }}),
                    );
                }
                (404, json!({"errorMessage": "Endpoint not found"}))
            }
        }
    }
}

/// Start the mock; returns its state, the TLS port and the CA certificate.
pub(crate) async fn start_mock() -> (Arc<DeviceState>, u16, String) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key_der)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(DeviceState::default());
    let shared = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, state) = (acceptor.clone(), Arc::clone(&shared));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && tls.read_exact(&mut byte).await.is_ok() {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                let _ = tls.read_exact(&mut body).await;
                let mut words = head.split_whitespace();
                let method = words.next().unwrap_or_default().to_owned();
                let path = words.next().unwrap_or_default().to_owned();
                state.seen.lock().unwrap().push((method, path.clone()));
                if ["/setRule/", "/firmware/", "/revertBackup/"]
                    .iter()
                    .any(|slow| path.contains(slow))
                {
                    let delay = state.set_rule_delay_ms.load(Ordering::SeqCst) as u64;
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                if path.ends_with("/search_rule") {
                    let delay = state.search_delay_ms.load(Ordering::SeqCst) as u64;
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (status, reply) = state.answer(&path, &body);
                // A string reply is a raw body, such as a config.xml download.
                let text = match &reply {
                    Value::String(raw) => raw.clone(),
                    other => other.to_string(),
                };
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });
    (state, port, cert.pem())
}

// ---- the rig ---------------------------------------------------------------

pub(crate) fn write_private(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

pub(crate) struct Rig {
    pub(crate) server: OpnsenseServer,
    pub(crate) client: rmcp::service::RunningService<rmcp::RoleClient, ()>,
    pub(crate) device: Arc<DeviceState>,
    pub(crate) dir: tempfile::TempDir,
    pub(crate) registry_file: PathBuf,
    /// Whether the server runs with `--allow-direct-commit`.
    pub(crate) allow_direct_commit: bool,
    /// The recorder both the coordinator and the server are given.
    pub(crate) evidence: Option<Arc<mecmcp_audit::recorder::EvidenceRecorder>>,
}

impl Rig {
    /// A new server on the same device and state file, as after a restart.
    /// The old server must be dropped first so the state file is free.
    pub(crate) fn restart(
        self,
        state_file_configured: bool,
    ) -> impl std::future::Future<Output = Rig> {
        let Rig {
            device,
            dir,
            registry_file,
            server,
            client,
            allow_direct_commit,
            evidence,
        } = self;
        async move {
            client.cancel().await.unwrap();
            // The state file is free once every clone of the server is gone.
            let coordinator = Arc::clone(&server.coordinator);
            drop(server);
            while Arc::strong_count(&coordinator) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(coordinator);
            Rig::build(
                device,
                dir,
                registry_file,
                state_file_configured,
                allow_direct_commit,
                evidence,
            )
            .await
        }
    }

    pub(crate) async fn new(state_file_configured: bool) -> Rig {
        Rig::new_with(state_file_configured, false).await
    }

    /// A rig whose server runs with `--allow-direct-commit` as given.
    pub(crate) async fn new_with(state_file_configured: bool, allow_direct_commit: bool) -> Rig {
        Rig::new_recording(state_file_configured, allow_direct_commit, None).await
    }

    pub(crate) async fn new_recording(
        state_file_configured: bool,
        allow_direct_commit: bool,
        evidence: Option<Arc<mecmcp_audit::recorder::EvidenceRecorder>>,
    ) -> Rig {
        let (device, port, ca_pem) = start_mock().await;
        let dir = tempfile::tempdir().unwrap();
        let (ca, key, secret) = (
            dir.path().join("ca.pem"),
            dir.path().join("key"),
            dir.path().join("secret"),
        );
        write_private(&ca, &ca_pem);
        write_private(&key, "test-key");
        write_private(&secret, "test-secret");
        let registry_file = dir.path().join("devices.json");
        write_private(
            &registry_file,
            &json!({ "version": 1, "policy": { "allow": ["create", "update", "delete"] },
                "devices": { DEVICE: {
                "endpoint": format!("https://localhost:{port}"),
                "api_key_file": key, "api_secret_file": secret, "ca_pem_path": ca } } })
            .to_string(),
        );
        Rig::build(
            device,
            dir,
            registry_file,
            state_file_configured,
            allow_direct_commit,
            evidence,
        )
        .await
    }

    pub(crate) async fn build(
        device: Arc<DeviceState>,
        dir: tempfile::TempDir,
        registry_file: PathBuf,
        state_file_configured: bool,
        allow_direct_commit: bool,
        evidence: Option<Arc<mecmcp_audit::recorder::EvidenceRecorder>>,
    ) -> Rig {
        let registry = Arc::new(DeviceRegistry::load(&registry_file).unwrap());
        let state_file = dir.path().join("state.json");
        let coordinator = crate::changeset_state::build_coordinator_with(
            state_file_configured.then_some(state_file.as_path()),
            Duration::from_secs(3600),
            true,
            None,
            evidence.clone(),
        )
        .unwrap();
        let options = ServerOptions {
            confirm: ConfirmOptions {
                state_file_configured,
                minute: Duration::from_secs(1),
                retry: Duration::from_millis(100),
                firmware_settle: Duration::from_millis(500),
                ..ConfirmOptions::default()
            },
            direct_commit: mecmcp_audit::DirectCommitPolicy::new(allow_direct_commit),
            device_leases: Some(crate::startup::device_leases(&dir.path().join("leases")).unwrap()),
            evidence: evidence.clone(),
            ..ServerOptions::default()
        };
        let server = OpnsenseServer::new(registry, options, coordinator).unwrap();
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let serving = server.clone();
        tokio::spawn(async move {
            let running = serving.serve(tokio::io::split(server_io)).await.unwrap();
            let _ = running.waiting().await;
        });
        let client = ().serve(tokio::io::split(client_io)).await.unwrap();
        Rig {
            server,
            client,
            device,
            dir,
            registry_file,
            allow_direct_commit,
            evidence,
        }
    }

    /// Another process's handle on the same lease directory.
    pub(crate) fn other_holder(&self) -> mecmcp_device::FlockDeviceLock {
        mecmcp_device::FlockDeviceLock::with_timing(
            self.dir.path().join("leases"),
            Duration::ZERO,
            Duration::from_millis(10),
        )
        .unwrap()
    }

    /// Call a tool; returns `(is_error, first JSON value in the text or Null, text)`.
    pub(crate) async fn call(&self, tool: &'static str, arguments: Value) -> (bool, Value, String) {
        let Value::Object(arguments) = arguments else {
            panic!("arguments must be an object");
        };
        let result = self
            .client
            .call_tool(CallToolRequestParams::new(tool).with_arguments(arguments))
            .await
            .unwrap();
        let text: String = result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|text| text.text.clone()))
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
        (result.is_error == Some(true), json, text)
    }

    /// Plan, approve (lab-mode waiver) and return a change set over `mutations`.
    pub(crate) async fn plan(&self, mutations: Vec<StagedMutation>) -> Planned {
        self.plan_as(OWNER, mutations).await
    }

    /// [`Self::plan`] for another owner: one pending change set each.
    pub(crate) async fn plan_as(&self, owner: &str, mutations: Vec<StagedMutation>) -> Planned {
        let client = self.server.client_for(DEVICE).unwrap();
        let preimage = Preimage::capture(&client, &mutations).await.unwrap();
        let actions = actions_for(&mutations, &preimage);
        let stored: Vec<Value> = actions
            .iter()
            .map(|action| serde_json::to_value(action).unwrap())
            .collect();
        let fingerprint = config_fingerprint(&client).await.unwrap();
        let digest = change_set_digest(owner, DEVICE, &fingerprint, &stored).unwrap();
        let record = ChangeSetRecord {
            id: crate::changeset_state::new_change_set_id(),
            owner: owner.to_owned(),
            owner_subject: None,
            owner_verified: false,
            device: DEVICE.to_owned(),
            expected_candidate_fingerprint: fingerprint.clone(),
            actions: stored,
            digest: digest.clone(),
            state: ChangeSetState::Planned,
            approver: None,
            approval: None,
            expires_at_unix: unix_seconds_now() + 3600,
            operation_id: None,
            policy_signature: String::new(),
            targets: Vec::new(),
            preview: Some(PreviewRecord {
                digest: preview_digest("preview"),
                artifact: "preview".to_owned(),
                job_id: None,
            }),
            task_id: None,
            apply_without_handle: false,
        };
        let id = record.id.clone();
        self.server
            .coordinator
            .insert_change_set(record)
            .await
            .unwrap();
        self.server
            .coordinator
            .waive_if_lab_mode(
                id.clone(),
                DEVICE.to_owned(),
                owner.to_owned(),
                digest.clone(),
            )
            .await
            .unwrap();
        Planned {
            id,
            digest,
            fingerprint,
        }
    }

    pub(crate) async fn apply(
        &self,
        planned: &Planned,
        confirm_timeout_mins: Option<u32>,
    ) -> (bool, Value, String) {
        let mut arguments = json!({
            "device": DEVICE,
            "change_set_id": planned.id,
            "expected_digest": planned.digest,
            "expected_fingerprint": planned.fingerprint,
        });
        if let Some(mins) = confirm_timeout_mins {
            arguments["confirm_timeout_mins"] = mins.into();
        }
        self.call("apply_opnsense_change_set", arguments).await
    }

    pub(crate) async fn state_of(&self, id: &str) -> ChangeSetState {
        self.server
            .coordinator
            .change_set(id, DEVICE)
            .await
            .unwrap()
            .state
    }

    pub(crate) async fn wait_for_state(&self, id: &str, wanted: ChangeSetState) {
        for _ in 0..200 {
            if self.state_of(id).await == wanted {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "{id} never became {wanted:?}; it is {:?}",
            self.state_of(id).await
        );
    }
}

pub(crate) struct Planned {
    pub(crate) id: String,
    pub(crate) digest: String,
    pub(crate) fingerprint: String,
}

pub(crate) fn rule(description: &str) -> Value {
    json!({"description": description, "action": "pass", "interface": "lan"})
}

pub(crate) fn rename(uuid: &str, description: &str) -> StagedMutation {
    StagedMutation::update(
        ResourceKind::Rule,
        uuid,
        json!({ "description": description }),
    )
}

pub(crate) async fn rig_with_one_rule() -> (Rig, String) {
    let rig = Rig::new(true).await;
    let uuid = rig.device.add_rule(rule("original"));
    (rig, uuid)
}

// ---- window resolution -----------------------------------------------------

fn options(state_file_configured: bool) -> ConfirmOptions {
    ConfirmOptions {
        state_file_configured,
        ..ConfirmOptions::default()
    }
}

#[test]
fn a_rule_gets_the_server_default_unless_the_caller_chooses() {
    let with_state = options(true);
    assert_eq!(
        resolve_window(ResourceKind::Rule, None, &with_state),
        Ok(Some(10))
    );
    assert_eq!(
        resolve_window(ResourceKind::Rule, Some(5), &with_state),
        Ok(Some(5))
    );
    assert_eq!(
        resolve_window(ResourceKind::Rule, Some(0), &with_state),
        Ok(None)
    );
    assert_eq!(
        resolve_window(ResourceKind::Rule, Some(1440), &with_state),
        Ok(Some(1440))
    );
    let error = resolve_window(ResourceKind::Rule, Some(1441), &with_state).unwrap_err();
    assert!(error.contains("between 1 and 1440"), "{error}");
}

#[test]
fn opting_out_needs_no_state_file_but_a_window_does() {
    let without_state = options(false);
    assert_eq!(
        resolve_window(ResourceKind::Rule, Some(0), &without_state),
        Ok(None)
    );
    for requested in [None, Some(5)] {
        let error = resolve_window(ResourceKind::Rule, requested, &without_state).unwrap_err();
        assert!(
            error.contains("--state-file") && error.contains("confirm_timeout_mins=0"),
            "{error}"
        );
    }
}

#[test]
fn only_rules_have_a_window() {
    let with_state = options(true);
    assert_eq!(
        resolve_window(ResourceKind::Alias, None, &with_state),
        Ok(None)
    );
    let error = resolve_window(ResourceKind::Alias, Some(5), &with_state).unwrap_err();
    assert!(error.contains("refused for alias"), "{error}");
    assert!(resolve_window(ResourceKind::Alias, Some(0), &with_state).is_err());
}

#[test]
fn a_window_survives_the_task_id_round_trip() {
    let window = Window {
        confirm_deadline_unix: 1_800_000_000,
        created: BTreeMap::from([(1, "uuid-a".to_owned())]),
        reverted: BTreeSet::new(),
        reverting: false,
        cancelled: false,
    };
    let encoded = window.task_id();
    assert_eq!(
        encoded,
        r#"{"confirm_deadline_unix":1800000000,"created":{"1":"uuid-a"}}"#
    );
    assert_eq!(serde_json::from_str::<Window>(&encoded).unwrap(), window);
}

// ---- the window on a device --------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_window_reverts_the_device_and_records_failed() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;

    let (is_error, body, text) = rig.apply(&planned, Some(1)).await;
    assert!(!is_error, "{text}");
    assert_eq!(body["state"], "applied_pending_confirm", "{text}");
    assert_eq!(body["operation_id"], planned.id.as_str());
    assert!(body["confirm_deadline_unix"].as_u64().unwrap() > unix_seconds_now());
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);

    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
    // One apply for the change, one for the revert.
    assert_eq!(rig.device.requests_to("/filter/apply"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_window_deletes_what_the_apply_created() {
    let rig = Rig::new(true).await;
    let planned = rig
        .plan(vec![StagedMutation::create(
            ResourceKind::Rule,
            rule("brand new"),
        )])
        .await;
    let (is_error, body, text) = rig.apply(&planned, Some(1)).await;
    assert!(!is_error, "{text}");
    assert_eq!(body["state"], "applied_pending_confirm");
    assert_eq!(rig.device.descriptions(), ["brand new"]);

    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert!(rig.device.descriptions().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn confirm_keeps_the_change_past_the_deadline() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    let (_, body, text) = rig.apply(&planned, Some(2)).await;
    assert_eq!(body["state"], "applied_pending_confirm", "{text}");

    let (is_error, body, text) = rig
        .call(
            "confirm_opnsense_change_set",
            json!({"device": DEVICE, "operation_id": planned.id}),
        )
        .await;
    assert!(!is_error, "{text}");
    assert_eq!(body["state"], "applied");
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applied);

    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applied);
    assert_eq!(rig.device.requests_to("/filter/apply"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_reverts_an_open_window_now() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    rig.apply(&planned, Some(5)).await;

    let (is_error, body, text) = rig
        .call(
            "cancel_opnsense_change_set",
            json!({"device": DEVICE, "change_set_id": planned.id}),
        )
        .await;
    assert!(!is_error, "{text}");
    assert_eq!(body["state"], "reverted");
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Failed);
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn confirm_after_the_lapse_is_refused() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    rig.apply(&planned, Some(1)).await;
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;

    let (is_error, _, text) = rig
        .call(
            "confirm_opnsense_change_set",
            json!({"device": DEVICE, "operation_id": planned.id}),
        )
        .await;
    assert!(
        is_error && text.contains("no open confirm window"),
        "{text}"
    );
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Failed);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_owner_or_approver_may_confirm_or_cancel_and_ids_must_be_known() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    rig.apply(&planned, Some(5)).await;

    let refused = rig
        .server
        .confirm_window(DEVICE, &planned.id, "mallory")
        .await
        .unwrap_err();
    assert!(refused.contains("owner or approver"), "{refused}");
    let refused = rig
        .server
        .cancel_window(DEVICE, &planned.id, "mallory")
        .await
        .unwrap()
        .unwrap_err();
    assert!(refused.contains("owner or approver"), "{refused}");
    // Nothing moved.
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));

    let unknown = rig
        .server
        .confirm_window(DEVICE, &"a".repeat(64), OWNER)
        .await
        .unwrap_err();
    assert!(unknown.contains("unknown change set"), "{unknown}");
    let other_device = rig
        .server
        .confirm_window("fw-2", &planned.id, OWNER)
        .await
        .unwrap_err();
    assert!(other_device.contains("unknown device"), "{other_device}");
}

#[tokio::test(flavor = "multi_thread")]
async fn confirm_and_cancel_racing_leave_exactly_one_winner_and_a_consistent_device() {
    for _ in 0..3 {
        let (rig, uuid) = rig_with_one_rule().await;
        let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
        rig.apply(&planned, Some(5)).await;
        // A slow revert gives the confirm every chance to land mid-revert.
        rig.device.set_rule_delay_ms.store(300, Ordering::SeqCst);

        let (cancelled, confirmed) = tokio::join!(
            rig.server.cancel_window(DEVICE, &planned.id, OWNER),
            rig.server.confirm_window(DEVICE, &planned.id, OWNER),
        );
        let cancel_won = matches!(cancelled, Some(Ok(_)));
        assert_ne!(
            confirmed.is_ok(),
            cancel_won,
            "{confirmed:?} / {cancelled:?}"
        );
        let (state, description) = if cancel_won {
            (ChangeSetState::Failed, "original")
        } else {
            (ChangeSetState::Applied, "changed")
        };
        assert_eq!(rig.state_of(&planned.id).await, state);
        assert_eq!(
            rig.device.description_of(&uuid).as_deref(),
            Some(description)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_revert_is_retried_and_shown_by_status_and_never_settled_early() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    let (_, body, _) = rig.apply(&planned, Some(1)).await;
    let deadline = body["confirm_deadline_unix"].as_u64().unwrap();
    // The change cut the server off from the device.
    rig.device.down.store(true, Ordering::SeqCst);

    let status = || async {
        rig.call(
            "get_opnsense_change_set_status",
            json!({"device": DEVICE, "change_set_id": planned.id}),
        )
        .await
        .1
    };
    let mut failing = Value::Null;
    for _ in 0..100 {
        failing = status().await;
        if failing["revert_failing"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(failing["revert_failing"], true, "{failing}");
    assert_eq!(failing["confirm_deadline_unix"], deadline);
    assert_eq!(failing["state"], "applying");
    assert!(
        failing["revert_error"]
            .as_str()
            .is_some_and(|error| error.starts_with("<untrusted-device-content"))
    );
    // Retried: more than one attempt reached the device.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);
    assert!(rig.device.requests_to("/setRule/") >= 3);

    rig.device.down.store(false, Ordering::SeqCst);
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
    assert_eq!(status().await["state"], "failed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revert_repeated_after_a_partial_one_does_not_recreate_twice() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig
        .plan(vec![StagedMutation::delete(
            ResourceKind::Rule,
            uuid.clone(),
        )])
        .await;
    let (_, body, text) = rig.apply(&planned, Some(1)).await;
    assert_eq!(body["state"], "applied_pending_confirm", "{text}");
    assert!(rig.device.descriptions().is_empty());
    // The re-create lands, then the commit call fails once.
    rig.device.fail_next_apply.store(true, Ordering::SeqCst);

    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(rig.device.descriptions(), ["original"]);
    assert_eq!(rig.device.requests_to("/addRule"), 1);
    assert_eq!(rig.device.requests_to("/filter/apply"), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_window_blocks_every_other_apply_on_the_device() {
    let (rig, uuid) = rig_with_one_rule().await;
    let other_uuid = rig.device.add_rule(rule("second"));
    let first = rig.plan(vec![rename(&uuid, "changed")]).await;
    rig.apply(&first, Some(5)).await;
    // Planned against the configuration the first apply left, so only the
    // open window stands in its way.
    let second = rig
        .plan_as("bob", vec![rename(&other_uuid, "also changed")])
        .await;

    let (is_error, _, text) = rig.apply(&second, Some(0)).await;
    assert!(is_error && text.contains("confirm window open"), "{text}");
    assert_eq!(rig.state_of(&second.id).await, ChangeSetState::Approved);
    assert_eq!(
        rig.device.description_of(&other_uuid).as_deref(),
        Some("second")
    );

    // Once the first is confirmed, the second goes through.
    rig.server
        .confirm_window(DEVICE, &first.id, OWNER)
        .await
        .unwrap();
    let (is_error, _, text) = rig.apply(&second, Some(0)).await;
    assert!(!is_error, "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_applies_on_one_device_do_not_both_proceed() {
    let (rig, uuid) = rig_with_one_rule().await;
    let other_uuid = rig.device.add_rule(rule("second"));
    let first = rig.plan(vec![rename(&uuid, "changed")]).await;
    let second = rig
        .plan_as("bob", vec![rename(&other_uuid, "also changed")])
        .await;
    // Slow writes keep the first apply in flight while the second claims.
    rig.device.set_rule_delay_ms.store(600, Ordering::SeqCst);

    let ((first_error, _, first_text), (second_error, _, second_text)) =
        tokio::join!(rig.apply(&first, Some(0)), rig.apply(&second, Some(0)));
    let refused = [first_error, second_error]
        .iter()
        .filter(|error| **error)
        .count();
    assert_eq!(refused, 1, "{first_text} / {second_text}");
    assert_eq!(rig.device.requests_to("/setRule/"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_state_file_a_window_is_refused_before_anything_is_written() {
    let rig = Rig::new(false).await;
    let uuid = rig.device.add_rule(rule("original"));
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;

    for requested in [None, Some(5)] {
        let (is_error, _, text) = rig.apply(&planned, requested).await;
        assert!(is_error && text.contains("--state-file"), "{text}");
    }
    assert_eq!(rig.device.writes(), 0);
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Approved);

    let (is_error, body, text) = rig.apply(&planned, Some(0)).await;
    assert!(!is_error, "{text}");
    assert_eq!(body["state"], "applied");
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_rules_take_a_window_and_an_alias_apply_has_none() {
    let rig = Rig::new(true).await;
    let planned = rig
        .plan(vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({"name": "a", "type": "host", "content": "192.0.2.1"}),
        )])
        .await;
    let (is_error, _, text) = rig.apply(&planned, Some(5)).await;
    assert!(is_error && text.contains("refused for alias"), "{text}");
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Approved);
}

// ---- restart ----------------------------------------------------------------

/// Leave a rule change applied on the device with a window open, as a server
/// that died mid-window would, and return the rig restarted on its state.
async fn restarted_with_open_window(deadline_offset: i64) -> (Rig, Planned, String) {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    // Claim and write the window by hand, so no timer runs in this process.
    let coordinator = &rig.server.coordinator;
    let claimed = coordinator
        .claim_change_set_for_apply(&planned.id, DEVICE, mecmcp_changeset::ApplyHandle::None)
        .await
        .unwrap();
    let window = Window {
        confirm_deadline_unix: unix_seconds_now().saturating_add_signed(deadline_offset),
        created: BTreeMap::new(),
        reverted: BTreeSet::new(),
        reverting: false,
        cancelled: false,
    };
    let mut pending = claimed;
    pending.task_id = Some(window.task_id());
    coordinator
        .update_change_set_from(ChangeSetState::Applying, pending)
        .await
        .unwrap();
    rig.device.rules.lock().unwrap().get_mut(&uuid).unwrap()["description"] = "changed".into();
    let rig = rig.restart(true).await;
    (rig, planned, uuid)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_before_the_deadline_resumes_the_window() {
    let (rig, planned, uuid) = restarted_with_open_window(3).await;
    rig.server.resume_after_restart().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));

    // The resumed window still lapses on time ...
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_window_can_still_be_confirmed() {
    let (rig, planned, uuid) = restarted_with_open_window(30).await;
    rig.server.resume_after_restart().await;
    rig.server
        .confirm_window(DEVICE, &planned.id, OWNER)
        .await
        .unwrap();
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applied);
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_after_the_deadline_reverts_at_once() {
    let (rig, planned, uuid) = restarted_with_open_window(-30).await;
    rig.server.resume_after_restart().await;
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
}

/// An interrupted apply: `Applying`, claimed, with no window.
async fn restarted_after_interrupted_apply(
    mutations: impl FnOnce(&str) -> Vec<StagedMutation>,
) -> (Rig, Planned, String) {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(mutations(&uuid)).await;
    rig.server
        .coordinator
        .claim_change_set_for_apply(&planned.id, DEVICE, mecmcp_changeset::ApplyHandle::None)
        .await
        .unwrap();
    let rig = rig.restart(true).await;
    (rig, planned, uuid)
}

async fn settled_within(rig: &Rig, id: &str, state: ChangeSetState) -> bool {
    for _ in 0..40 {
        if rig.state_of(id).await == state {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_apply_is_settled_only_when_the_device_still_matches_the_preimage() {
    // Nothing landed: every touched object matches its pre-image.
    let (rig, planned, _) =
        restarted_after_interrupted_apply(|uuid| vec![rename(uuid, "changed")]).await;
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);
    rig.server.resume_after_restart().await;
    assert!(settled_within(&rig, &planned.id, ChangeSetState::Failed).await);
    assert_eq!(rig.device.writes(), 0, "startup wrote to the device");

    // The write landed before the crash: the device no longer matches.
    let (rig, planned, uuid) =
        restarted_after_interrupted_apply(|uuid| vec![rename(uuid, "changed")]).await;
    rig.device.rules.lock().unwrap().get_mut(&uuid).unwrap()["description"] = "changed".into();
    rig.server.resume_after_restart().await;
    assert!(!settled_within(&rig, &planned.id, ChangeSetState::Failed).await);
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);

    // A create cannot be shown not to have landed.
    let (rig, planned, _) = restarted_after_interrupted_apply(|_| {
        vec![StagedMutation::create(ResourceKind::Rule, rule("new"))]
    })
    .await;
    rig.server.resume_after_restart().await;
    assert!(!settled_within(&rig, &planned.id, ChangeSetState::Failed).await);

    // The device cannot be read: left alone, and startup did not wait on it.
    let (rig, planned, _) =
        restarted_after_interrupted_apply(|uuid| vec![rename(uuid, "changed")]).await;
    rig.device.down.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(2), rig.server.resume_after_restart())
        .await
        .unwrap();
    assert!(!settled_within(&rig, &planned.id, ChangeSetState::Failed).await);
}

// ---- status -------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn status_shows_the_deadline_of_an_open_window_and_nothing_once_settled() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    let (_, applied, _) = rig.apply(&planned, Some(30)).await;
    let (_, status, text) = rig
        .call(
            "get_opnsense_change_set_status",
            json!({"device": DEVICE, "change_set_id": planned.id}),
        )
        .await;
    assert_eq!(
        status["confirm_deadline_unix"], applied["confirm_deadline_unix"],
        "{text}"
    );
    assert_eq!(status["revert_failing"], false);

    rig.server
        .confirm_window(DEVICE, &planned.id, OWNER)
        .await
        .unwrap();
    let (_, status, _) = rig
        .call(
            "get_opnsense_change_set_status",
            json!({"device": DEVICE, "change_set_id": planned.id}),
        )
        .await;
    assert!(status.get("confirm_deadline_unix").is_none(), "{status}");
}

#[test]
fn a_create_without_a_known_uuid_cannot_be_reverted() {
    let mutations = vec![StagedMutation::create(ResourceKind::Rule, rule("x"))];
    assert!(!OpnsenseServer::creates_are_revertible(
        &mutations,
        &HashMap::new()
    ));
    assert!(OpnsenseServer::creates_are_revertible(
        &mutations,
        &HashMap::from([(0, "u".to_owned())])
    ));
}

/// The policy is checked at creation, before the device is contacted, and
/// again at apply, so tightening it stops a plan that is already approved.
#[tokio::test]
async fn the_write_policy_is_enforced_at_creation_and_again_at_apply() {
    let rig = Rig::new(true).await;
    let existing = rig.device.add_rule(rule("before"));
    let fingerprint = config_fingerprint(&rig.server.client_for(DEVICE).unwrap())
        .await
        .unwrap();
    let create = |actions: Value| json!({"device": DEVICE, "expected_fingerprint": fingerprint, "actions": actions});
    let update = json!([{"operation": "update", "resource": "rule", "uuid": existing,
        "body": {"description": "after"}}]);
    let (failed, plan, text) = rig
        .call("create_opnsense_change_set", create(update.clone()))
        .await;
    assert!(!failed, "{text}");

    let inventory = std::fs::read_to_string(&rig.registry_file).unwrap();
    write_private(
        &rig.registry_file,
        &inventory.replace(r#"["create","update","delete"]"#, r#"["create rule"]"#),
    );
    let (failed, _, text) = rig.call("reload_devices", json!({})).await;
    assert!(!failed, "{text}");
    rig.device.seen.lock().unwrap().clear();

    let (failed, _, text) = rig.call("create_opnsense_change_set", create(update)).await;
    assert!(failed && text.contains("update rule"), "{text}");
    let (failed, _, text) = rig
        .call(
            "apply_opnsense_change_set",
            json!({"device": DEVICE, "change_set_id": plan["change_set_id"],
                "expected_digest": plan["plan_digest"], "expected_fingerprint": fingerprint}),
        )
        .await;
    assert!(failed && text.contains("update rule"), "{text}");
    assert!(
        rig.device.seen.lock().unwrap().is_empty(),
        "refused before the device is contacted"
    );
    assert_eq!(
        rig.device.description_of(&existing).as_deref(),
        Some("before")
    );
}

/// A create whose label is taken is refused by the create handler itself.
#[tokio::test]
async fn the_create_handler_runs_the_plan_checks() {
    let rig = Rig::new(true).await;
    rig.device.add_rule(rule("taken"));
    let fingerprint = config_fingerprint(&rig.server.client_for(DEVICE).unwrap())
        .await
        .unwrap();
    let (failed, _, text) = rig
        .call(
            "create_opnsense_change_set",
            json!({"device": DEVICE, "expected_fingerprint": fingerprint, "actions": [
                {"operation": "create", "resource": "rule", "body": rule("taken")}]}),
        )
        .await;
    assert!(failed && text.contains("already exists"), "{text}");
}

/// Once a cancel has started writing, the change is half gone: confirming it
/// would record a partial revert as applied and stop the retries.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_whose_revert_has_started_can_no_longer_be_confirmed() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    rig.apply(&planned, Some(5)).await;
    rig.device.down.store(true, Ordering::SeqCst);
    let (is_error, _, text) = rig
        .call(
            "cancel_opnsense_change_set",
            json!({"device": DEVICE, "change_set_id": planned.id}),
        )
        .await;
    assert!(
        is_error && text.contains("can no longer be confirmed"),
        "{text}"
    );
    // The recorded flag alone must refuse it, as after a restart.
    rig.server.set_revert_failure(&planned.id, None);
    let refused = rig
        .server
        .confirm_window(DEVICE, &planned.id, OWNER)
        .await
        .unwrap_err();
    assert!(refused.contains("already being reverted"), "{refused}");

    rig.device.down.store(false, Ordering::SeqCst);
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
}

/// A re-created rule has a new UUID, so a retry must recognise it by content.
#[tokio::test(flavor = "multi_thread")]
async fn a_recreate_whose_answer_was_lost_is_not_repeated() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig
        .plan(vec![StagedMutation::delete(
            ResourceKind::Rule,
            uuid.clone(),
        )])
        .await;
    rig.apply(&planned, Some(1)).await;
    rig.device
        .lose_next_add_answer
        .store(true, Ordering::SeqCst);
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(rig.device.descriptions(), ["original"]);
    assert_eq!(rig.device.requests_to("/addRule"), 1);
}

/// Another rule of the same change set may look like the deleted one until it
/// is reverted; taking it for the restored copy would lose the deleted rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_the_change_set_edited_is_not_taken_for_the_deleted_one() {
    let (rig, deleted) = rig_with_one_rule().await;
    let edited = rig.device.add_rule(rule("other"));
    let planned = rig
        .plan(vec![
            StagedMutation::delete(ResourceKind::Rule, deleted),
            rename(&edited, "original"),
        ])
        .await;
    rig.apply(&planned, Some(5)).await;
    // The first pass reaches nothing, so both reverts are still to do.
    rig.device.down.store(true, Ordering::SeqCst);
    rig.call(
        "cancel_opnsense_change_set",
        json!({"device": DEVICE, "change_set_id": planned.id}),
    )
    .await;
    rig.device.down.store(false, Ordering::SeqCst);
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    let mut descriptions = rig.device.descriptions();
    descriptions.sort();
    assert_eq!(descriptions, ["original", "other"]);
}

/// A cancel that failed halfway and is not on record could be confirmed after
/// a restart, so it must not start.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_that_cannot_be_recorded_reverts_nothing() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    rig.apply(&planned, Some(5)).await;
    let set_mode = |mode| {
        std::fs::set_permissions(rig.dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set_mode(0o500);
    let (is_error, _, text) = rig
        .call(
            "cancel_opnsense_change_set",
            json!({"device": DEVICE, "change_set_id": planned.id}),
        )
        .await;
    set_mode(0o700);
    assert!(is_error && text.contains("nothing was reverted"), "{text}");
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));

    // The window itself is untouched and still does its job.
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
}

/// The automatic revert writes to the firewall with no call behind it, so it
/// needs an audit record of its own.
#[test]
fn an_automatic_revert_is_audited_with_the_change_set_and_its_owner() {
    let mut change_set_id = String::new();
    let records = mecmcp_audit::testutil::run_with_capture(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (rig, uuid) = rig_with_one_rule().await;
                let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
                rig.apply(&planned, Some(1)).await;
                rig.wait_for_state(&planned.id, ChangeSetState::Failed)
                    .await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                change_set_id = planned.id;
            });
    });
    let record = records
        .lines()
        .find(|line| line.contains("confirm_window_revert"))
        .expect("an audit record");
    assert!(record.contains(&change_set_id), "{record}");
    assert!(record.contains("change_set_owner"), "{record}");
}

// ---- the device lease ----------------------------------------------------------

async fn held_by_another_server(rig: &Rig) -> mecmcp_device::DeviceLockGuard {
    use mecmcp_device::DeviceLock as _;
    rig.other_holder()
        .acquire(DEVICE, "another server", "test")
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_lease_refuses_an_apply_and_nothing_is_written() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    let held = held_by_another_server(&rig).await;

    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;
    assert!(is_error && text.contains("lock held"), "{text}");
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Approved);
    assert_eq!(rig.device.writes(), 0);

    drop(held);
    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;
    assert!(!is_error, "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_lease_delays_a_window_revert_and_does_not_cancel_it() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    let (is_error, _, text) = rig.apply(&planned, Some(1)).await;
    assert!(!is_error, "{text}");
    let held = held_by_another_server(&rig).await;

    // The window is one second; wait well past it and several retries.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);
    assert_eq!(rig.device.description_of(&uuid).as_deref(), Some("changed"));
    assert!(rig.server.revert_failures().contains_key(&planned.id));

    drop(held);
    rig.wait_for_state(&planned.id, ChangeSetState::Failed)
        .await;
    assert_eq!(
        rig.device.description_of(&uuid).as_deref(),
        Some("original")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_lease_refuses_confirm_and_cancel_of_an_open_window_without_settling_it() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "changed")]).await;
    let (is_error, _, text) = rig.apply(&planned, Some(5)).await;
    assert!(!is_error, "{text}");
    let held = held_by_another_server(&rig).await;

    let refused = rig
        .server
        .confirm_window(DEVICE, &planned.id, OWNER)
        .await
        .unwrap_err();
    assert!(refused.contains("lock held"), "{refused}");
    let cancelled = rig
        .server
        .cancel_window(DEVICE, &planned.id, OWNER)
        .await
        .unwrap();
    assert!(cancelled.unwrap_err().contains("lock held"));
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applying);

    drop(held);
    rig.server
        .confirm_window(DEVICE, &planned.id, OWNER)
        .await
        .unwrap();
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Applied);
}

/// The lease is taken in the same process by the same operation that settles
/// the window, so a confirm or a cancel right after an apply must not meet it.
#[tokio::test(flavor = "multi_thread")]
async fn this_process_does_not_collide_with_its_own_lease() {
    let (rig, uuid) = rig_with_one_rule().await;
    let first = rig.plan(vec![rename(&uuid, "changed")]).await;
    rig.apply(&first, Some(5)).await;
    let cancelled = rig.server.cancel_window(DEVICE, &first.id, OWNER).await;
    assert!(cancelled.unwrap().is_ok());

    let second = rig.plan(vec![rename(&uuid, "again")]).await;
    rig.apply(&second, Some(5)).await;
    rig.server
        .confirm_window(DEVICE, &second.id, OWNER)
        .await
        .unwrap();
    assert_eq!(rig.state_of(&second.id).await, ChangeSetState::Applied);
}

// ---- stopping --------------------------------------------------------------

#[tokio::test]
async fn a_stop_waits_until_a_running_apply_is_recorded() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "renamed")]).await;
    rig.device.set_rule_delay_ms.store(500, Ordering::SeqCst);
    let tracker = rig.server.options.device_work.clone();
    let stop = async {
        while rig.device.writes() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tracker.close();
        tracker.wait().await;
        rig.state_of(&planned.id).await
    };
    let ((is_error, _, text), state_at_stop) = tokio::join!(rig.apply(&planned, Some(0)), stop);
    assert!(!is_error, "{text}");
    assert_eq!(state_at_stop, ChangeSetState::Applied);
}

#[tokio::test]
async fn a_stopping_server_refuses_an_apply_without_claiming_it() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "renamed")]).await;
    rig.server.options.device_work.close();

    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;

    assert!(is_error);
    assert!(
        text.contains(
            "apply_opnsense_change_set refused: the server is stopping; try again when it is back"
        ),
        "{text}"
    );
    assert_eq!(rig.device.writes(), 0);
    assert_eq!(rig.state_of(&planned.id).await, ChangeSetState::Approved);

    let rig = rig.restart(true).await;
    let (is_error, _, text) = rig.apply(&planned, Some(0)).await;
    assert!(!is_error, "{text}");
}

#[tokio::test]
async fn a_lapse_while_stopping_writes_nothing_and_keeps_the_window() {
    let (rig, uuid) = rig_with_one_rule().await;
    let planned = rig.plan(vec![rename(&uuid, "renamed")]).await;
    let (is_error, _, text) = rig.apply(&planned, Some(1)).await;
    assert!(!is_error, "{text}");
    let writes = rig.device.writes();
    rig.server.options.device_work.close();

    tokio::time::sleep(Duration::from_millis(2500)).await;

    assert_eq!(rig.device.writes(), writes);
    let record = rig
        .server
        .coordinator
        .change_set(&planned.id, DEVICE)
        .await
        .unwrap();
    assert!(Window::of(&record).is_some_and(|window| !window.reverting));
}
