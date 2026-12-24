//! One HTTP client per OPNsense device, over `mecmcp-http`.
//!
//! Each device gets its own client with isolated rate limits, so a slow or
//! wedged device cannot exhaust a pool shared with healthy ones.
//!
//! OPNsense authenticates with HTTP Basic auth: the API key as the username,
//! the API secret as the password. The combined `key:secret` value is built
//! from two `OutboundSecret`s and immediately re-wrapped in one, so it never
//! sits in a `Debug`- or `Serialize`-reachable field. TLS is always verified;
//! a device behind a private CA supplies `ca_pem_path` rather than any
//! insecure-skip-verify knob, which `mecmcp-http` does not offer at any
//! layer.

use crate::error::OpnsenseError;
use crate::inventory::Device;
use mecmcp_http::{HttpClient, HttpClientConfig, HttpRequest, Method};
use mecmcp_openapi::expand_path;
use mecmcp_secret::{AuthFailureTracker, OutboundSecret};
use std::time::Duration;

/// Requests in flight to one device.
const MAX_CONCURRENT: usize = 8;
/// Callers permitted to wait behind those.
const MAX_QUEUED: usize = 32;
/// Whole-request deadline, covering permit acquisition and send.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest response body accepted, enforced as it streams.
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// A client bound to one OPNsense device.
#[derive(Clone)]
pub struct OpnsenseClient {
    endpoint: String,
    http: std::sync::Arc<HttpClient>,
    basic_auth: OutboundSecret,
    /// This client's own API key id, kept only to recognise it in a backup.
    api_key: OutboundSecret,
    /// Whether the device last accepted this client's API key. Clones share it.
    auth: AuthFailureTracker,
}

impl OpnsenseClient {
    /// Build a client for one device, loading its API key and secret.
    ///
    /// # Errors
    ///
    /// Returns [`OpnsenseError`] when:
    /// - Either credential cannot be loaded from env or file
    /// - The CA PEM is unreadable
    /// - The endpoint is not HTTPS
    /// - The HTTP client fails to initialize
    pub fn new(device: Device) -> Result<Self, OpnsenseError> {
        device.validate()?;

        let api_key = device.load_api_key()?;
        let api_secret = device.load_api_secret()?;
        let basic_auth = build_basic_auth(&api_key, &api_secret);

        let mut extra_root_certificates = Vec::new();
        if let Some(path) = &device.ca_pem_path {
            let pem = std::fs::read_to_string(path).map_err(|error| {
                OpnsenseError::Config(format!("ca_pem_path {}: {error}", path.display()))
            })?;
            extra_root_certificates.push(pem);
        }

        let config = HttpClientConfig {
            request_timeout: REQUEST_TIMEOUT,
            max_concurrent_requests: MAX_CONCURRENT,
            max_queued_requests: MAX_QUEUED,
            max_response_bytes: MAX_RESPONSE_BYTES,
            user_agent: concat!("rustopnsmcp/", env!("CARGO_PKG_VERSION")).to_owned(),
            extra_root_certificates,
            ..HttpClientConfig::default()
        };

        let http = HttpClient::new(config)?;
        Ok(Self {
            endpoint: device.endpoint,
            http: std::sync::Arc::new(http),
            basic_auth,
            api_key,
            auth: AuthFailureTracker::new(),
        })
    }

    /// Record what a reply says about the API key. Only 401 is an
    /// authentication failure: OPNsense answers 403 when a working key lacks
    /// the privilege for one endpoint, which says nothing about the key.
    fn note_auth_outcome(&self, status: u16) {
        match status {
            401 => self.auth.record_failure(),
            200..=299 => self.auth.record_success(),
            _ => {}
        }
    }

    /// `false` once the device's most recent reply was a 401. A client that
    /// has made no request yet reports healthy: readiness reflects proven
    /// failure, not silence.
    #[must_use]
    pub fn is_auth_healthy(&self) -> bool {
        !self.auth.is_failing()
    }

    /// Issue a GET against an absolute API path.
    ///
    /// # Errors
    ///
    /// Returns [`OpnsenseError::Upstream`] for non-2xx statuses,
    /// [`OpnsenseError::Http`] for network or protocol errors, and
    /// [`OpnsenseError::Malformed`] for a response that is not valid JSON.
    pub async fn get(&self, path: &str) -> Result<serde_json::Value, OpnsenseError> {
        let body = self.get_bytes(path, "application/json").await?;
        serde_json::from_slice(&body).map_err(|error| OpnsenseError::Malformed(error.to_string()))
    }

    /// Issue a GET for a body that is text, not JSON (a config.xml backup).
    ///
    /// # Errors
    ///
    /// As [`Self::get`], with [`OpnsenseError::Malformed`] for a body that is
    /// not UTF-8.
    pub async fn get_text(&self, path: &str) -> Result<String, OpnsenseError> {
        let body = self.get_bytes(path, "*/*").await?;
        String::from_utf8(body)
            .map_err(|_| OpnsenseError::Malformed("response is not UTF-8 text".to_owned()))
    }

    async fn get_bytes(&self, path: &str, accept: &str) -> Result<Vec<u8>, OpnsenseError> {
        let expanded = expand_path(path, &[])
            .map_err(|error| OpnsenseError::Malformed(format!("bad API path {path}: {error}")))?;
        let request = HttpRequest::with_base_and_path(Method::Get, &self.endpoint, &expanded)?
            .header("Accept", accept)?
            .secret_header("Authorization", &self.basic_auth)?;

        let response = self.http.send(request).await?;
        self.note_auth_outcome(response.status());

        if response.status() >= 300 {
            return Err(Self::upstream_error(response.status(), response.body()));
        }
        Ok(response.body().to_vec())
    }

    /// Issue a POST with a JSON body against an absolute API path.
    ///
    /// OPNsense's `search_*` endpoints take their filter, sort, and paging
    /// parameters as a POST body rather than as a query string.
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub async fn post(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, OpnsenseError> {
        let expanded = expand_path(path, &[])
            .map_err(|error| OpnsenseError::Malformed(format!("bad API path {path}: {error}")))?;

        let body_bytes = serde_json::to_vec(body).map_err(|error| {
            OpnsenseError::Malformed(format!("failed to serialize body: {error}"))
        })?;

        let request = HttpRequest::with_base_and_path(Method::Post, &self.endpoint, &expanded)?
            .header("Accept", "application/json")?
            .header("Content-Type", "application/json")?
            .secret_header("Authorization", &self.basic_auth)?
            .body(body_bytes);

        let response = self.http.send(request).await?;
        self.note_auth_outcome(response.status());

        if response.status() >= 300 {
            return Err(Self::upstream_error(response.status(), response.body()));
        }

        serde_json::from_slice(response.body())
            .map_err(|error| OpnsenseError::Malformed(error.to_string()))
    }

    /// Issue one POST for a direct write, never retried.
    ///
    /// A failure after the request left, or an answer that is not JSON, says
    /// nothing about whether the device acted, so both become
    /// [`OpnsenseError::OutcomeUnknown`]. `what` names the write in that error.
    ///
    /// # Errors
    ///
    /// As [`Self::post`], with the indeterminate cases as above.
    pub async fn post_once(
        &self,
        path: &str,
        body: &serde_json::Value,
        what: &str,
    ) -> Result<serde_json::Value, OpnsenseError> {
        self.post(path, body).await.map_err(|error| {
            // An upstream body is device text: name the status only.
            if let OpnsenseError::Upstream { status, .. } = &error
                && error.is_indeterminate()
            {
                return OpnsenseError::OutcomeUnknown(format!(
                    "{what}: the device returned HTTP {status}"
                ));
            }
            if error.is_indeterminate() || matches!(error, OpnsenseError::Malformed(_)) {
                return OpnsenseError::OutcomeUnknown(format!("{what}: {error}"));
            }
            error
        })
    }

    /// Whether a config.xml body lists this client's own API key.
    ///
    /// Compares a whole entry's key part, so a key that is a prefix or a
    /// substring of another does not match. Reads both the text form
    /// (`<key>|<hash>` lines) and the older `<item><key>` form. The key is
    /// never returned or logged.
    #[must_use]
    pub fn holds_own_api_key(&self, config_xml: &str) -> bool {
        let own = self.api_key.expose();
        !own.is_empty() && listed_api_keys(config_xml).any(|listed| listed == own)
    }

    /// Whether restoring `target` keeps this client's access as `live` gives
    /// it, and what else differs (see [`crate::access::compare_own_access`]).
    /// The key is never returned or logged.
    ///
    /// # Errors
    /// [`OpnsenseError::WriteRefused`] with a reason that names no key or text.
    pub fn own_access_after(
        &self,
        live: &str,
        target: &str,
    ) -> Result<crate::access::AccessSummary, OpnsenseError> {
        crate::access::compare_own_access(self.api_key.expose(), live, target)
            .map_err(|reason| OpnsenseError::WriteRefused(reason.to_owned()))
    }

    fn upstream_error(status: u16, body: &[u8]) -> OpnsenseError {
        let sanitized = crate::error::sanitize_detail(&String::from_utf8_lossy(body));
        let detail = mecmcp_redact::redact_text(&sanitized);
        OpnsenseError::Upstream { status, detail }
    }

    /// Fetch one resource of `kind` by UUID.
    ///
    /// The controller wraps the item's fields under the kind's envelope key
    /// and does not echo the UUID back into the body, so this unwraps that
    /// envelope and inserts `uuid` itself, which is what
    /// [`crate::changeset::Preimage`] keys entries by. A VIP's CARP `password`
    /// (and any `username`/`password`) is dropped here, so it never reaches a
    /// pre-image.
    ///
    /// # Errors
    ///
    /// Returns [`OpnsenseError::WriteRefused`] for a malformed UUID,
    /// [`OpnsenseError::Upstream`] with `status: 404` if the resource does not
    /// exist, and [`OpnsenseError::Malformed`] if the response has no
    /// envelope object.
    pub async fn get_item(
        &self,
        kind: crate::changeset::ResourceKind,
        uuid: &str,
    ) -> Result<serde_json::Value, OpnsenseError> {
        validate_uuid(uuid)?;
        let spec = kind.spec();
        let raw = self.get(&format!("{}/{uuid}", spec.get)).await?;
        interpret_get_item_response(raw, uuid, spec.envelope)
    }

    /// The uuids of every row of `kind` whose label equals `label`.
    ///
    /// Reads the whole collection, not one page of a text search, so a match
    /// is never missed because other rows contain the same words. Used to
    /// reconcile a `create` whose response was lost to a transport failure.
    ///
    /// # Errors
    ///
    /// As [`Self::post`], and [`OpnsenseError::Malformed`] for a listing that
    /// cannot be shown complete.
    pub async fn find_uuids_by_label(
        &self,
        kind: crate::changeset::ResourceKind,
        label: &str,
    ) -> Result<Vec<String>, OpnsenseError> {
        let spec = kind.spec();
        let rows = crate::changeset::fingerprint::whole_collection(self, spec.search).await?;
        Ok(spec.uuids_labelled(&rows, label))
    }

    /// Whether a row equal to `prior`, in every writable field, exists
    /// outside `touched`, the uuids the change set itself wrote to.
    ///
    /// For a retried revert: re-creating a deleted resource gives it a new
    /// uuid, so an attempt whose answer was lost can only be recognised by
    /// content. A twin that was always there is taken for the restored one,
    /// which leaves one copy fewer of two identical rows, never a duplicate.
    ///
    /// # Errors
    ///
    /// As [`Self::find_uuids_by_label`] and [`Self::get_item`].
    pub async fn is_restored(
        &self,
        kind: crate::changeset::ResourceKind,
        prior: &serde_json::Value,
        touched: &std::collections::BTreeSet<&str>,
    ) -> Result<bool, OpnsenseError> {
        use crate::changeset::flatten_for_write;
        let spec = kind.spec();
        let wanted = flatten_for_write(kind, prior);
        let label = spec.label_of(&wanted).unwrap_or_default();
        for uuid in self.find_uuids_by_label(kind, label).await? {
            if touched.contains(uuid.as_str()) {
                continue;
            }
            let live = self.get_item(kind, &uuid).await?;
            if flatten_for_write(kind, &live) == wanted {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Create a resource of `kind`.
    ///
    /// Persists to `config.xml` immediately; the write is not live until
    /// [`Self::commit`] runs. `body` is wrapped under the kind's envelope key.
    ///
    /// # Errors
    ///
    /// Returns [`OpnsenseError::WriteRefused`] if the device reports
    /// `result != "saved"` (a validation failure, reported with HTTP 200), and
    /// [`OpnsenseError::Malformed`] if the response has no `uuid`.
    pub async fn add_item(
        &self,
        kind: crate::changeset::ResourceKind,
        body: &serde_json::Value,
    ) -> Result<String, OpnsenseError> {
        let spec = kind.spec();
        let payload = serde_json::json!({ spec.envelope: body });
        let raw = self.post(spec.add, &payload).await?;
        Self::require_saved(&raw)?;
        raw.get("uuid")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| OpnsenseError::Malformed("add response has no uuid".to_owned()))
    }

    /// Update a resource of `kind` by UUID.
    ///
    /// Same immediate-persist-but-not-loaded semantics as [`Self::add_item`].
    /// A controller that refuses with an exception answers HTTP 500, which
    /// stays an [`OpnsenseError::Upstream`] error.
    ///
    /// # Errors
    ///
    /// As [`Self::add_item`], plus [`OpnsenseError::WriteRefused`] for a
    /// malformed UUID.
    pub async fn set_item(
        &self,
        kind: crate::changeset::ResourceKind,
        uuid: &str,
        body: &serde_json::Value,
    ) -> Result<(), OpnsenseError> {
        validate_uuid(uuid)?;
        let spec = kind.spec();
        let payload = serde_json::json!({ spec.envelope: body });
        let raw = self.post(&format!("{}/{uuid}", spec.set), &payload).await?;
        Self::require_saved(&raw)
    }

    /// Delete a resource of `kind` by UUID.
    ///
    /// Idempotent: OPNsense reports `result: "not found"` for a UUID that no
    /// longer exists, which is treated as success so a retried delete is
    /// safe to repeat. A controller that refuses (a VLAN still in use, say)
    /// answers HTTP 500, which stays an [`OpnsenseError::Upstream`] error.
    ///
    /// # Errors
    ///
    /// Returns [`OpnsenseError::WriteRefused`] for a malformed UUID or a
    /// device response naming neither `"deleted"` nor `"not found"`.
    pub async fn delete_item(
        &self,
        kind: crate::changeset::ResourceKind,
        uuid: &str,
    ) -> Result<(), OpnsenseError> {
        validate_uuid(uuid)?;
        let raw = self
            .post(
                &format!("{}/{uuid}", kind.spec().del),
                &serde_json::json!({}),
            )
            .await?;
        match raw.get("result").and_then(serde_json::Value::as_str) {
            Some("deleted" | "not found") => Ok(()),
            _ => Err(OpnsenseError::WriteRefused(format!(
                "device did not confirm the delete: {}",
                crate::error::sanitize_detail(&raw.to_string())
            ))),
        }
    }

    /// Load the staged writes of `kind` into the live system.
    ///
    /// This is the closest thing to a commit OPNsense's APIs have: nothing
    /// written by [`Self::add_item`], [`Self::set_item`], or
    /// [`Self::delete_item`] takes effect until this runs.
    ///
    /// # Errors
    ///
    /// Returns [`OpnsenseError::WriteRefused`] if the device does not report
    /// success.
    pub async fn commit(&self, kind: crate::changeset::ResourceKind) -> Result<(), OpnsenseError> {
        let raw = self
            .post(kind.spec().commit, &serde_json::json!({}))
            .await?;
        interpret_reconfigure_response(&raw)
    }

    /// Require an `addItem`/`setItem` response to report `result: "saved"`.
    ///
    /// OPNsense reports a validation failure as HTTP 200 with
    /// `{"result": "failed", "validations": {...}}`, not as a non-2xx
    /// status, so [`Self::post`] alone cannot detect it.
    fn require_saved(raw: &serde_json::Value) -> Result<(), OpnsenseError> {
        if raw.get("result").and_then(serde_json::Value::as_str) == Some("saved") {
            return Ok(());
        }
        let detail = raw.get("validations").unwrap_or(raw).to_string();
        Err(OpnsenseError::WriteRefused(format!(
            "device rejected the write: {}",
            crate::error::sanitize_detail(&detail)
        )))
    }
}

/// The key ids inside every `apikeys` element of a config.xml body.
pub(crate) fn listed_api_keys(config_xml: &str) -> impl Iterator<Item = &str> {
    const OPEN: &str = "<apikeys";
    const CLOSE: &str = "</apikeys>";
    let mut rest = config_xml;
    let mut keys: Vec<&str> = Vec::new();
    while let Some(start) = rest.find(OPEN) {
        let after = &rest[start + OPEN.len()..];
        let Some(tag_end) = after.find('>') else {
            break;
        };
        let tag = &after[..tag_end];
        rest = &after[tag_end + 1..];
        let is_this_tag = tag.is_empty() || tag.starts_with(char::is_whitespace);
        if !is_this_tag || tag.ends_with('/') {
            continue;
        }
        let Some(close) = rest.find(CLOSE) else { break };
        let inner = &rest[..close];
        rest = &rest[close + CLOSE.len()..];
        // Text form: `<key>|<hash>`, one entry per line.
        for line in inner
            .lines()
            .map(str::trim)
            .filter(|line| !line.contains('<'))
        {
            let mut parts = line.split('|');
            if let (Some(key), Some(_), None) = (parts.next(), parts.next(), parts.next()) {
                keys.push(key);
            }
        }
        // Older form: `<item><key>…</key><secret>…</secret></item>`.
        let mut items = inner;
        while let Some(key_start) = items.find("<key>") {
            let value = &items[key_start + "<key>".len()..];
            let Some(key_end) = value.find("</key>") else {
                break;
            };
            keys.push(value[..key_end].trim());
            items = &value[key_end..];
        }
    }
    keys.into_iter()
}

/// Interpret a raw `getItem`/`getRule` response into the pre-image shape.
///
/// OPNsense's `getItem`/`getRule` wraps the item's fields under a top-level
/// key (`envelope_key`: `"alias"` or `"rule"`) and does not echo the UUID back
/// into the body, so this unwraps that envelope and inserts `uuid` itself,
/// which is what [`crate::changeset::Preimage`] keys entries by.
///
/// OPNsense does not answer a missing UUID with a 404 status. `getRule` answers
/// HTTP 200 with a bare `[]`. Alias `getItem` (26.7.5) answers HTTP 200 with
/// the default alias template: an `"alias"` object whose fields are all at
/// their defaults, `name` empty. Both must be translated into the same "not
/// found" signal callers of [`crate::changeset::ControllerOps::fetch_resource`]
/// already expect from a real 404. Without this, every delete would be
/// misread as having left the resource in place, and a missing alias would
/// be captured as a pre-image. A stored alias always has a non-empty `name`
/// (OPNsense requires one), so an alias body without one is the template.
///
/// A URL-table alias's body can carry `username`/`password` for an
/// authenticated fetch. Those fields are dropped here, at the one place every
/// pre-image is built, rather than trusted to the writable-field set or the
/// caller: the pre-image is echoed back in previews and persisted in the
/// change-set store, and neither is a place for a credential to end up.
///
/// # Errors
///
/// Returns [`OpnsenseError::Upstream`] with `status: 404` for an empty-array
/// response or an alias with no name, and [`OpnsenseError::Malformed`] if the
/// response has no `envelope_key` object.
fn interpret_get_item_response(
    raw: serde_json::Value,
    uuid: &str,
    envelope_key: &str,
) -> Result<serde_json::Value, OpnsenseError> {
    let not_found = || OpnsenseError::Upstream {
        status: 404,
        detail: "not found".to_owned(),
    };
    if matches!(&raw, serde_json::Value::Array(items) if items.is_empty()) {
        return Err(not_found());
    }

    let Some(item) = raw.get(envelope_key).filter(|value| value.is_object()) else {
        return Err(OpnsenseError::Malformed(format!(
            "response has no {envelope_key} object"
        )));
    };
    if envelope_key == "alias"
        && item
            .get("name")
            .and_then(serde_json::Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(not_found());
    }

    let mut body = item.clone();
    let object = body
        .as_object_mut()
        .expect("checked is_object via filter above");
    object.remove("username");
    object.remove("password");
    object.insert(
        "uuid".to_owned(),
        serde_json::Value::String(uuid.to_owned()),
    );
    Ok(body)
}

/// Interpret a raw `reconfigure` response.
///
/// A missing `status` field is not evidence of success — only an explicit
/// `"ok"` is. The alias, route and Dnsmasq reconfigures answer a plain
/// `"ok"`; the VLAN and VIP ones answer configd's lower-cased output; the
/// filter apply returns configd's raw output (`"OK\n\n"`), so the match
/// ignores ASCII whitespace and case. Treating an ambiguous or absent field as success is exactly the
/// "probably fine" default this server must not take: a genuine failure with
/// a differently-shaped body would otherwise be recorded as `Applied`.
///
/// # Errors
///
/// Returns [`OpnsenseError::WriteRefused`] for anything but `status: "ok"`.
fn interpret_reconfigure_response(raw: &serde_json::Value) -> Result<(), OpnsenseError> {
    let status = raw.get("status").and_then(serde_json::Value::as_str);
    match status {
        Some(text)
            if text
                .trim_matches(|c: char| c.is_ascii_whitespace())
                .eq_ignore_ascii_case("ok") =>
        {
            Ok(())
        }
        _ => Err(OpnsenseError::WriteRefused(format!(
            "reconfigure did not report success: {}",
            crate::error::sanitize_detail(&raw.to_string())
        ))),
    }
}

/// Validate an alias UUID before it is interpolated into a URL path.
///
/// OPNsense alias UUIDs are canonical 36-character UUIDs
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, hex digits and hyphens only).
/// Restricting to that exact shape means a malformed value can never smuggle
/// an extra path segment, a `..`, or a query string into a request built by
/// `format!`.
///
/// # Errors
///
/// Returns [`OpnsenseError::WriteRefused`] if `uuid` is not that shape.
pub fn validate_uuid(uuid: &str) -> Result<(), OpnsenseError> {
    let is_canonical = uuid.len() == 36
        && uuid.bytes().enumerate().all(|(i, byte)| match i {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });

    if is_canonical {
        Ok(())
    } else {
        Err(OpnsenseError::WriteRefused(format!(
            "'{uuid}' is not a canonical UUID"
        )))
    }
}

/// Build the body `rollback_mutation` sends to restore an update's or
/// delete's pre-image state.
///
/// `prior` is `getItem`/`getRule` shape (option fields as `{value, selected}`
/// maps); `setItem`/`addItem`/`setRule`/`addRule` require the flat shape.
/// Replaying `prior` verbatim either gets refused as malformed or silently
/// drops a field. Pulled out as its own function, rather than inlining
/// `flatten_for_write(kind, prior)` at each call site, so the exact value the
/// wire call receives is directly testable without a live device.
fn rollback_body(
    kind: crate::changeset::ResourceKind,
    prior: &serde_json::Value,
) -> serde_json::Value {
    crate::changeset::flatten_for_write(kind, prior)
}

impl crate::changeset::ControllerOps for OpnsenseClient {
    async fn apply_mutation(
        &self,
        mutation: &crate::changeset::StagedMutation,
    ) -> Result<Option<String>, OpnsenseError> {
        use crate::changeset::StagedMutation;

        match mutation {
            StagedMutation::Create { kind, body } => self.add_item(*kind, body).await.map(Some),
            StagedMutation::Update { kind, uuid, body } => {
                self.set_item(*kind, uuid, body).await?;
                Ok(None)
            }
            StagedMutation::Delete { kind, uuid } => {
                self.delete_item(*kind, uuid).await?;
                Ok(None)
            }
        }
    }

    async fn rollback_mutation(
        &self,
        mutation: &crate::changeset::StagedMutation,
        prior_value: Option<&serde_json::Value>,
        created_uuid: Option<&str>,
    ) -> Result<(), OpnsenseError> {
        use crate::changeset::StagedMutation;

        let kind = mutation.kind();

        match mutation {
            StagedMutation::Create { .. } => {
                let uuid = created_uuid.ok_or_else(|| {
                    OpnsenseError::Malformed("rollback create: no created uuid provided".to_owned())
                })?;
                self.delete_item(kind, uuid).await
            }
            StagedMutation::Update { uuid, .. } => {
                let prior = prior_value.ok_or_else(|| {
                    OpnsenseError::Malformed(format!("rollback update {uuid}: no prior value"))
                })?;
                self.set_item(kind, uuid, &rollback_body(kind, prior)).await
            }
            StagedMutation::Delete { uuid, .. } => {
                let prior = prior_value.ok_or_else(|| {
                    OpnsenseError::Malformed(format!("rollback delete {uuid}: no prior value"))
                })?;
                // This runs whenever reconciliation read an indeterminate
                // delete as `NotApplied` or errored outright — either of
                // which can be wrong, the same way an update's `NotApplied`
                // read can be wrong (see `flatten_for_write`'s field-order
                // sensitivity). If the resource is still there under this
                // same uuid, the delete never landed and there is nothing to
                // restore; re-creating it anyway would leave a duplicate
                // under a fresh uuid rather than the idempotent no-op this
                // rollback is supposed to be.
                if self.fetch_resource(kind, uuid).await?.is_some() {
                    return Ok(());
                }
                // `uuid` is not in the writable field set, so flattening
                // also drops the bookkeeping key `get_item` inserted; the
                // device assigns a fresh one on re-create.
                self.add_item(kind, &rollback_body(kind, prior))
                    .await
                    .map(|_| ())
            }
        }
    }

    async fn preimage_matches(
        &self,
        preimage: &crate::changeset::Preimage,
        mutations: &[crate::changeset::StagedMutation],
    ) -> Result<bool, OpnsenseError> {
        for mutation in mutations {
            let Some(uuid) = mutation.resource_uuid() else {
                continue;
            };

            let Some(recorded) = preimage.get(uuid) else {
                return Ok(false);
            };

            let current = self.fetch_resource(mutation.kind(), uuid).await?;
            match current {
                Some(live) if crate::changeset::same_configuration(&recorded, &live) => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    async fn fetch_resource(
        &self,
        kind: crate::changeset::ResourceKind,
        uuid: &str,
    ) -> Result<Option<serde_json::Value>, OpnsenseError> {
        match self.get_item(kind, uuid).await {
            Ok(body) => Ok(Some(body)),
            Err(OpnsenseError::Upstream { status: 404, .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn reconfigure(&self, kind: crate::changeset::ResourceKind) -> Result<(), OpnsenseError> {
        self.commit(kind).await
    }

    async fn reconcile_indeterminate(
        &self,
        mutation: &crate::changeset::StagedMutation,
    ) -> Result<crate::changeset::Reconciled, OpnsenseError> {
        use crate::changeset::{Reconciled, StagedMutation, flatten_for_write};

        let kind = mutation.kind();

        match mutation {
            StagedMutation::Create { body, .. } => {
                // Without a label there is nothing to look the create up by,
                // so whether it landed is unknown, never "not applied". More
                // than one match cannot say which row is ours, and rolling
                // back the wrong one would delete someone else's object.
                let Some(label) = kind.spec().label_of(body) else {
                    return Err(OpnsenseError::Malformed(format!(
                        "the {} create has no label, so it cannot be looked up",
                        kind.noun()
                    )));
                };
                let mut found = self.find_uuids_by_label(kind, label).await?;
                match found.len() {
                    0 => Ok(Reconciled::NotApplied),
                    1 => Ok(Reconciled::Applied(found.pop())),
                    count => Err(OpnsenseError::Malformed(format!(
                        "{count} {} rows carry the staged label, so which one is the create \
                         is unknown",
                        kind.noun()
                    ))),
                }
            }
            StagedMutation::Update { uuid, body, .. } => {
                let Some(current) = self.fetch_resource(kind, uuid).await? else {
                    return Ok(Reconciled::NotApplied);
                };
                let flattened = flatten_for_write(kind, &current);
                let landed = body.as_object().is_some_and(|fields| {
                    fields
                        .iter()
                        .all(|(key, value)| flattened.get(key) == Some(value))
                });
                Ok(if landed {
                    Reconciled::Applied(None)
                } else {
                    Reconciled::NotApplied
                })
            }
            StagedMutation::Delete { uuid, .. } => {
                Ok(match self.fetch_resource(kind, uuid).await? {
                    None => Reconciled::Applied(None),
                    Some(_) => Reconciled::NotApplied,
                })
            }
        }
    }
}

/// Build the `Authorization: Basic ...` header value from the API key and
/// secret, without ever materializing the combined credential outside an
/// `OutboundSecret`-owned value, or a zeroized buffer, for longer than the
/// encode itself takes.
fn build_basic_auth(api_key: &OutboundSecret, api_secret: &OutboundSecret) -> OutboundSecret {
    use base64::Engine as _;
    use zeroize::Zeroizing;

    let combined = Zeroizing::new(format!("{}:{}", api_key.expose(), api_secret.expose()));
    let encoded =
        Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(combined.as_bytes()));
    OutboundSecret::new_unchecked(format!("Basic {}", *encoded))
}

#[cfg(test)]
mod tests {
    use super::OpnsenseClient;

    /// The Basic-auth header must combine key and secret with exactly one
    /// colon, base64-encoded, and it must never surface either value in
    /// plaintext through anything but the header itself.
    #[test]
    fn basic_auth_combines_key_and_secret() {
        use base64::Engine as _;
        use mecmcp_secret::OutboundSecret;

        let key = OutboundSecret::new_unchecked("mykey".to_owned());
        let secret = OutboundSecret::new_unchecked("mysecret".to_owned());
        let header = super::build_basic_auth(&key, &secret);

        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"mykey:mysecret")
        );
        assert_eq!(header.expose(), expected);
    }

    /// A device that fails validation (e.g. a plaintext endpoint) must be
    /// refused before any HTTP client is built.
    #[test]
    fn an_invalid_device_is_refused_before_client_construction() {
        let device: crate::inventory::Device = serde_json::from_str(
            r#"{
                "endpoint": "http://fw.example.org",
                "api_key_env": "OPNSENSE_TEST_KEY",
                "api_secret_env": "OPNSENSE_TEST_SECRET"
            }"#,
        )
        .expect("parses");
        assert!(OpnsenseClient::new(device).is_err());
    }

    /// A canonical UUID is accepted; anything that could smuggle an extra
    /// path segment, `..`, or a query string into a `format!`-built URL must
    /// be refused before it ever reaches one.
    #[test]
    fn validate_uuid_accepts_canonical_and_refuses_everything_else() {
        assert!(super::validate_uuid("dddddddd-dddd-4ddd-8ddd-dddddddddddd").is_ok());

        for bad in [
            "",
            "not-a-uuid",
            "dddddddd-dddd-4ddd-8ddd-dddddddddddd/../etc",
            "dddddddd-dddd-4ddd-8ddd-ddddddddddd",
            "dddddddd/dddd/4ddd/8ddd/dddddddddddd",
            "dddddddd-dddd-4ddd-8ddd-ddddddddddd?x=1",
        ] {
            assert!(super::validate_uuid(bad).is_err(), "{bad} must be refused");
        }
    }

    /// OPNsense reports a validation failure as HTTP 200 with
    /// `result: "failed"`, not as a non-2xx status. `require_saved` is the
    /// only thing standing between that and a write this server reports as
    /// successful.
    #[test]
    fn require_saved_rejects_a_200_with_result_failed() {
        let raw =
            serde_json::json!({"result": "failed", "validations": {"alias.name": "required"}});
        let error = OpnsenseClient::require_saved(&raw).expect_err("failed must be rejected");
        assert!(error.to_string().contains("name"), "{error}");
    }

    #[test]
    fn require_saved_accepts_result_saved() {
        let raw = serde_json::json!({"result": "saved", "uuid": "x"});
        assert!(OpnsenseClient::require_saved(&raw).is_ok());
    }

    /// `getRule` answers an unknown UUID with HTTP 200 and a bare `[]`, not a
    /// 404 — without this translation, `fetch_resource`'s `Ok(None)` arm
    /// (which only fires on a real 404) can never be reached, and every
    /// successful delete would be misread as having left the resource in
    /// place. (Alias `getItem` answers the default template instead; see
    /// `tests/rollback_delete_idempotent.rs`.)
    #[test]
    fn get_item_interprets_an_empty_array_as_not_found() {
        let raw = serde_json::json!([]);
        let error =
            super::interpret_get_item_response(raw, "u1", "rule").expect_err("must be refused");
        assert!(
            matches!(
                error,
                crate::error::OpnsenseError::Upstream { status: 404, .. }
            ),
            "{error}"
        );
    }

    /// A response with no `"alias"` object — the fallback the old code took
    /// instead of refusing — must be rejected rather than silently accepted
    /// as the alias body.
    #[test]
    fn get_item_rejects_a_response_with_no_alias_object() {
        let raw = serde_json::json!({"unrelated": true});
        assert!(super::interpret_get_item_response(raw, "u1", "alias").is_err());
    }

    /// A well-formed response is unwrapped from its `"alias"` envelope and
    /// gets the UUID inserted, since `getItem` never echoes it back.
    #[test]
    fn get_item_unwraps_the_alias_envelope_and_inserts_the_uuid() {
        let raw = serde_json::json!({"alias": {"name": "web_servers"}});
        let body = super::interpret_get_item_response(raw, "u1", "alias").expect("parses");
        assert_eq!(body.get("name"), Some(&serde_json::json!("web_servers")));
        assert_eq!(body.get("uuid"), Some(&serde_json::json!("u1")));
    }

    /// A URL-table alias's `username`/`password` must never survive into the
    /// pre-image: it is echoed back in previews and persisted in the
    /// change-set store, and neither is a place for a credential to end up.
    #[test]
    fn get_item_strips_username_and_password_from_the_body() {
        let raw = serde_json::json!({
            "alias": {
                "name": "blocklist",
                "type": "urltable",
                "content": "https://example.org/list.txt",
                "username": "svc-account",
                "password": "hunter2",
            }
        });
        let body = super::interpret_get_item_response(raw, "u1", "alias").expect("parses");
        assert!(body.get("username").is_none());
        assert!(body.get("password").is_none());
        assert_eq!(body.get("name"), Some(&serde_json::json!("blocklist")));
    }

    /// `getRule` wraps under `"rule"`, not `"alias"` — the envelope key must
    /// actually be respected, not hardcoded from the alias path this function
    /// started as.
    #[test]
    fn get_item_unwraps_the_rule_envelope() {
        let raw =
            serde_json::json!({"rule": {"description": "Allow LAN to any", "action": "pass"}});
        let body = super::interpret_get_item_response(raw, "u1", "rule").expect("parses");
        assert_eq!(
            body.get("description"),
            Some(&serde_json::json!("Allow LAN to any"))
        );
        assert_eq!(body.get("uuid"), Some(&serde_json::json!("u1")));
    }

    /// `rollback_mutation`'s update and delete arms both send this value to
    /// `setItem`/`addItem`. Without this test, nothing in the suite ever
    /// checks that the flattened shape rollback actually needs is what
    /// reaches the wire, only that `flatten_for_write` behaves correctly in
    /// isolation.
    #[test]
    fn rollback_body_is_the_flattened_prior_value() {
        let prior = serde_json::json!({
            "uuid": "11111111-1111-4111-8111-111111111111",
            "name": "web_servers",
            "type": {
                "host": {"value": "Host(s)", "selected": 1},
                "network": {"value": "Network(s)", "selected": 0},
            },
        });

        let body = super::rollback_body(crate::changeset::ResourceKind::Alias, &prior);

        assert_eq!(body.get("name"), Some(&serde_json::json!("web_servers")));
        assert_eq!(body.get("type"), Some(&serde_json::json!("host")));
        // The read-only uuid must not be replayed as a write field.
        assert!(body.get("uuid").is_none());
    }

    /// configd's raw output (`"OK\n\n"`) from the filter apply is success;
    /// anything but a whole-word, case-insensitive "ok" is not.
    #[test]
    fn reconfigure_accepts_configd_ok_in_any_case_and_padding() {
        for status in ["ok", "OK", "OK\n\n", " ok \n"] {
            assert!(
                super::interpret_reconfigure_response(&serde_json::json!({"status": status}))
                    .is_ok(),
                "{status:?}"
            );
        }
        for body in [
            serde_json::json!({}),
            serde_json::json!({"status": "error"}),
            serde_json::json!({"status": "failed"}),
            serde_json::json!({"status": "OK but not really"}),
            serde_json::json!({"status": ""}),
            serde_json::json!({"status": true}),
            serde_json::json!({"status": null}),
        ] {
            let error = super::interpret_reconfigure_response(&body).expect_err("refused");
            assert!(
                error
                    .to_string()
                    .contains("reconfigure did not report success"),
                "{error}"
            );
        }
    }

    /// A missing `status` field must not be read as success — only an
    /// explicit `"ok"` is accepted, so a genuine failure with a
    /// differently-shaped body cannot be misrecorded as applied.
    #[test]
    fn reconfigure_requires_an_explicit_ok_status() {
        assert!(
            super::interpret_reconfigure_response(&serde_json::json!({"status": "ok"})).is_ok()
        );
        assert!(super::interpret_reconfigure_response(&serde_json::json!({})).is_err());
        assert!(
            super::interpret_reconfigure_response(&serde_json::json!({"status": "failed"}))
                .is_err()
        );
    }
}
