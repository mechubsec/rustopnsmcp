//! Which change-set mutations a device's `policy.allow` permits.
//!
//! An entry is a whole-token prefix over `<operation> <kind>`: `create rule`
//! allows creating a rule, `update` allows updating any kind. Entry syntax
//! (no globs, no blanks) is checked by `mecmcp-policy`. Fail closed: a device
//! with no policy anywhere refuses every write.

use crate::changeset::preimage::{ResourceKind, StagedMutation};
use crate::error::OpnsenseError;
use mecmcp_policy::compile_allowlist_entries;
use serde::de::value::StrDeserializer;
use serde::{Deserialize, Serialize};

/// The operation word of a policy entry or a staged mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Create a resource.
    Create,
    /// Update a resource.
    Update,
    /// Delete a resource.
    Delete,
}

impl Operation {
    pub(crate) fn of(mutation: &StagedMutation) -> Self {
        match mutation {
            StagedMutation::Create { .. } => Self::Create,
            StagedMutation::Update { .. } => Self::Update,
            StagedMutation::Delete { .. } => Self::Delete,
        }
    }
}

/// One compiled `policy.allow` entry; `kind: None` means every kind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    operation: Operation,
    kind: Option<ResourceKind>,
}

/// The name serde gives a value, which is the word a policy entry uses.
pub(crate) fn serde_word<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|word| word.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Read one entry word through serde, so new `ResourceKind` variants work.
pub(crate) fn parse_word<T: for<'de> Deserialize<'de>>(word: &str) -> Option<T> {
    T::deserialize(StrDeserializer::<serde::de::value::Error>::new(word)).ok()
}

fn parse_entry(entry: &str, tokens: &[String]) -> Result<Entry, String> {
    let invalid = |why: String| format!("policy.allow entry {entry:?}: {why}");
    let (operation_word, kind_word) = match tokens {
        [operation] => (operation, None),
        [operation, kind] => (operation, Some(kind)),
        _ => {
            return Err(invalid(
                "expected `<operation>` or `<operation> <kind>`".into(),
            ));
        }
    };
    let operation = parse_word(operation_word).ok_or_else(|| {
        invalid(format!(
            "unknown operation {operation_word:?}; use create, update or delete"
        ))
    })?;
    let kind = match kind_word {
        None => None,
        Some(word) => Some(
            parse_word(word).ok_or_else(|| invalid(format!("unknown resource kind {word:?}")))?,
        ),
    };
    Ok(Entry { operation, kind })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    #[serde(default)]
    allow: Vec<String>,
}

/// A `{"allow": [...]}` policy block, validated when `devices.json` is parsed.
///
/// A bad entry fails the parse, so a load is refused and a reload keeps the
/// previous inventory. serde adds the line and column in the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawPolicy")]
pub struct WritePolicy {
    allow: Vec<Entry>,
}

impl TryFrom<RawPolicy> for WritePolicy {
    type Error = String;

    fn try_from(raw: RawPolicy) -> Result<Self, String> {
        let compiled = compile_allowlist_entries(&raw.allow, "policy.allow", |_, entry, kind| {
            format!("policy.allow entry {entry:?}: {kind:?}")
        })?;
        let allow = raw
            .allow
            .iter()
            .zip(&compiled)
            .map(|(entry, compiled)| parse_entry(entry, compiled.tokens()))
            .collect::<Result<_, _>>()?;
        Ok(Self { allow })
    }
}

/// Refuse the first mutation that `global` plus `device` policy does not allow.
///
/// # Errors
///
/// Returns [`OpnsenseError::WriteRefused`] when neither policy exists, or
/// naming the first mutation no entry covers and the entry that would allow it.
pub fn check_writes(
    device_name: &str,
    global: Option<&WritePolicy>,
    device: Option<&WritePolicy>,
    mutations: &[StagedMutation],
) -> Result<(), OpnsenseError> {
    if global.is_none() && device.is_none() {
        return Err(OpnsenseError::WriteRefused(format!(
            "device {device_name:?} has no write policy, so every change set is refused; add \
             \"policy\": {{\"allow\": [\"create rule\"]}} to devices.json, at the top level \
             (all devices) or in the device's entry"
        )));
    }
    let entries: Vec<&Entry> = global
        .iter()
        .chain(device.iter())
        .flat_map(|p| &p.allow)
        .collect();
    for mutation in mutations {
        let (operation, kind) = (Operation::of(mutation), mutation.kind());
        let allowed = entries.iter().any(|entry| {
            entry.operation == operation && entry.kind.is_none_or(|allowed| allowed == kind)
        });
        if !allowed {
            let wanted = format!("{} {}", serde_word(&operation), serde_word(&kind));
            return Err(OpnsenseError::WriteRefused(format!(
                "policy for device {device_name:?} does not allow {wanted:?}; add {wanted:?} \
                 (or {:?} for every kind) to policy.allow in devices.json, at the top level or \
                 in the device's entry",
                serde_word(&operation)
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::changeset::preimage::{ResourceKind, StagedMutation};
    use crate::error::OpnsenseError;
    use crate::inventory::{Device, DeviceRegistry};
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn device_entry(extra: Value) -> Value {
        let mut entry = json!({
            "endpoint": "https://fw.example.org",
            "api_key_env": "OPNSENSE_API_KEY",
            "api_secret_env": "OPNSENSE_API_SECRET",
        });
        if !extra.is_null() {
            entry["policy"] = extra;
        }
        entry
    }

    fn write_inventory(dir: &Path, top: Value, device: Value) -> PathBuf {
        let mut document = json!({"version": 1, "devices": {"fw-1": device_entry(device)}});
        if !top.is_null() {
            document["policy"] = top;
        }
        let path = dir.join("devices.json");
        std::fs::write(&path, document.to_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn loaded(top: Value, device: Value) -> (tempfile::TempDir, DeviceRegistry) {
        let dir = tempfile::tempdir().unwrap();
        let path = write_inventory(dir.path(), top, device);
        (dir, DeviceRegistry::load(path).unwrap())
    }

    fn create_rule() -> StagedMutation {
        StagedMutation::create(ResourceKind::Rule, json!({}))
    }
    fn update_rule() -> StagedMutation {
        StagedMutation::update(ResourceKind::Rule, "uuid", json!({}))
    }
    fn update_alias() -> StagedMutation {
        StagedMutation::update(ResourceKind::Alias, "uuid", json!({}))
    }
    fn delete_rule() -> StagedMutation {
        StagedMutation::delete(ResourceKind::Rule, "uuid")
    }

    fn refused(result: Result<(), OpnsenseError>) -> String {
        match result {
            Err(OpnsenseError::WriteRefused(message)) => message,
            other => panic!("expected WriteRefused, got {other:?}"),
        }
    }

    #[test]
    fn absent_policy_refuses_every_write() {
        let (_dir, registry) = loaded(Value::Null, Value::Null);
        let message = refused(registry.check_writes("fw-1", &[create_rule()]));
        assert!(message.contains("no write policy") && message.contains("devices.json"));
        refused(registry.check_writes("fw-1", &[]));
    }

    #[test]
    fn exact_entry_allows_only_that_operation_and_kind() {
        let (_dir, registry) = loaded(json!({"allow": ["create rule"]}), Value::Null);
        registry.check_writes("fw-1", &[create_rule()]).unwrap();
        let message = refused(registry.check_writes("fw-1", &[update_rule()]));
        assert!(message.contains("update rule"));
        refused(registry.check_writes(
            "fw-1",
            &[StagedMutation::create(ResourceKind::Alias, json!({}))],
        ));
    }

    #[test]
    fn operation_alone_allows_every_kind() {
        let (_dir, registry) = loaded(json!({"allow": ["update"]}), Value::Null);
        registry
            .check_writes("fw-1", &[update_rule(), update_alias()])
            .unwrap();
        refused(registry.check_writes("fw-1", &[create_rule()]));
        refused(registry.check_writes("fw-1", &[delete_rule()]));
    }

    #[test]
    fn a_device_policy_adds_to_the_defaults() {
        let (_dir, registry) = loaded(
            json!({"allow": ["create rule"]}),
            json!({"allow": ["delete rule"]}),
        );
        registry
            .check_writes("fw-1", &[create_rule(), delete_rule()])
            .unwrap();
        refused(registry.check_writes("fw-1", &[update_rule()]));
        // A device policy alone, with no defaults, is also enough.
        let (_dir, registry) = loaded(Value::Null, json!({"allow": ["update"]}));
        registry.check_writes("fw-1", &[update_alias()]).unwrap();
    }

    #[test]
    fn one_refused_mutation_refuses_the_set() {
        let (_dir, registry) = loaded(json!({"allow": ["create rule"]}), Value::Null);
        refused(registry.check_writes("fw-1", &[create_rule(), update_rule(), create_rule()]));
    }

    #[test]
    fn an_unknown_device_is_a_config_error() {
        let (_dir, registry) = loaded(json!({"allow": ["update"]}), Value::Null);
        assert!(matches!(
            registry.check_writes("nope", &[update_rule()]),
            Err(OpnsenseError::Config(_))
        ));
    }

    #[test]
    fn each_malformed_entry_refuses_the_load_and_names_the_entry() {
        let bad_entries = [
            "create *",
            "create ru?e",
            "create [a]",
            "",
            "   ",
            "frobnicate rule",
            "create gadget",
            "create rule extra",
            "update rule now",
        ];
        for entry in bad_entries {
            for (top, device) in [
                (json!({"allow": [entry]}), Value::Null),
                (Value::Null, json!({"allow": [entry]})),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let path = write_inventory(dir.path(), top, device);
                let error = DeviceRegistry::load(path).err().unwrap().to_string();
                assert!(error.contains("policy.allow entry"), "{entry:?}: {error}");
                assert!(error.contains(&format!("{entry:?}")), "{entry:?}: {error}");
            }
        }
    }

    #[test]
    fn unknown_policy_keys_refuse_the_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_inventory(
            dir.path(),
            json!({"allow": ["update"], "deny": []}),
            Value::Null,
        );
        assert!(DeviceRegistry::load(path).is_err());
        let path = write_inventory(dir.path(), Value::Null, json!({"mode": "allowlist"}));
        assert!(DeviceRegistry::load(path).is_err());
    }

    #[test]
    fn a_failed_reload_keeps_the_previous_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_inventory(dir.path(), json!({"allow": ["create rule"]}), Value::Null);
        let registry = DeviceRegistry::load(&path).unwrap();
        write_inventory(dir.path(), json!({"allow": ["create *"]}), Value::Null);
        assert!(registry.reload().is_err());
        registry.check_writes("fw-1", &[create_rule()]).unwrap();
        refused(registry.check_writes("fw-1", &[update_rule()]));
        // A good reload does take effect.
        write_inventory(dir.path(), json!({"allow": ["update"]}), Value::Null);
        registry.reload().unwrap();
        registry.check_writes("fw-1", &[update_rule()]).unwrap();
    }

    #[test]
    fn add_device_preserves_policy_and_cannot_set_one() {
        static CRYPTO: std::sync::Once = std::sync::Once::new();
        CRYPTO.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
        let dir = tempfile::tempdir().unwrap();
        let top = json!({"allow": ["create rule"]});
        let device_policy = json!({"allow": ["delete alias"]});
        let path = write_inventory(dir.path(), top.clone(), device_policy.clone());
        let creds = dir.path().join("credentials");
        std::fs::create_dir(&creds).unwrap();
        for name in ["fw-2.key", "fw-2.secret"] {
            std::fs::write(creds.join(name), "value").unwrap();
            std::fs::set_permissions(creds.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let new_device = |policy: Value| -> Device {
            let mut entry = json!({
                "endpoint": "https://fw-2.example.org",
                "api_key_file": creds.join("fw-2.key"),
                "api_secret_file": creds.join("fw-2.secret"),
            });
            if !policy.is_null() {
                entry["policy"] = policy;
            }
            serde_json::from_value(entry).unwrap()
        };
        let registry = DeviceRegistry::load(&path).unwrap();

        // A caller-supplied policy is refused and nothing is written.
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(
            registry
                .add_device("fw-2", new_device(json!({"allow": ["update"]})))
                .is_err()
        );
        assert_eq!(before, std::fs::read_to_string(&path).unwrap());

        registry
            .add_device("fw-2", new_device(Value::Null))
            .unwrap();
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(document["policy"], top);
        assert_eq!(document["devices"]["fw-1"]["policy"], device_policy);
        assert!(document["devices"]["fw-2"].get("policy").is_none());
        // The new device inherits only the defaults.
        registry.check_writes("fw-2", &[create_rule()]).unwrap();
        refused(registry.check_writes("fw-2", &[StagedMutation::delete(ResourceKind::Alias, "u")]));
        registry
            .check_writes("fw-1", &[StagedMutation::delete(ResourceKind::Alias, "u")])
            .unwrap();
    }
}
