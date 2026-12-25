//! What an API token may change: named operations, kinds and single objects.
//!
//! An entry is `<operation> [<kind> [<object>]]`, the words `policy.allow` uses
//! plus an object: a UUID, or for aliases a name. Fail closed: an invalid limit
//! cannot be built, and an action no entry covers is outside.

use crate::changeset::preimage::{ResourceKind, StagedMutation};
use crate::changeset::record::StagedAction;
use crate::client::validate_uuid;
use crate::policy::{Operation, parse_word, serde_word};
use mecmcp_auth::{Grant, GrantError};
use mecmcp_policy::compile_allowlist_entries;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// The longest alias name OPNsense accepts.
const MAX_ALIAS_NAME: usize = 31;

/// The single object an entry names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Object {
    /// Stored lower-case.
    Uuid(String),
    AliasName(String),
}

impl Object {
    fn parse(word: &str) -> Option<Self> {
        if validate_uuid(word).is_ok() {
            return Some(Self::Uuid(word.to_ascii_lowercase()));
        }
        let is_name = (1..=MAX_ALIAS_NAME).contains(&word.len())
            && word
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        is_name.then(|| Self::AliasName(word.to_owned()))
    }
}

/// One entry; `None` means every kind, or every object of the kind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    operation: Operation,
    kind: Option<ResourceKind>,
    object: Option<Object>,
}

impl Entry {
    fn parse(tokens: &[String]) -> Result<Self, String> {
        let (operation_word, kind_word, object_word) = match tokens {
            [operation] => (operation, None, None),
            [operation, kind] => (operation, Some(kind), None),
            [operation, kind, object] => (operation, Some(kind), Some(object)),
            _ => return Err("expected `<operation> [<kind> [<object>]]`".into()),
        };
        let operation = parse_word(operation_word).ok_or_else(|| {
            format!("unknown operation {operation_word:?}; use create, update or delete")
        })?;
        let kind: Option<ResourceKind> = kind_word
            .map(|word| parse_word(word).ok_or_else(|| format!("unknown resource kind {word:?}")))
            .transpose()?;
        let object = object_word
            .map(|word| {
                Object::parse(word)
                    .ok_or_else(|| format!("{word:?} is neither a UUID nor an alias name"))
            })
            .transpose()?;
        match &object {
            Some(Object::Uuid(_)) if operation == Operation::Create => {
                Err("create cannot name a UUID, the device assigns it".into())
            }
            Some(Object::AliasName(_)) if kind != Some(ResourceKind::Alias) => {
                Err("only an alias can be named; use the UUID".into())
            }
            _ => Ok(Self {
                operation,
                kind,
                object,
            }),
        }
    }

    fn covers(&self, action: &StagedAction) -> bool {
        let mutation = &action.mutation;
        if self.operation != Operation::of(mutation)
            || self.kind.is_some_and(|kind| kind != mutation.kind())
        {
            return false;
        }
        match &self.object {
            None => true,
            Some(Object::Uuid(uuid)) => mutation
                .resource_uuid()
                .is_some_and(|addressed| addressed.eq_ignore_ascii_case(uuid)),
            Some(Object::AliasName(name)) => {
                // Raw JSON, not `label_of`: an empty name is a rename, not an absent one.
                let field = mutation.kind().spec().label_field;
                let is_name =
                    |value: &Value| value.as_str().is_some_and(|text| text == name.as_str());
                let on_device = || {
                    action
                        .preimage
                        .as_ref()
                        .and_then(|preimage| preimage.get(field))
                        .is_some_and(is_name)
                };
                match mutation {
                    StagedMutation::Create { body, .. } => body.get(field).is_some_and(is_name),
                    StagedMutation::Update { body, .. } => {
                        on_device() && body.get(field).is_none_or(is_name)
                    }
                    StagedMutation::Delete { .. } => on_device(),
                }
            }
        }
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&serde_word(&self.operation))?;
        if let Some(kind) = &self.kind {
            write!(formatter, " {}", serde_word(kind))?;
        }
        match &self.object {
            Some(Object::Uuid(object) | Object::AliasName(object)) => {
                write!(formatter, " {object}")
            }
            None => Ok(()),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawLimit {
    allow: Vec<String>,
}

/// A token's write limit, stored as `{"allow": [...]}`.
///
/// There is no empty or default limit: a token without one stores none.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "RawLimit", into = "RawLimit")]
pub struct WriteLimit {
    allow: Vec<Entry>,
}

impl WriteLimit {
    /// Parse a list of entries.
    ///
    /// # Errors
    ///
    /// Returns a message naming the entry that is malformed or repeated, or
    /// saying that the list is empty.
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("a write limit needs at least one entry".into());
        }
        let compiled = compile_allowlist_entries(entries, "write limit", |_, entry, why| {
            format!("write limit entry {entry:?}: {why:?}")
        })?;
        let mut allow = Vec::with_capacity(entries.len());
        for (entry, compiled) in entries.iter().zip(&compiled) {
            let invalid = |why: String| format!("write limit entry {entry:?}: {why}");
            let parsed = Entry::parse(compiled.tokens()).map_err(invalid)?;
            if allow.contains(&parsed) {
                return Err(invalid("duplicate entry".into()));
            }
            allow.push(parsed);
        }
        Ok(Self { allow })
    }

    /// Describe the first action no entry covers, counting from 1.
    ///
    /// `None` when every action is inside the limit. The text holds only what
    /// the caller asked for, never anything read from the device.
    #[must_use]
    pub fn first_outside(&self, actions: &[StagedAction]) -> Option<String> {
        let (position, action) = actions
            .iter()
            .enumerate()
            .find(|(_, action)| !self.allow.iter().any(|entry| entry.covers(action)))?;
        let mutation = &action.mutation;
        let kind = mutation.kind();
        let object = match mutation {
            StagedMutation::Create { body, .. } => body
                .get(kind.spec().label_field)
                .and_then(Value::as_str)
                .map(|label| format!(" {label:?}")),
            StagedMutation::Update { uuid, .. } | StagedMutation::Delete { uuid, .. } => {
                Some(format!(" {uuid}"))
            }
        };
        Some(format!(
            "action {} ({} {}{})",
            position + 1,
            serde_word(&Operation::of(mutation)),
            serde_word(&kind),
            object.unwrap_or_default()
        ))
    }
}

impl fmt::Display for WriteLimit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries: Vec<String> = self.allow.iter().map(Entry::to_string).collect();
        formatter.write_str(&entries.join(", "))
    }
}

impl TryFrom<RawLimit> for WriteLimit {
    type Error = String;

    fn try_from(raw: RawLimit) -> Result<Self, String> {
        Self::parse(&raw.allow)
    }
}

impl From<WriteLimit> for RawLimit {
    fn from(limit: WriteLimit) -> Self {
        Self {
            allow: limit.allow.iter().map(Entry::to_string).collect(),
        }
    }
}

impl Grant for WriteLimit {
    type Action = Operation;

    fn allows_action(&self, action: Operation) -> bool {
        self.allow.iter().any(|entry| entry.operation == action)
    }

    /// `subject` is `<kind>` or `<kind> <object>`. It ignores the operation, so
    /// it is not the authorization check; [`WriteLimit::first_outside`] is.
    fn allows_subject(&self, subject: &str) -> bool {
        let mut words = subject.split_whitespace();
        let Some(kind) = words.next().and_then(parse_word::<ResourceKind>) else {
            return false;
        };
        let object = match words.next() {
            None => None,
            Some(word) => match Object::parse(word) {
                Some(object) => Some(object),
                None => return false,
            },
        };
        if words.next().is_some() {
            return false;
        }
        self.allow.iter().any(|entry| {
            entry.kind.is_none_or(|allowed| allowed == kind)
                && (entry.object.is_none() || entry.object == object)
        })
    }

    fn validate(&self) -> Result<(), GrantError> {
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::WriteLimit;
    use crate::changeset::preimage::ResourceKind::{self, Alias, Rule};
    use crate::changeset::preimage::StagedMutation;
    use crate::changeset::record::StagedAction;
    use crate::policy::Operation;
    use mecmcp_auth::{Grant, TokenStoreFile};
    use serde_json::{Value, json};

    const A: &str = "6f1c0000-0000-4000-8000-00000000000a";
    const B: &str = "6f1c0000-0000-4000-8000-00000000000b";

    fn parse(entries: &[&str]) -> Result<WriteLimit, String> {
        let owned: Vec<String> = entries.iter().map(|entry| (*entry).to_owned()).collect();
        WriteLimit::parse(&owned)
    }

    fn limit(entries: &[&str]) -> WriteLimit {
        parse(entries).unwrap()
    }

    fn named(uuid: &str, name: &str) -> Option<Value> {
        Some(json!({"uuid": uuid, "name": name}))
    }

    fn create(kind: ResourceKind, body: Value) -> StagedMutation {
        StagedMutation::create(kind, body)
    }

    fn update(kind: ResourceKind, uuid: &str, body: Value) -> StagedMutation {
        StagedMutation::update(kind, uuid, body)
    }

    fn delete(kind: ResourceKind, uuid: &str) -> StagedMutation {
        StagedMutation::delete(kind, uuid)
    }

    fn action(mutation: StagedMutation, preimage: Option<Value>) -> StagedAction {
        StagedAction { mutation, preimage }
    }

    fn outside(limit: &WriteLimit, mutation: StagedMutation, preimage: Option<Value>) -> bool {
        limit.first_outside(&[action(mutation, preimage)]).is_some()
    }

    #[test]
    fn malformed_entries_are_refused() {
        for entries in [
            &[][..],
            &[""],
            &["replace alias"],
            &["update aliases"],
            &["Update alias"],
            &["update alias *"],
            &["update alias two words"],
            &["update alias has-hyphen"],
            &["update alias a_name_of_thirty_two_characters_"],
            &["update rule some_description"],
            &["create alias 6f1c0000-0000-4000-8000-000000000001"],
            &["create rule some_description"],
            &["update alias", "update  alias"],
            &[
                "delete rule 6f1c0000-0000-4000-8000-00000000000a",
                "delete rule 6F1C0000-0000-4000-8000-00000000000A",
            ],
        ] {
            assert!(parse(entries).is_err(), "{entries:?}");
        }
    }

    #[test]
    fn an_error_names_the_entry() {
        assert!(
            parse(&["update alias", "update bogus"])
                .unwrap_err()
                .contains("update bogus")
        );
    }

    #[test]
    fn operation_and_kind_entries_cover_what_they_name() {
        let every = limit(&["update"]);
        assert!(!outside(&every, update(Alias, A, json!({})), named(A, "a")));
        assert!(!outside(&every, update(Rule, A, json!({})), None));
        assert!(outside(&every, delete(Alias, A), named(A, "a")));
        let aliases = limit(&["update alias"]);
        assert!(outside(&aliases, update(Rule, A, json!({})), None));
    }

    #[test]
    fn a_uuid_entry_follows_the_object_not_its_name() {
        let one = limit(&[&format!("update alias {}", A.to_uppercase())]);
        assert!(!outside(
            &one,
            update(Alias, A, json!({"name": "renamed"})),
            named(A, "old")
        ));
        assert!(outside(&one, update(Alias, B, json!({})), named(B, "old")));
    }

    #[test]
    fn a_name_entry_cannot_be_escaped_by_renaming() {
        let one = limit(&["update alias blocklist"]);
        let on = |uuid, device_name, body| {
            outside(&one, update(Alias, uuid, body), named(uuid, device_name))
        };
        assert!(!on(A, "blocklist", json!({"content": "192.0.2.1"})));
        assert!(!on(A, "blocklist", json!({"name": "blocklist"})));
        for body in [
            json!({"name": "other"}),
            json!({"name": ""}),
            json!({"name": null}),
            json!({"name": 7}),
        ] {
            assert!(on(A, "blocklist", body.clone()), "{body}");
        }
        assert!(on(B, "other", json!({"name": "blocklist"})));
        assert!(on(A, "Blocklist", json!({})));
        assert!(
            outside(&one, update(Alias, A, json!({})), None),
            "no pre-image: refused"
        );
        let two = limit(&["update alias a", "update alias b"]);
        assert!(outside(
            &two,
            update(Alias, A, json!({"name": "b"})),
            named(A, "a")
        ));
    }

    #[test]
    fn create_and_delete_by_name_match_exactly() {
        let limit = limit(&["create alias blocklist", "delete alias blocklist"]);
        assert!(!outside(
            &limit,
            create(Alias, json!({"name": "blocklist"})),
            None
        ));
        assert!(outside(
            &limit,
            create(Alias, json!({"name": "blocklist2"})),
            None
        ));
        assert!(outside(&limit, create(Alias, json!({})), None));
        assert!(!outside(&limit, delete(Alias, A), named(A, "blocklist")));
        assert!(outside(&limit, delete(Alias, A), named(A, "other")));
        assert!(
            outside(&limit, delete(Alias, A), None),
            "no pre-image: refused"
        );
    }

    #[test]
    fn the_first_action_outside_is_named_without_device_text() {
        let actions = [
            action(update(Alias, A, json!({})), named(A, "blocklist")),
            action(update(Alias, B, json!({})), named(B, "secret_name")),
        ];
        let text = limit(&["update alias blocklist"])
            .first_outside(&actions)
            .unwrap();
        assert!(text.contains("action 2") && text.contains("update alias") && text.contains(B));
        assert!(!text.contains("secret_name"));
        let requested = [action(create(Alias, json!({"name": "wanted"})), None)];
        assert_eq!(
            limit(&["update"]).first_outside(&requested).unwrap(),
            "action 1 (create alias \"wanted\")"
        );
    }

    #[test]
    fn the_stored_form_is_an_allow_list_and_nothing_else() {
        let limit = limit(&["update  alias blocklist"]);
        assert_eq!(limit.to_string(), "update alias blocklist");
        let stored = serde_json::to_value(&limit).unwrap();
        assert_eq!(stored, json!({"allow": ["update alias blocklist"]}));
        assert_eq!(serde_json::from_value::<WriteLimit>(stored).unwrap(), limit);
        for bad in [
            json!({}),
            json!({"allow": []}),
            json!({"allow": ["update"], "x": 1}),
            json!({"allow": ["update bogus"]}),
        ] {
            assert!(serde_json::from_value::<WriteLimit>(bad).is_err());
        }
    }

    #[test]
    fn a_delete_entry_covers_that_rule_and_nothing_else() {
        let limit = limit(&[&format!("delete rule {A}")]);
        assert!(!outside(&limit, delete(Rule, A), None));
        assert!(outside(&limit, delete(Rule, B), None));
        assert!(outside(&limit, delete(Alias, A), None));
    }

    #[test]
    fn a_1_0_1_token_store_loads_with_no_limit() {
        // As 1.0.1 writes it: no `grant` key.
        let stored = json!({"version": 1, "tokens": [{
            "name": "alias-updater",
            "digest": "sha256:n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg",
            "devices": ["fw-example"],
            "tools": ["get_device_list"],
            "created_at": "2026-01-01T00:00:00.000000000+00:00"
        }]});
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), stored.to_string()).unwrap();
        let loaded = TokenStoreFile::<WriteLimit>::load(file.path()).unwrap();
        let store = loaded.store();
        assert_eq!(store.entries().len(), 1);
        assert!(store.entries()[0].grant.is_none());
    }

    #[test]
    fn the_grant_answers_only_for_what_an_entry_covers_whole() {
        let limit = limit(&["update alias blocklist", "delete rule"]);
        assert!(limit.allows_action(Operation::Update));
        assert!(!limit.allows_action(Operation::Create));
        assert!(limit.allows_subject("alias blocklist"));
        assert!(limit.allows_subject("rule"));
        assert!(limit.allows_subject(&format!("rule {A}")));
        for subject in ["alias", "alias other", "vlan", "bogus", "", "rule a b"] {
            assert!(!limit.allows_subject(subject), "{subject}");
        }
    }
}
