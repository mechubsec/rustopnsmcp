//! Client-side validation for staged alias and filter-rule mutations.
//!
//! OPNsense's alias and filter controllers do no dry-run validation separate
//! from the write itself (`addItem`/`setItem`/`addRule`/`setRule` validate
//! synchronously and report failure in the response body, not through a
//! distinct RPC), so this module is what `opnsense_validate_change_set` can
//! actually check without touching the device: pre-image coverage and body
//! shape.

use crate::error::OpnsenseError;

use super::kinds::{NESTED_SUBKEYS, ProtocolCase};
use super::preimage::{Preimage, ResourceKind, StagedMutation};

/// The writable field set for a resource kind: [`KindSpec::writable`].
///
/// `uuid` is deliberately absent everywhere: it is the controller-assigned
/// address a mutation's `uuid` field already carries, not a body field a
/// caller can set or change.
#[must_use]
pub(crate) const fn writable_fields(kind: ResourceKind) -> &'static [&'static str] {
    kind.spec().writable
}

/// Alias types this server refuses to stage outright.
///
/// A `url` alias makes OPNsense itself fetch an arbitrary remote list on
/// `reconfigure` and periodically thereafter — an outbound request the device
/// makes because a model chose this type, not because a human approved a
/// specific URL. `urltable` is refused too unless the operator configured
/// feed origins ([`FeedOrigins`]), in which case it is allowed only for the
/// pinned mecfeedmcp feed URLs.
const REFUSED_ALIAS_TYPES: &[&str] = &["url", "urltable"];

/// The only paths a `urltable` alias may fetch: mecfeed-serve's
/// `/feeds/{format}/{kind}` route with the `opnsense-url-table` format.
const FEED_PATHS: &[&str] = &[
    "/feeds/opnsense-url-table/address",
    "/feeds/opnsense-url-table/prefix",
    "/feeds/opnsense-url-table/domain",
];

/// `updatefreq` bounds in days, for `urltable` refresh.
const UPDATE_FREQ_DAYS: std::ops::RangeInclusive<f64> = 0.25..=365.0;

/// The mecfeed-serve origins (scheme https, host, port) an operator allows
/// `urltable` aliases to fetch from. Empty (the default) refuses every
/// `urltable` alias.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeedOrigins(Vec<(String, u16)>);

impl FeedOrigins {
    /// Parse operator-supplied origins such as `https://feeds.example.org:8443`.
    ///
    /// # Errors
    ///
    /// Returns a message when an origin is not a bare `https` origin: any
    /// path other than `/`, userinfo, query or fragment is refused.
    pub fn parse(origins: &[String]) -> Result<Self, String> {
        let mut parsed_origins = Vec::new();
        for raw in origins {
            let url = url::Url::parse(raw).map_err(|e| format!("feed origin is not a URL: {e}"))?;
            let bare = url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/";
            if !bare {
                return Err(
                    "feed origin must be a bare https origin (https://host[:port])".to_owned(),
                );
            }
            let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
                return Err("feed origin has no host".to_owned());
            };
            parsed_origins.push((host.to_owned(), port));
        }
        Ok(Self(parsed_origins))
    }

    /// Whether no origin is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Check one `urltable` URL: https, no userinfo/query/fragment, a pinned
    /// origin, and exactly one of [`FEED_PATHS`] with a raw path that equals
    /// its normalised form.
    fn check_url(&self, raw: &str) -> Result<(), String> {
        // The URL is not echoed: it may carry credentials.
        let refuse = |why: &str| Err(format!("a feed url {why}"));
        if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return refuse("contains whitespace or control characters");
        }
        let Ok(url) = url::Url::parse(raw) else {
            return refuse("is not an absolute URL");
        };
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return refuse("must be https with no userinfo, query or fragment");
        }
        let origin_allowed = matches!(
            (url.host_str(), url.port_or_known_default()),
            (Some(host), Some(port)) if self.0.iter().any(|(h, p)| h == host && *p == port)
        );
        if !origin_allowed {
            return refuse("is not on a configured --feed-origin");
        }
        // The raw path is whatever follows the authority; the `url` crate
        // resolves dot segments, `\`, and percent-encoded dots, so a raw
        // path that differs from the normalised one is a trick, not a feed.
        let Some(after_scheme) = raw.strip_prefix("https://") else {
            return refuse("must start with the literal prefix https://");
        };
        let raw_path = after_scheme.find('/').map_or("", |at| &after_scheme[at..]);
        if raw_path != url.path() || !FEED_PATHS.contains(&url.path()) {
            return refuse("path must be exactly one of the opnsense-url-table feed paths");
        }
        Ok(())
    }
}

/// Validate a `urltable` alias body against the configured feed origins.
fn check_urltable(
    object: &serde_json::Map<String, serde_json::Value>,
    feed_origins: &FeedOrigins,
) -> Result<(), String> {
    if feed_origins.is_empty() {
        return Err("no --feed-origin is configured, so urltable aliases are refused".to_owned());
    }
    let content = object
        .get("content")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    // `content` is a set written as one string; either separator is accepted.
    let urls: Vec<&str> = content.split(['\n', ',']).collect();
    if urls.iter().all(|url| url.is_empty()) {
        return Err("a urltable alias must name at least one feed URL in content".to_owned());
    }
    for raw in urls {
        feed_origins.check_url(raw)?;
    }
    // Required here so an update cannot inherit an out-of-bounds interval.
    match object.get("updatefreq") {
        Some(serde_json::Value::String(text)) if text.is_empty() => {
            Err("a urltable alias needs a non-empty updatefreq".to_owned())
        }
        Some(_) => Ok(()),
        None => Err("a urltable alias must set updatefreq (days)".to_owned()),
    }
}

/// Bound `updatefreq` (days): a finite number inside [`UPDATE_FREQ_DAYS`].
fn check_update_freq(value: &serde_json::Value) -> Result<(), String> {
    let days = match value {
        // A JSON number would never equal the string the device reports back,
        // so verification would misread a landed write; require a string.
        serde_json::Value::String(s) if s.is_empty() => return Ok(()),
        serde_json::Value::String(s) => s.parse::<f64>().ok(),
        _ => None,
    };
    match days {
        Some(d) if UPDATE_FREQ_DAYS.contains(&d) => Ok(()),
        _ => Err(format!(
            "updatefreq {value} must be a string number of days from {} to {}",
            UPDATE_FREQ_DAYS.start(),
            UPDATE_FREQ_DAYS.end()
        )),
    }
}

/// Refuse a change set that stages mutations against more than one resource
/// kind.
///
/// `reconfigure` (aliases) and `apply` (filter rules) are separate device-side
/// commits; loading a mixed batch would need both to run for the whole batch
/// to be fully live, which this server's single-commit-per-apply lifecycle
/// does not do. Refusing the mix at staging time keeps that gap from ever
/// reaching an approver.
///
/// # Errors
///
/// Returns [`OpnsenseError::WriteRefused`] naming both kinds found.
pub fn check_single_resource_kind(mutations: &[StagedMutation]) -> Result<(), OpnsenseError> {
    let mut kinds = mutations.iter().map(StagedMutation::kind);
    let Some(first) = kinds.next() else {
        return Ok(());
    };
    if let Some(other) = kinds.find(|kind| *kind != first) {
        return Err(OpnsenseError::WriteRefused(format!(
            "a change set may stage only one resource kind at a time; this one mixes {} and {}",
            first.noun(),
            other.noun()
        )));
    }
    Ok(())
}

/// Refuse a staged mutation whose body sets a field outside the writable
/// set, sets a refused alias type, or a create missing a required field.
///
/// Runs on the mutation list alone — no pre-image or device round trip
/// needed — so it can run at staging time, before a bad mutation ever enters
/// a change set a human might approve.
///
/// # Errors
///
/// Returns [`OpnsenseError::WriteRefused`] naming the mutation and the field,
/// type, or omission that was refused.
pub fn check_writable_fields(
    mutations: &[StagedMutation],
    feed_origins: &FeedOrigins,
) -> Result<(), OpnsenseError> {
    for mutation in mutations {
        let kind = mutation.kind();
        let body = match mutation {
            StagedMutation::Create { body, .. } | StagedMutation::Update { body, .. } => body,
            StagedMutation::Delete { .. } => continue,
        };

        let Some(object) = body.as_object() else {
            return Err(OpnsenseError::WriteRefused(format!(
                "staged {} has a non-object body ({body}); the body must be a JSON object \
                 naming only writable fields",
                mutation.preview()
            )));
        };

        let fields = writable_fields(kind);
        for field in object.keys() {
            if !fields.contains(&field.as_str()) {
                return Err(OpnsenseError::WriteRefused(format!(
                    "staged {} sets field '{field}', which this server refuses to write; \
                     writable fields are: {}",
                    mutation.preview(),
                    fields.join(", ")
                )));
            }
        }

        for field in kind.spec().nested {
            let Some(nested) = object.get(*field) else {
                continue;
            };
            let Some(subkeys) = nested.as_object() else {
                return Err(OpnsenseError::WriteRefused(format!(
                    "staged {} sets '{field}' to a non-object; it must be an object with only \
                     the keys {}",
                    mutation.preview(),
                    NESTED_SUBKEYS.join(", ")
                )));
            };
            if let Some(refused) = subkeys
                .keys()
                .find(|subkey| !NESTED_SUBKEYS.contains(&subkey.as_str()))
            {
                return Err(OpnsenseError::WriteRefused(format!(
                    "staged {} sets '{field}.{refused}', which this server refuses to write; \
                     writable keys are: {}",
                    mutation.preview(),
                    NESTED_SUBKEYS.join(", ")
                )));
            }
        }

        if kind == ResourceKind::Alias {
            let alias_type = object.get("type").and_then(serde_json::Value::as_str);
            let content = object.get("content").and_then(serde_json::Value::as_str);
            let refuse = |why: String| {
                Err(OpnsenseError::WriteRefused(format!(
                    "staged {} refused: {why}",
                    mutation.preview()
                )))
            };
            match alias_type {
                Some("urltable") => {
                    if let Err(why) = check_urltable(object, feed_origins) {
                        return refuse(why);
                    }
                }
                Some(refused) if REFUSED_ALIAS_TYPES.contains(&refused) => {
                    return refuse(format!(
                        "type '{refused}' makes the device itself fetch a remote URL on \
                         reconfigure, an outbound request this server does not let a model \
                         trigger"
                    ));
                }
                // An update may omit `type`; a URL in its content could then
                // repoint an existing url/urltable alias unchecked.
                None if content.is_some_and(|c| c.contains("://")) => {
                    return refuse(
                        "content holds a URL but the body names no type; stage type \
                         'urltable' with it"
                            .to_owned(),
                    );
                }
                _ => {}
            }
            if let Some(freq) = object.get("updatefreq")
                && let Err(why) = check_update_freq(freq)
            {
                return refuse(why);
            }
        }

        if matches!(mutation, StagedMutation::Create { .. }) {
            for required in kind.spec().required {
                let present = object
                    .get(*required)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| !value.is_empty());
                if !present {
                    return Err(OpnsenseError::WriteRefused(format!(
                        "staged {} is missing required field '{required}'",
                        mutation.preview()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Staged fields whose value is really a set, written as one string: OPNsense
/// accepts (and its own `getItem`/`getRule` response settles into) a sorted,
/// deduplicated list joined by a fixed separator.
const MULTI_VALUE_FIELDS: &[(&str, &str)] = &[
    ("content", "\n"),
    ("proto", ","),
    ("protocol", ","),
    ("categories", ","),
    ("category", ","),
    ("interface", ","),
    ("source_net", ","),
    ("destination_net", ","),
    ("network", ","),
    ("ip", ","),
    ("hwaddr", ","),
    ("cnames", ","),
    ("aliases", ","),
    ("set_tag", ","),
];

/// Canonicalize one multi-value field's raw string to the sorted,
/// deduplicated, fixed-separator form [`flatten_for_write`] recovers from a
/// landed write.
///
/// Accepts either separator on input (callers may stage `content` as
/// newline- or comma-joined) so the canonical form does not depend on which
/// one a caller happened to use.
fn canonicalize_multi_value(raw: &str, separator: &str) -> String {
    let mut parts: Vec<&str> = raw
        .split(['\n', ','])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    parts.sort_unstable();
    parts.dedup();
    parts.join(separator)
}

/// Canonicalize multi-value fields (`content`, `proto`, `categories`,
/// `interface`, the network and DHCP lists, ...) and the case of `protocol`
/// in every staged create/update body, including the `source` and
/// `destination` objects of a port forward.
///
/// Must run before a mutation is staged (persisted into a change set a human
/// can approve): the plan, its digest, the preview, and later
/// reconciliation (`client::reconcile_indeterminate`) and verification
/// (`apply::verify_applied`) all compare the staged body against
/// [`flatten_for_write`]'s output, which is always sorted, fixed-separator
/// and in the case the device stores. Without this, a staged value that
/// landed correctly but was written in a different order, with a different
/// separator or in another case reads as a mismatch purely from formatting —
/// misreporting a landed update as `NotApplied` during indeterminate
/// reconciliation, or as `AppliedUnverified` during post-apply verification.
pub fn canonicalize_mutations(mutations: &mut [StagedMutation]) {
    for mutation in mutations {
        let kind = mutation.kind();
        let body = match mutation {
            StagedMutation::Create { body, .. } | StagedMutation::Update { body, .. } => body,
            StagedMutation::Delete { .. } => continue,
        };
        let Some(object) = body.as_object_mut() else {
            continue;
        };
        canonicalize_object(object, kind.spec().protocol_case);
        for field in kind.spec().nested {
            if let Some(nested) = object
                .get_mut(*field)
                .and_then(serde_json::Value::as_object_mut)
            {
                canonicalize_object(nested, None);
            }
        }
    }
}

fn canonicalize_object(
    object: &mut serde_json::Map<String, serde_json::Value>,
    protocol_case: Option<ProtocolCase>,
) {
    for (field, separator) in MULTI_VALUE_FIELDS {
        if let Some(canonical) = object
            .get(*field)
            .and_then(serde_json::Value::as_str)
            .map(|raw| canonicalize_multi_value(raw, separator))
        {
            object.insert((*field).to_owned(), serde_json::Value::String(canonical));
        }
    }
    let Some(case) = protocol_case else {
        return;
    };
    let Some(protocol) = object
        .get("protocol")
        .and_then(serde_json::Value::as_str)
        .map(|protocol| match case {
            // The device stores `any` lower case whatever the model's case.
            _ if protocol.eq_ignore_ascii_case("any") => "any".to_owned(),
            ProtocolCase::Upper => protocol.to_ascii_uppercase(),
            ProtocolCase::Lower => protocol.to_ascii_lowercase(),
        })
    else {
        return;
    };
    object.insert("protocol".to_owned(), serde_json::Value::String(protocol));
}

/// Flatten a `getItem`/`getRule`-shaped body into the flat shape
/// `addItem`/`setItem`/`addRule`/`setRule` accept.
///
/// OPNsense's MVC controllers echo option and list fields back from
/// `getItem`/`getRule` as a map of `{value: label, selected: 0|1}` per choice
/// (for example `type`, `proto`, `interface`, `categories`, `content`,
/// `action`, `protocol`), not as the flat string or comma-list
/// `setItem`/`setRule` requires. Replaying a `getItem`/`getRule` body verbatim
/// into `setItem`/`addItem`/`setRule`/`addRule` — which is exactly what
/// rollback does — either gets refused as malformed or, worse, silently drops
/// the field.
///
/// Only the writable field set for `kind` survives into the result: a
/// pre-image can carry read-only fields (`uuid`, computed counters, and so
/// on) that must never be replayed into a write.
///
/// # Errors
///
/// Never returns an error. A field whose shape this function does not
/// recognise (neither a flat scalar nor a `{value, selected}` map) is passed
/// through unchanged rather than dropped, since refusing silently would be
/// worse than an odd value the write endpoint can reject on its own.
#[must_use]
pub fn flatten_for_write(kind: ResourceKind, get_item: &serde_json::Value) -> serde_json::Value {
    let mut flat = serde_json::Map::new();

    let Some(object) = get_item.as_object() else {
        return get_item.clone();
    };

    for field in writable_fields(kind) {
        let Some(value) = object.get(*field) else {
            continue;
        };
        let flattened = match value.as_object() {
            // Only the writable subkeys: the volatile `address` is read back
            // but never written.
            Some(nested) if kind.spec().nested.contains(field) => serde_json::Value::Object(
                NESTED_SUBKEYS
                    .iter()
                    .filter_map(|subkey| {
                        let subvalue = nested.get(*subkey)?;
                        Some(((*subkey).to_owned(), flatten_field(subkey, subvalue)))
                    })
                    .collect(),
            ),
            _ => flatten_field(field, value),
        };
        flat.insert((*field).to_owned(), flattened);
    }

    serde_json::Value::Object(flat)
}

/// Flatten one field's value from `getItem`/`getRule` shape to
/// `setItem`/`setRule` shape.
///
/// PHP encodes a choice map whose keys are 0, 1, 2… as a JSON list, and an
/// empty one as `[]`. The device answers HTTP 500 if either is sent back.
fn flatten_field(field: &str, value: &serde_json::Value) -> serde_json::Value {
    let options: Vec<(String, &serde_json::Value)> = match value {
        serde_json::Value::Object(map) => map.iter().map(|(key, v)| (key.clone(), v)).collect(),
        serde_json::Value::Array(list) => list
            .iter()
            .enumerate()
            .map(|(index, v)| (index.to_string(), v))
            .collect(),
        _ => return value.clone(),
    };

    // A flat scalar never round-trips as a JSON object; a `{value, selected}`
    // choice map always does. Anything else here is not this shape, so it is
    // passed through unchanged rather than mangled.
    let is_choice_map = options
        .iter()
        .all(|(_, choice)| choice.is_object() && choice.get("selected").is_some());
    if !is_choice_map {
        return value.clone();
    }

    let separator = if field == "content" { "\n" } else { "," };

    let mut selected: Vec<&str> = options
        .iter()
        .filter(|(_, choice)| {
            matches!(
                choice.get("selected"),
                Some(serde_json::Value::Number(n)) if n.as_i64() == Some(1)
            ) || matches!(choice.get("selected"), Some(serde_json::Value::String(s)) if s == "1")
        })
        .map(|(key, _)| key.as_str())
        .collect();
    selected.sort_unstable();

    serde_json::Value::String(selected.join(separator))
}

/// Refuse a plan naming a mutation the pre-image does not cover.
///
/// A mutation outside the pre-image is either a plan built against the wrong
/// snapshot or a UUID nobody ever fetched, and either way apply cannot be
/// trusted to know what it is overwriting.
///
/// # Errors
///
/// Returns [`OpnsenseError::Malformed`] naming the uncovered mutation.
pub fn validate_locally(
    preimage: &Preimage,
    mutations: &[StagedMutation],
) -> Result<(), OpnsenseError> {
    for mutation in mutations {
        if !preimage.covers(mutation) {
            return Err(OpnsenseError::Malformed(format!(
                "mutation {} references a resource not in the pre-image",
                mutation.preview()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        FeedOrigins, check_single_resource_kind, check_writable_fields, flatten_for_write,
        validate_locally,
    };
    use crate::changeset::{Preimage, ResourceKind, StagedMutation};
    use serde_json::json;

    #[test]
    fn a_create_with_name_and_type_is_accepted() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({
                "name": "web_servers",
                "type": "host",
                "content": "10.0.0.1"
            }),
        )];
        assert!(check_writable_fields(&mutations, &FeedOrigins::default()).is_ok());
    }

    #[test]
    fn a_create_missing_type_is_refused() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({"name": "web_servers"}),
        )];
        let error =
            check_writable_fields(&mutations, &FeedOrigins::default()).expect_err("missing type");
        assert!(error.to_string().contains("type"), "{error}");
    }

    #[test]
    fn a_disallowed_field_is_refused() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({
                "name": "x",
                "type": "host",
                "uuid": "should-not-be-settable"
            }),
        )];
        let error = check_writable_fields(&mutations, &FeedOrigins::default())
            .expect_err("uuid is not writable");
        assert!(error.to_string().contains("uuid"), "{error}");
    }

    #[test]
    fn an_update_may_omit_name_and_type() {
        let mutations = vec![StagedMutation::update(
            ResourceKind::Alias,
            "u1",
            json!({"content": "10.0.0.2"}),
        )];
        assert!(check_writable_fields(&mutations, &FeedOrigins::default()).is_ok());
    }

    #[test]
    fn a_delete_needs_no_body_check() {
        let mutations = vec![StagedMutation::delete(ResourceKind::Alias, "u1")];
        assert!(check_writable_fields(&mutations, &FeedOrigins::default()).is_ok());
    }

    /// A `url`/`urltable` alias makes the device itself fetch a remote URL on
    /// `reconfigure`. This phase must refuse both a create and an update that
    /// set that type, not only rely on a human catching it in review.
    #[test]
    fn a_url_type_create_is_refused() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({
                "name": "blocklist",
                "type": "urltable",
                "content": "https://example.org/list.txt"
            }),
        )];
        let error = check_writable_fields(&mutations, &FeedOrigins::default())
            .expect_err("urltable must be refused");
        assert!(error.to_string().contains("urltable"), "{error}");
    }

    #[test]
    fn a_url_type_update_is_refused() {
        let mutations = vec![StagedMutation::update(
            ResourceKind::Alias,
            "u1",
            json!({"type": "url"}),
        )];
        let error = check_writable_fields(&mutations, &FeedOrigins::default())
            .expect_err("url must be refused");
        assert!(error.to_string().contains("'url'"), "{error}");
    }

    const FEED: &str = "https://feeds.example.org:8443/feeds/opnsense-url-table";

    fn origins() -> FeedOrigins {
        FeedOrigins::parse(&["https://feeds.example.org:8443".to_owned()]).expect("origin")
    }

    fn urltable_create(content: &str) -> Vec<StagedMutation> {
        vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({"name": "mecfeed", "type": "urltable", "content": content, "updatefreq": "1"}),
        )]
    }

    #[test]
    fn urltable_is_refused_when_no_origin_is_configured() {
        let mutations = urltable_create(&format!("{FEED}/address"));
        let error = check_writable_fields(&mutations, &FeedOrigins::default()).expect_err("unset");
        assert!(error.to_string().contains("--feed-origin"), "{error}");
    }

    #[test]
    fn url_type_stays_refused_even_with_an_origin() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({"name": "x", "type": "url", "content": format!("{FEED}/address")}),
        )];
        assert!(check_writable_fields(&mutations, &origins()).is_err());
    }

    #[test]
    fn pinned_feed_urls_are_accepted() {
        for url in [
            format!("{FEED}/address"),
            format!("{FEED}/prefix"),
            format!("{FEED}/domain"),
            // host case and the default port are normalised
            "https://FEEDS.example.org:8443/feeds/opnsense-url-table/domain".to_owned(),
            format!("{FEED}/address\n{FEED}/prefix"),
            format!("{FEED}/address,{FEED}/prefix"),
        ] {
            let result = check_writable_fields(&urltable_create(&url), &origins());
            assert!(result.is_ok(), "{url}: {result:?}");
        }
        let default_port =
            FeedOrigins::parse(&["https://feeds.example.org".to_owned()]).expect("origin");
        for url in [
            "https://feeds.example.org/feeds/opnsense-url-table/address",
            "https://feeds.example.org:443/feeds/opnsense-url-table/address",
        ] {
            assert!(
                check_writable_fields(&urltable_create(url), &default_port).is_ok(),
                "{url}"
            );
        }
    }

    #[test]
    fn urltable_tricks_are_refused() {
        let bad = [
            "http://feeds.example.org:8443/feeds/opnsense-url-table/address",
            "feeds/opnsense-url-table/address",
            "https://feeds.example.org/feeds/opnsense-url-table/address",
            "https://feeds.example.org:9000/feeds/opnsense-url-table/address",
            "https://evil.example.org:8443/feeds/opnsense-url-table/address",
            "https://feeds.example.org.:8443/feeds/opnsense-url-table/address",
            "https://feeds.example.org:8443.evil.org/feeds/opnsense-url-table/address",
            concat!(
                "https://user",
                "@feeds.example.org:8443/feeds/opnsense-url-table/address"
            ),
            concat!(
                "https://feeds.example.org:8443",
                "@evil.org/feeds/opnsense-url-table/address"
            ),
            "https://feeds.example.org:8443/feeds/opnsense-url-table/address?x=1",
            "https://feeds.example.org:8443/feeds/opnsense-url-table/address?",
            "https://feeds.example.org:8443/feeds/opnsense-url-table/address#f",
            "https://feeds.example.org:8443/feeds/opnsense-url-table/address/",
            "https://feeds.example.org:8443/feeds/opnsense-url-table/other",
            "https://feeds.example.org:8443/feeds/opnsense-url-table",
            "https://feeds.example.org:8443",
            "https://feeds.example.org:8443/",
            "https://feeds.example.org:8443//feeds/opnsense-url-table/address",
            "https://feeds.example.org:8443/feeds//opnsense-url-table/address",
            "https://feeds.example.org:8443/feeds/./opnsense-url-table/address",
            "https://feeds.example.org:8443/feeds/x/../opnsense-url-table/address",
            "https://feeds.example.org:8443/feeds/%2e%2e/feeds/opnsense-url-table/address",
            "https://feeds.example.org:8443/feeds/opnsense%2Durl-table/address",
            "https://feeds.example.org:8443/feeds/opnsense-url-table/%61ddress",
            "https://feeds.example.org:8443\\feeds\\opnsense-url-table\\address",
            "https://feeds.example.org:8443/feeds/opnsense-url-table/address ",
            "https:\u{ff46}eeds.example.org:8443/feeds/opnsense-url-table/address",
            "https:/feeds.example.org:8443/feeds/opnsense-url-table/address",
            "https://feeds.example.org:8443/feeds/opnsense-url-table/Address",
            "",
        ];
        for url in bad {
            assert!(
                check_writable_fields(&urltable_create(url), &origins()).is_err(),
                "{url:?}"
            );
        }
        // one good URL does not launder a bad one
        let mixed = format!("{FEED}/address\nhttps://evil.example.org/x");
        assert!(check_writable_fields(&urltable_create(&mixed), &origins()).is_err());
    }

    #[test]
    fn urltable_update_without_type_cannot_carry_a_url() {
        let mutations = vec![StagedMutation::update(
            ResourceKind::Alias,
            "u1",
            json!({"content": format!("{FEED}/address")}),
        )];
        assert!(check_writable_fields(&mutations, &origins()).is_err());
    }

    #[test]
    fn updatefreq_is_bounded() {
        for (freq, ok) in [
            ("0.25", true),
            ("1", true),
            ("365", true),
            ("0", false),
            ("0.1", false),
            ("366", false),
            ("NaN", false),
            ("inf", false),
            ("abc", false),
        ] {
            let mutations = vec![StagedMutation::create(
                ResourceKind::Alias,
                json!({"name": "m", "type": "urltable", "updatefreq": freq,
                       "content": format!("{FEED}/address")}),
            )];
            assert_eq!(
                check_writable_fields(&mutations, &origins()).is_ok(),
                ok,
                "{freq}"
            );
        }
    }

    #[test]
    fn a_numeric_updatefreq_is_refused() {
        let body =
            json!({"type": "urltable", "content": format!("{FEED}/address"), "updatefreq": 1});
        let mutations = vec![StagedMutation::update(ResourceKind::Alias, "u1", body)];
        assert!(check_writable_fields(&mutations, &origins()).is_err());
    }

    #[test]
    fn urltable_requires_a_bounded_updatefreq() {
        for body in [
            json!({"type": "urltable", "content": format!("{FEED}/address")}),
            json!({"type": "urltable", "content": format!("{FEED}/address"), "updatefreq": ""}),
        ] {
            let mutations = vec![StagedMutation::update(ResourceKind::Alias, "u1", body)];
            assert!(check_writable_fields(&mutations, &origins()).is_err());
        }
    }

    #[test]
    fn feed_origin_must_be_a_bare_https_origin() {
        for bad in [
            "http://h",
            "https://h/path",
            "https://u@h",
            "https://h?q",
            "h",
            "https://h/#f",
        ] {
            assert!(FeedOrigins::parse(&[bad.to_owned()]).is_err(), "{bad}");
        }
        assert!(FeedOrigins::parse(&[]).expect("empty").is_empty());
    }

    #[test]
    fn a_mutation_outside_the_preimage_is_refused() {
        let preimage = Preimage::from_resources(vec![json!({"uuid": "a"})]);
        let mutations = vec![StagedMutation::update(ResourceKind::Alias, "b", json!({}))];
        assert!(validate_locally(&preimage, &mutations).is_err());
    }

    /// A realistic `getItem` response for a host alias: option fields come
    /// back as `{value, selected}` maps, not flat strings. Replaying this
    /// verbatim into `setItem` (what rollback used to do) would either be
    /// refused as malformed or silently drop the field; flattening must
    /// recover the flat shape `setItem` actually accepts.
    #[test]
    fn flatten_for_write_recovers_setitem_shape_from_getitem_shape() {
        let get_item = json!({
            "uuid": "11111111-1111-4111-8111-111111111111",
            "name": "web_servers",
            "type": {
                "host": {"value": "Host(s)", "selected": 1},
                "network": {"value": "Network(s)", "selected": 0},
                "urltable": {"value": "URL Table", "selected": 0},
            },
            "content": {
                "10.0.0.1": {"value": "10.0.0.1", "selected": 1},
                "10.0.0.2": {"value": "10.0.0.2", "selected": 1},
            },
            "proto": {
                "IPv4": {"value": "IPv4", "selected": 1},
                "IPv6": {"value": "IPv6", "selected": 0},
            },
            "description": "web servers",
            "enabled": "1",
        });

        let flat = flatten_for_write(ResourceKind::Alias, &get_item);

        assert_eq!(flat.get("name"), Some(&json!("web_servers")));
        assert_eq!(flat.get("type"), Some(&json!("host")));
        assert_eq!(flat.get("content"), Some(&json!("10.0.0.1\n10.0.0.2")));
        assert_eq!(flat.get("proto"), Some(&json!("IPv4")));
        assert_eq!(flat.get("description"), Some(&json!("web servers")));
        assert_eq!(flat.get("enabled"), Some(&json!("1")));
        // `uuid` is not writable and must not survive flattening.
        assert!(flat.get("uuid").is_none());
    }

    #[test]
    fn flatten_for_write_accepts_a_live_alias_get_item() {
        let live = crate::testing::fixture("alias_get_item");
        let flat = flatten_for_write(ResourceKind::Alias, &live["alias"]);
        assert!(flat["type"].is_string() && flat["content"].is_string());
    }

    #[test]
    fn every_writable_field_exists_in_the_live_bodies() {
        let alias = crate::testing::fixture("alias_get_item");
        let rule = crate::testing::fixture("rule_get_item");
        for field in ResourceKind::Alias.spec().writable {
            assert!(alias["alias"].get(*field).is_some(), "alias {field}");
        }
        for field in ResourceKind::Rule.spec().writable {
            assert!(rule["rule"].get(*field).is_some(), "rule {field}");
        }
    }

    /// A field this function does not recognise as either shape is passed
    /// through unchanged rather than dropped or mangled.
    #[test]
    fn flatten_for_write_passes_through_unrecognised_shapes() {
        let get_item = json!({"name": "x", "counters": 42});
        let flat = flatten_for_write(ResourceKind::Alias, &get_item);
        assert_eq!(flat.get("counters"), Some(&json!(42)));
    }

    /// A non-object input (defensive: `getItem` should always return an
    /// object) must not panic.
    #[test]
    fn flatten_for_write_on_a_non_object_returns_it_unchanged() {
        let value = json!("not an object");
        assert_eq!(flatten_for_write(ResourceKind::Alias, &value), value);
    }

    /// A staged `content` in a different order, or comma-separated rather
    /// than newline-separated, must be rewritten to exactly the sorted,
    /// newline-joined form `flatten_for_write` recovers from a landed write
    /// — otherwise a value that lands correctly reads as `NotApplied` during
    /// indeterminate reconciliation, or `AppliedUnverified` during
    /// post-apply verification, purely because of formatting.
    #[test]
    fn canonicalize_mutations_normalizes_unsorted_and_comma_separated_content() {
        use super::canonicalize_mutations;

        let mut unsorted = vec![StagedMutation::update(
            ResourceKind::Alias,
            "u1",
            json!({"content": "10.0.0.2\n10.0.0.1"}),
        )];
        canonicalize_mutations(&mut unsorted);
        assert_eq!(
            unsorted[0].clone(),
            StagedMutation::update(
                ResourceKind::Alias,
                "u1",
                json!({"content": "10.0.0.1\n10.0.0.2"})
            )
        );

        let mut comma_separated = vec![StagedMutation::create(
            ResourceKind::Alias,
            json!({
                "name": "web_servers",
                "type": "host",
                "content": "10.0.0.2,10.0.0.1",
            }),
        )];
        canonicalize_mutations(&mut comma_separated);
        let StagedMutation::Create { body, .. } = &comma_separated[0] else {
            unreachable!("staged as a create");
        };
        assert_eq!(body.get("content"), Some(&json!("10.0.0.1\n10.0.0.2")));
    }

    /// `proto` and `categories` are comma-joined, not newline-joined, and
    /// must canonicalize to that separator regardless of what order or
    /// separator the caller staged them with. Duplicates are also collapsed,
    /// since the device's own `getItem` response never repeats a selection.
    #[test]
    fn canonicalize_mutations_normalizes_proto_and_categories() {
        use super::canonicalize_mutations;

        let mut mutations = vec![StagedMutation::update(
            ResourceKind::Alias,
            "u1",
            json!({"proto": "IPv6,IPv4,IPv4", "categories": "b\na"}),
        )];
        canonicalize_mutations(&mut mutations);
        let StagedMutation::Update { body, .. } = &mutations[0] else {
            unreachable!("staged as an update");
        };
        assert_eq!(body.get("proto"), Some(&json!("IPv4,IPv6")));
        assert_eq!(body.get("categories"), Some(&json!("a,b")));
    }

    /// A delete has no body to canonicalize and must not panic.
    /// A staged value must equal what `flatten_for_write` recovers from the
    /// device: sorted lists, and the case each model stores for `protocol`.
    #[test]
    fn canonicalize_mutations_matches_the_stored_form_of_the_new_kinds() {
        use super::canonicalize_mutations;
        let mut mutations = vec![
            StagedMutation::create(
                ResourceKind::PortForward,
                json!({"interface": "wan,lan", "protocol": "TCP",
                    "destination": {"network": "b_net,a_net", "port": "443"}}),
            ),
            StagedMutation::create(ResourceKind::OutboundNat, json!({"protocol": "tcp"})),
            StagedMutation::create(ResourceKind::OutboundNat, json!({"protocol": "ANY"})),
            StagedMutation::create(
                ResourceKind::DhcpHost,
                json!({"ip": "192.0.2.9,192.0.2.2", "cnames": "b.example.org,a.example.org"}),
            ),
        ];
        canonicalize_mutations(&mut mutations);
        let bodies: Vec<_> = mutations
            .iter()
            .map(|mutation| match mutation {
                StagedMutation::Create { body, .. } => body.clone(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            bodies[0],
            json!({"interface": "lan,wan", "protocol": "tcp",
                "destination": {"network": "a_net,b_net", "port": "443"}})
        );
        assert_eq!(bodies[1], json!({"protocol": "TCP"}));
        assert_eq!(
            bodies[2],
            json!({"protocol": "any"}),
            "any is always lower case"
        );
        assert_eq!(
            bodies[3],
            json!({"ip": "192.0.2.2,192.0.2.9", "cnames": "a.example.org,b.example.org"})
        );
    }

    #[test]
    fn canonicalize_mutations_skips_deletes() {
        use super::canonicalize_mutations;

        let mut mutations = vec![StagedMutation::delete(ResourceKind::Alias, "u1")];
        canonicalize_mutations(&mut mutations);
        assert_eq!(
            mutations,
            vec![StagedMutation::delete(ResourceKind::Alias, "u1")]
        );
    }

    #[test]
    fn a_rule_create_requires_action_and_interface() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Rule,
            json!({"description": "Allow LAN to any"}),
        )];
        let error = check_writable_fields(&mutations, &FeedOrigins::default())
            .expect_err("missing action/interface");
        assert!(error.to_string().contains("action"), "{error}");
    }

    #[test]
    fn a_rule_create_with_action_and_interface_is_accepted() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Rule,
            json!({"action": "pass", "interface": "lan", "description": "Allow LAN to any"}),
        )];
        assert!(check_writable_fields(&mutations, &FeedOrigins::default()).is_ok());
    }

    /// An alias-only field (e.g. `content`) staged on a rule mutation must be
    /// refused the same as any other field outside the rule's writable set.
    #[test]
    fn an_alias_only_field_on_a_rule_is_refused() {
        let mutations = vec![StagedMutation::create(
            ResourceKind::Rule,
            json!({"action": "pass", "interface": "lan", "content": "10.0.0.1"}),
        )];
        let error = check_writable_fields(&mutations, &FeedOrigins::default())
            .expect_err("content is alias-only");
        assert!(error.to_string().contains("content"), "{error}");
    }

    #[test]
    fn a_single_kind_change_set_is_accepted() {
        let mutations = vec![
            StagedMutation::create(ResourceKind::Alias, json!({"name": "a", "type": "host"})),
            StagedMutation::delete(ResourceKind::Alias, "u1"),
        ];
        assert!(check_single_resource_kind(&mutations).is_ok());
    }

    #[test]
    fn a_mixed_kind_change_set_is_refused() {
        let mutations = vec![
            StagedMutation::create(ResourceKind::Alias, json!({"name": "a", "type": "host"})),
            StagedMutation::create(
                ResourceKind::Rule,
                json!({"action": "pass", "interface": "lan"}),
            ),
        ];
        let error = check_single_resource_kind(&mutations).expect_err("mixed kinds refused");
        assert!(error.to_string().contains("alias"), "{error}");
        assert!(error.to_string().contains("firewall rule"), "{error}");
    }

    #[test]
    fn an_empty_change_set_has_no_kind_to_conflict() {
        assert!(check_single_resource_kind(&[]).is_ok());
    }

    /// Live 26.7.5: a device with no categories answers `"category": []`, and
    /// refuses that same value with HTTP 500 when it is written back.
    #[test]
    fn a_choice_map_php_encoded_as_a_list_is_flattened() {
        let port_forward = serde_json::json!({"descr": "a", "category": []});
        assert_eq!(
            flatten_for_write(ResourceKind::PortForward, &port_forward)["category"],
            ""
        );
        let vlan = serde_json::json!({"pcp": [
            {"value": "Best Effort", "selected": 0},
            {"value": "Background", "selected": 1},
        ]});
        assert_eq!(flatten_for_write(ResourceKind::Vlan, &vlan)["pcp"], "1");
    }
}
