//! Identity reads: certificate expiry, users, groups.
//!
//! Rows carry secrets (private keys, password hashes, OTP seeds, API keys),
//! so each row is rebuilt through a [`FieldAllowlist`] (plan P4 D1): a field
//! OPNsense adds later is dropped, not leaked.

use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::OpnsenseError;
use crate::model::SearchResponse;
use crate::tools::read::{ListArgs, page_request, search_page, to_json};
use mecmcp_redact::projection::FieldAllowlist;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

const CERT_FIELDS: FieldAllowlist = FieldAllowlist::new(&[
    "uuid",
    "refid",
    "descr",
    "name",
    "commonname",
    "caref",
    "cert_type",
    "key_type",
    "digest",
    "valid_from",
    "valid_to",
    "in_use",
    "refcount",
]);

const USER_FIELDS: FieldAllowlist = FieldAllowlist::new(&[
    "uuid",
    "uid",
    "name",
    "disabled",
    "scope",
    "expires",
    "comment",
    "descr",
    "email",
    "shell",
    "language",
    "group_memberships",
    "%group_memberships",
    "is_admin",
    "shell_warning",
]);

const GROUP_FIELDS: FieldAllowlist = FieldAllowlist::new(&[
    "uuid",
    "gid",
    "name",
    "scope",
    "description",
    "priv",
    "%priv",
    "member",
    "%member",
    "source_networks",
]);

/// `get_opnsense_cert_expiry_report`: certificates and CAs, soonest expiry first.
///
/// Each item gets `kind` (`certificate` or `ca`), integer `days_remaining`
/// and `expired`, from `valid_to` (Unix seconds). An unparseable date has
/// `days_remaining: null` and sorts first.
///
/// # Errors
/// Transport errors, or [`OpnsenseError::Malformed`] for a response without rows.
pub async fn cert_expiry_report(client: &OpnsenseClient) -> Result<Value, OpnsenseError> {
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX);
    let mut items = Vec::new();
    for (kind, path) in [
        ("certificate", endpoints::CERTS_SEARCH),
        ("ca", endpoints::CAS_SEARCH),
    ] {
        let body = json!({"current": 1, "rowCount": -1, "searchPhrase": ""});
        let parsed = SearchResponse::parse(&client.post(path, &body).await?)?;
        for row in &parsed.rows {
            let valid_to = unix_seconds(row.get("valid_to"));
            let mut item = CERT_FIELDS.project(row);
            if let Some(object) = item.as_object_mut() {
                object.insert("kind".to_owned(), json!(kind));
                object.insert(
                    "days_remaining".to_owned(),
                    json!(valid_to.map(|end| (end - now).div_euclid(86_400))),
                );
                object.insert("expired".to_owned(), json!(valid_to.map(|end| end < now)));
            }
            items.push((valid_to, item));
        }
    }
    items.sort_by_key(|(valid_to, _)| *valid_to);
    let items: Vec<Value> = items.into_iter().map(|(_, item)| item).collect();
    Ok(json!({"total": items.len(), "items": items}))
}

/// `list_opnsense_users`: users, allow-listed, plus `has_otp`, `has_api_access`
/// and `has_authorized_keys` in place of the secrets themselves.
///
/// # Errors
/// As [`crate::tools::read::list_interfaces`], minus the search refusal.
pub async fn list_users(client: &OpnsenseClient, args: &ListArgs) -> Result<Value, OpnsenseError> {
    let page = page_request(args)?;
    let mut page = search_page(client, endpoints::USERS_SEARCH, args, &page).await?;
    page.rows = page
        .rows
        .iter()
        .map(|row| {
            let mut user = USER_FIELDS.project(row);
            if let Some(object) = user.as_object_mut() {
                object.insert("has_otp".to_owned(), json!(is_set(row.get("otp_seed"))));
                object.insert(
                    "has_api_access".to_owned(),
                    json!(is_set(row.get("apikeys"))),
                );
                object.insert(
                    "has_authorized_keys".to_owned(),
                    json!(is_set(row.get("authorizedkeys"))),
                );
            }
            user
        })
        .collect();
    to_json(&page)
}

/// `list_opnsense_groups`: groups, allow-listed.
///
/// # Errors
/// As [`list_users`].
pub async fn list_groups(client: &OpnsenseClient, args: &ListArgs) -> Result<Value, OpnsenseError> {
    let page = page_request(args)?;
    let mut page = search_page(client, endpoints::GROUPS_SEARCH, args, &page).await?;
    page.rows = page
        .rows
        .iter()
        .map(|row| GROUP_FIELDS.project(row))
        .collect();
    to_json(&page)
}

/// Whether a secret-bearing field holds anything; the value is never read out.
fn is_set(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
        Some(_) => true,
    }
}

/// A Unix-seconds timestamp sent as a string or a number.
fn unix_seconds(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::String(text) => text.trim().parse().ok(),
        Value::Number(number) => number.as_i64(),
        _ => None,
    }
}
