//! This server's own access in a config.xml, read for the revert plan.
//!
//! Plain text scanning, like the key listing it builds on: config.xml here is
//! `<user>` and `<group>` elements that never nest. Text inside XML comments is
//! ignored; a comment that never ends makes the body unreadable, so the check
//! refuses. Nothing here returns or logs the key, its hash or config text.

use crate::client::listed_api_keys;
use std::collections::BTreeMap;

/// Most account names a plan lists.
const MAX_ACCOUNT_NAMES: usize = 100;

/// What the revert plan says about accounts and web access.
#[derive(Debug, PartialEq, Eq)]
pub struct AccessSummary {
    /// Names of users, and of groups as `group:<name>`, added, removed or
    /// changed, sorted, at most 100.
    pub accounts_changed: Vec<String>,
    /// How many names there were before the cap.
    pub accounts_changed_total: usize,
    /// Whether the `<webgui>` block under `<system>` differs.
    pub web_access_changed: bool,
}

/// What lets one user, holding the key, act on the device.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Access {
    uid: Vec<String>,
    disabled: Vec<String>,
    expires: Vec<String>,
    privs: Vec<String>,
    group_privs: Vec<String>,
}

/// `xml` without `<!-- -->` comments, or `None` for one that never ends.
fn strip_comments(xml: &str) -> Option<String> {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        rest = &after[after.find("-->")? + 3..];
    }
    out.push_str(rest);
    Some(out)
}

/// The inner text of every `<tag ...>...</tag>`; `<tag/>` has none.
fn elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}"), format!("</{tag}>"));
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(tag_end) = after.find('>') else {
            break;
        };
        let attributes = &after[..tag_end];
        rest = &after[tag_end + 1..];
        let is_this_tag = attributes.is_empty()
            || attributes.starts_with(char::is_whitespace)
            || attributes == "/";
        if !is_this_tag || attributes.ends_with('/') {
            continue;
        }
        let Some(end) = rest.find(&close) else { break };
        found.push(&rest[..end]);
        rest = &rest[end + close.len()..];
    }
    found
}

/// Every non-empty `<tag>` value in `block`, trimmed and sorted: a tag can repeat.
fn values(block: &str, tag: &str) -> Vec<String> {
    let mut found: Vec<String> = elements(block, tag)
        .into_iter()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .collect();
    found.sort();
    found
}

/// Every privilege in `block`'s `<priv>` elements, each of which can hold a
/// comma list: OPNsense splits them, so order and grouping mean nothing.
fn privileges(block: &str) -> Vec<String> {
    let mut found: Vec<String> = values(block, "priv")
        .iter()
        .flat_map(|list| list.split(','))
        .map(|privilege| privilege.trim().to_owned())
        .filter(|privilege| !privilege.is_empty())
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The access of every user whose `apikeys` hold `own_key`.
fn own_access(xml: &str, own_key: &str) -> Vec<Access> {
    let groups = elements(xml, "group");
    let mut found: Vec<Access> = elements(xml, "user")
        .into_iter()
        .filter(|user| listed_api_keys(user).any(|listed| listed == own_key))
        .map(|user| {
            let uid = values(user, "uid");
            let mut group_privs: Vec<String> = groups
                .iter()
                .filter(|group| {
                    values(group, "member")
                        .iter()
                        .flat_map(|members| members.split(','))
                        .any(|member| uid.iter().any(|own| own == member.trim()))
                })
                .flat_map(|group| privileges(group))
                .collect();
            group_privs.sort();
            group_privs.dedup();
            Access {
                disabled: values(user, "disabled"),
                expires: values(user, "expires"),
                privs: privileges(user),
                uid,
                group_privs,
            }
        })
        .collect();
    found.sort();
    found
}

/// A block's lines trimmed, so indentation alone is not a difference.
fn normalized(block: &str) -> String {
    block.lines().map(str::trim).collect::<Vec<_>>().join("\n")
}

/// Each user block by name, and each group block as `group:<name>`: group
/// membership and group privileges live in the group.
fn accounts_by_name(xml: &str) -> BTreeMap<String, String> {
    let mut accounts: BTreeMap<String, String> = BTreeMap::new();
    for (tag, prefix) in [("user", ""), ("group", "group:")] {
        for block in elements(xml, tag) {
            let name = values(block, "name")
                .into_iter()
                .next()
                .unwrap_or_else(|| "(unnamed)".to_owned());
            accounts
                .entry(format!("{prefix}{name}"))
                .or_default()
                .push_str(&normalized(block));
        }
    }
    accounts
}

/// The `<webgui>` blocks under `<system>`.
fn web_access(xml: &str) -> Vec<String> {
    elements(xml, "system")
        .into_iter()
        .flat_map(|system| elements(system, "webgui"))
        .map(normalized)
        .collect()
}

/// Refuse unless `target` gives the key `own_key` the access `live` gives it,
/// and say what else differs between the two.
///
/// # Errors
/// A reason that names no key, hash or config text: a comment that never
/// ends, a live configuration that does not show the key, or a target whose
/// uid, `disabled`, `expires`, privileges or group privileges for the key's
/// user differ.
pub fn compare_own_access(
    own_key: &str,
    live: &str,
    target: &str,
) -> Result<AccessSummary, &'static str> {
    if own_key.is_empty() {
        return Err("this server has no API key to look for");
    }
    let (Some(live), Some(target)) = (strip_comments(live), strip_comments(target)) else {
        return Err("a backup holds a comment that never ends, so its accounts cannot be read");
    };
    // An entity could expand to markup this scan does not see.
    if [&live, &target]
        .iter()
        .any(|xml| xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY"))
    {
        return Err("a backup declares a document type, which OPNsense never writes");
    }
    let live_access = own_access(&live, own_key);
    if live_access.is_empty() {
        return Err(
            "the live configuration does not show this server's access, so a restore \
                    cannot be checked against it",
        );
    }
    if own_access(&target, own_key) != live_access {
        return Err(
            "the backup does not give this server the access the live configuration \
                    does (user id, disabled, expiry, privileges or group privileges), so \
                    restoring it could lock the server out of the device",
        );
    }
    let (live_accounts, target_accounts) = (accounts_by_name(&live), accounts_by_name(&target));
    let mut names: Vec<String> = live_accounts
        .keys()
        .chain(target_accounts.keys())
        .filter(|name| live_accounts.get(*name) != target_accounts.get(*name))
        .cloned()
        .collect();
    names.sort();
    names.dedup();
    let accounts_changed_total = names.len();
    names.truncate(MAX_ACCOUNT_NAMES);
    Ok(AccessSummary {
        accounts_changed: names
            .iter()
            .map(|name| crate::error::sanitize_detail(name))
            .collect(),
        accounts_changed_total,
        web_access_changed: web_access(&live) != web_access(&target),
    })
}

/// `xml` without comments and without the top-level `<revision>` block,
/// which differs after every save. `None` for markup that never ends.
pub fn without_revision(xml: &str) -> Option<String> {
    let text = strip_comments(xml)?;
    let mut out = String::with_capacity(text.len());
    let (mut depth, mut rest) = (0usize, text.as_str());
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        if depth == 1 && (rest.starts_with("<revision>") || rest.starts_with("<revision ")) {
            let end = rest.find("</revision>")? + "</revision>".len();
            rest = &rest[end..];
            continue;
        }
        let end = if rest.starts_with("<![CDATA[") {
            rest.find("]]>")? + 3
        } else {
            rest.find('>')? + 1
        };
        let tag = &rest[..end];
        let marker = tag.as_bytes().get(1).copied();
        if marker == Some(b'/') {
            depth = depth.saturating_sub(1);
        } else if !matches!(marker, Some(b'?' | b'!')) && !tag.ends_with("/>") {
            depth += 1;
        }
        out.push_str(tag);
        rest = &rest[end..];
    }
    out.push_str(rest);
    Some(out)
}
