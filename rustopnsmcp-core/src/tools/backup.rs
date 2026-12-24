//! config.xml backup reads: list, redacted body, redacted diff.
//!
//! A backup is the whole device configuration: password hashes, OTP seeds,
//! API keys, private keys. Redaction therefore fails closed, line by line
//! (plan P4 D2): a line passes only if it is a complete recognised form whose
//! text is plainly harmless, and every other line's content is replaced.

use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::OpnsenseError;
use crate::tools::read::{
    ListArgs, MAX_BYTES_CEILING, MIN_MAX_BYTES, page_request, page_slice, refuse_search_phrase,
    to_json,
};
use mecmcp_redact::denylist::is_denylisted_key;
use mecmcp_redact::projection::FieldAllowlist;
use mecmcp_redact::shape::{looks_like_embedded_blob, looks_like_secret_value};
use schemars::JsonSchema;
use serde::Deserialize;

/// What replaces content that may be secret.
const REDACTED: &str = "[REDACTED]";

/// Where a CDATA section starts.
const CDATA_OPEN: &str = "<![CDATA[";

/// Longest backup id, in bytes.
const MAX_BACKUP_ID_BYTES: usize = 64;

/// A whitespace-free run this long is treated as a key, token or hash.
const LONG_TOKEN_BYTES: usize = 40;

/// The only attributes that pass; anything else may carry a secret.
const SAFE_ATTRIBUTES: [&str; 3] = ["uuid", "version", "persisted_at"];

/// OPNsense tag names the mecmcp denylist does not know. Matched as a
/// substring of the lower-cased name, so over-redaction is the failure mode.
const SECRET_TAG_FRAGMENTS: [&str; 17] = [
    "prv",
    "crt",
    "otp",
    "bindpw",
    "tls",
    "authorizedkeys",
    "key",
    "secret",
    "psk",
    "passphrase",
    "community",
    "pass",
    "token",
    "scrambled",
    "subscription",
    "simpin",
    "credential",
];

/// Fields of one backup list row.
const BACKUP_ROW_FIELDS: FieldAllowlist = FieldAllowlist::new(&[
    "id",
    "time",
    "time_iso",
    "description",
    "username",
    "filesize",
]);

/// Arguments for `get_opnsense_config_backup`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// Backup id from `list_opnsense_config_backups`, such as
    /// `config-1700000000.1234.xml`.
    pub backup: String,
    /// First line to return, counting from 0. Defaults to 0.
    #[serde(default)]
    pub offset_line: Option<usize>,
    /// Upper bound, in bytes, on the returned lines: 1024 to 507904.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Arguments for `get_opnsense_config_backup_diff`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupDiffArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// Backup id of the older configuration.
    pub older: String,
    /// Backup id of the newer configuration.
    pub newer: String,
    /// Upper bound, in bytes, on the returned lines: 1024 to 507904.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Accept only `config-` + digits, `.` and `_` + `.xml`, at most 64 bytes.
///
/// # Errors
/// Returns [`OpnsenseError::Config`] for anything else. Runs before any
/// request, because the id is interpolated into a path.
pub fn validate_backup_id(id: &str) -> Result<(), OpnsenseError> {
    let stem = id
        .strip_prefix("config-")
        .and_then(|rest| rest.strip_suffix(".xml"));
    let valid = id.len() <= MAX_BACKUP_ID_BYTES
        && !id.contains("..")
        && stem.is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b'_'))
        });
    if valid {
        return Ok(());
    }
    Err(OpnsenseError::Config(format!(
        "backup id must look like config-<digits>.xml and be at most {MAX_BACKUP_ID_BYTES} bytes"
    )))
}

/// `list_opnsense_config_backups`: this firewall's backups, newest first.
///
/// # Errors
/// [`OpnsenseError::Config`] for `search_phrase` or a bad page request, and
/// [`OpnsenseError::Malformed`] when the response has no `items` array.
pub async fn list_config_backups(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    refuse_search_phrase(args, "list_opnsense_config_backups")?;
    let page = page_request(args)?;
    let all = backup_items(client).await?;
    let rows = all
        .iter()
        .map(|row| BACKUP_ROW_FIELDS.project(row))
        .collect();
    to_json(&page_slice(rows, &page))
}

/// `get_opnsense_config_backup`: one backup, redacted, a window of lines.
///
/// # Errors
/// [`OpnsenseError::Config`] for a bad id or `max_bytes`;
/// [`OpnsenseError::Malformed`] for an empty body, which is how the device
/// answers an unknown id; transport errors as for any read.
pub async fn config_backup(
    client: &OpnsenseClient,
    args: &BackupArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    validate_backup_id(&args.backup)?;
    let max_bytes = checked_max_bytes(args.max_bytes)?;
    let body = client
        .get_text(&endpoints::config_backup_download(&args.backup))
        .await?;
    if body.trim().is_empty() {
        return Err(OpnsenseError::Malformed(
            "no such backup (the device returned an empty body)".to_owned(),
        ));
    }
    let lines = redact_lines(body.lines());
    let offset = args.offset_line.unwrap_or(0);
    let (window, next_offset_line) = fit_lines(&lines, offset, max_bytes);
    Ok(serde_json::json!({
        "backup": args.backup,
        "lines": window,
        "total_lines": lines.len(),
        "offset_line": offset,
        "next_offset_line": next_offset_line,
    }))
}

/// `get_opnsense_config_backup_diff`: `diff -u` between two backups, redacted.
///
/// # Errors
/// [`OpnsenseError::Config`] for a bad or unknown id or `max_bytes`,
/// [`OpnsenseError::Malformed`] when either backup is empty or holds CDATA,
/// and transport errors as for any read.
pub async fn config_backup_diff(
    client: &OpnsenseClient,
    args: &BackupDiffArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    validate_backup_id(&args.older)?;
    validate_backup_id(&args.newer)?;
    let max_bytes = checked_max_bytes(args.max_bytes)?;
    // The device answers an unknown id and an empty diff alike.
    let known = backup_items(client).await?;
    for id in [&args.older, &args.newer] {
        let listed = known
            .iter()
            .any(|row| row.get("id").and_then(serde_json::Value::as_str) == Some(id.as_str()));
        if !listed {
            return Err(OpnsenseError::Config(format!("no such backup: {id}")));
        }
    }
    // A hunk can start inside a CDATA section it does not show, where text may
    // look like harmless markup, so such a pair cannot be redacted safely.
    for id in [&args.older, &args.newer] {
        let body = client
            .get_text(&endpoints::config_backup_download(id))
            .await?;
        if body.trim().is_empty() || body.contains(CDATA_OPEN) {
            return Err(OpnsenseError::Malformed(format!(
                "{id} is empty or holds CDATA, so a diff of it cannot be redacted safely; \
                 read each side with get_opnsense_config_backup"
            )));
        }
    }
    let raw = client
        .get(&endpoints::config_backup_diff(&args.older, &args.newer))
        .await?;
    let items = raw
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| OpnsenseError::Malformed("diff response has no items".to_owned()))?;
    let lines = redact_diff(items.iter().filter_map(serde_json::Value::as_str));
    let (window, next_offset_line) = fit_lines(&lines, 0, max_bytes);
    Ok(serde_json::json!({
        "older": args.older,
        "newer": args.newer,
        "lines": window,
        "total_lines": lines.len(),
        "truncated": next_offset_line.is_some(),
    }))
}

/// The `items` array of the backup list.
async fn backup_items(client: &OpnsenseClient) -> Result<Vec<serde_json::Value>, OpnsenseError> {
    let raw = client.get(endpoints::CONFIG_BACKUPS).await?;
    raw.get("items")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .ok_or_else(|| OpnsenseError::Malformed("backup list has no items".to_owned()))
}

fn checked_max_bytes(max_bytes: Option<usize>) -> Result<usize, OpnsenseError> {
    let max_bytes = max_bytes.unwrap_or(MAX_BYTES_CEILING);
    if (MIN_MAX_BYTES..=MAX_BYTES_CEILING).contains(&max_bytes) {
        return Ok(max_bytes);
    }
    Err(OpnsenseError::Config(format!(
        "max_bytes must be between {MIN_MAX_BYTES} and {MAX_BYTES_CEILING}, got {max_bytes}"
    )))
}

/// Lines from `offset` whose JSON form fits `max_bytes`, and where the next
/// window starts, if any lines remain. A line too long for any window is
/// replaced by a note of its size, so paging always moves on.
fn fit_lines(lines: &[String], offset: usize, max_bytes: usize) -> (Vec<String>, Option<usize>) {
    let json_bytes = |line: &str| serde_json::json!(line).to_string().len() + 1;
    let mut used = 0usize;
    let mut window = Vec::new();
    for line in lines.iter().skip(offset) {
        let shown = if json_bytes(line) > max_bytes {
            format!("[LINE OMITTED: {} bytes]", line.len())
        } else {
            line.clone()
        };
        used = used.saturating_add(json_bytes(&shown));
        if used > max_bytes {
            break;
        }
        window.push(shown);
    }
    let end = offset.saturating_add(window.len());
    (window, (end < lines.len()).then_some(end))
}

/// Redact config.xml lines. State only tracks CDATA, whose inner lines are
/// never shown.
fn redact_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut in_cdata = false;
    lines
        .map(|line| {
            let (opened, closed) = (line.rfind(CDATA_OPEN), line.rfind("]]>"));
            let hidden = in_cdata || opened.is_some() || closed.is_some();
            // A line can close one section and open the next.
            in_cdata = (in_cdata && closed.is_none()) || opened > closed;
            if hidden {
                return replace_content(line);
            }
            redact_line(line)
        })
        .collect()
}

/// Redact the device's HTML-escaped `diff -u` lines. The caller has checked
/// that neither side holds CDATA.
fn redact_diff<'a>(items: impl Iterator<Item = &'a str>) -> Vec<String> {
    let unescaped: Vec<String> = items.map(unescape).collect();
    unescaped
        .iter()
        .enumerate()
        .map(|(index, line)| {
            if let Some(header) = keep_diff_marker(line, index) {
                return header;
            }
            let Some(prefix) = line.chars().next().filter(|c| matches!(c, ' ' | '+' | '-')) else {
                return REDACTED.to_owned();
            };
            format!("{prefix}{}", redact_line(&line[1..]))
        })
        .collect()
}

/// A diff marker line that cannot carry content: `@@ -1,2 +3,4 @@`, the
/// two file headers, or the no-newline note.
fn keep_diff_marker(line: &str, index: usize) -> Option<String> {
    if line == "\\ No newline at end of file" {
        return Some(line.to_owned());
    }
    let hunk = line.starts_with("@@ ")
        && line.ends_with(" @@")
        && line.bytes().all(|byte| b"@-+, 0123456789".contains(&byte));
    // The headers are only ever the first two lines; later "---" is content.
    let header = index < 2
        && (line.starts_with("--- ") || line.starts_with("+++ "))
        && line[4..]
            .split_whitespace()
            .next()
            .is_some_and(|path| path.ends_with(".xml"))
        && !line.contains(['<', '>', '&']);
    (hunk || header).then(|| line.to_owned())
}

/// Keep the indentation, drop the content.
fn replace_content(line: &str) -> String {
    let indent = &line[..line.len() - line.trim_start().len()];
    format!("{indent}{REDACTED}")
}

/// Redact one config.xml line: pass it only if it is a complete recognised
/// form whose text is harmless. `<tag>text</tag>` with a sensitive tag keeps
/// the tag and replaces the text.
fn redact_line(line: &str) -> String {
    let trimmed = line.trim();
    if is_harmless_structure(trimmed) {
        return line.to_owned();
    }
    match leaf_parts(trimmed) {
        Some((name, text)) if is_secret_tag(name) || !text_is_harmless(text) => {
            let indent = &line[..line.len() - line.trim_start().len()];
            format!("{indent}<{name}>{REDACTED}</{name}>")
        }
        Some(_) => line.to_owned(),
        None => replace_content(line),
    }
}

/// An XML declaration, a closing tag, or an opening or self-closing tag
/// with nothing after it.
fn is_harmless_structure(trimmed: &str) -> bool {
    if trimmed.starts_with("<?xml ") && trimmed.ends_with("?>") {
        return !trimmed[2..trimmed.len() - 2].contains(['<', '>']);
    }
    if let Some(name) = trimmed.strip_prefix("</").and_then(|r| r.strip_suffix('>')) {
        return is_name(name);
    }
    let Some(head) = trimmed.strip_prefix('<').and_then(|r| r.strip_suffix('>')) else {
        return false;
    };
    // `<a>x</a>` has a '>' inside; only a lone tag is structure.
    !head.contains('>') && open_tag_name(head.strip_suffix('/').unwrap_or(head)).is_some()
}

/// `(tag name, raw text)` for `<name attrs>text</name>` with safe attributes.
fn leaf_parts(trimmed: &str) -> Option<(&str, &str)> {
    let rest = trimmed.strip_prefix('<')?;
    let (head, after) = rest.split_once('>')?;
    let name = open_tag_name(head)?;
    let text = after
        .strip_suffix('>')?
        .strip_suffix(name)?
        .strip_suffix("</")?;
    Some((name, text))
}

/// The tag name when `head` is a name plus only safe, plainly valued attributes.
fn open_tag_name(head: &str) -> Option<&str> {
    let (name, mut rest) = head.split_once(' ').unwrap_or((head, ""));
    if !is_name(name) {
        return None;
    }
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Some(name);
        }
        let (attribute, after) = rest.split_once("=\"")?;
        let (value, after) = after.split_once('"')?;
        let plain = value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'));
        if !SAFE_ATTRIBUTES.contains(&attribute) || !plain {
            return None;
        }
        rest = after;
    }
}

fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

fn is_secret_tag(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    is_denylisted_key(name) || SECRET_TAG_FRAGMENTS.iter().any(|f| lowered.contains(f))
}

/// Text passes only if it is harmless after every level of unescaping.
fn text_is_harmless(text: &str) -> bool {
    let mut current = text.to_owned();
    for _ in 0..4 {
        let secret_shaped = current.contains(['<', '>'])
            // A URL with userinfo, whose password may be short.
            || (current.contains("://") && current.contains('@'))
            || looks_like_secret_value(&current)
            || looks_like_embedded_blob(&current)
            || current
                .split_whitespace()
                .any(|word| word.len() >= LONG_TOKEN_BYTES);
        if secret_shaped {
            return false;
        }
        let next = unescape(&current);
        if next == current {
            return true;
        }
        current = next;
    }
    false
}

/// Decode `&lt; &gt; &amp; &quot; &apos; &#N; &#xH;` once.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let decoded = rest.find(';').filter(|end| *end <= 10).and_then(|end| {
            let entity = &rest[1..end];
            let character = match entity {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => entity.strip_prefix('#').and_then(|number| {
                    let code = match number.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok(),
                        None => number.parse().ok(),
                    };
                    code.and_then(char::from_u32)
                }),
            };
            character.map(|character| (character, end))
        });
        let Some((character, end)) = decoded else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        out.push(character);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}
