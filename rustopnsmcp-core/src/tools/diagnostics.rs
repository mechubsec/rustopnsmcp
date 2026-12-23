//! Live-state reads: pf states and counters, neighbours, firewall log, activity, CARP.
//!
//! Each function takes an already-resolved [`OpnsenseClient`] and returns JSON.

use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::OpnsenseError;
use crate::model::require_object;
use crate::tools::read::{
    ListArgs, page_from, page_request, refuse_search_phrase, search_page, to_json,
};
use mecmcp_redact::projection::FieldAllowlist;
use serde_json::{Value, json};

/// The firewall log keeps at most this many newest entries reachable.
const MAX_LOG_ROWS: u32 = 5_000;

/// Process fields returned by `get_opnsense_activity`.
const PROCESS_FIELDS: FieldAllowlist = FieldAllowlist::new(&[
    "PID", "THR", "USERNAME", "PRI", "NICE", "SIZE", "RES", "STATE", "TIME", "WCPU", "COMMAND",
]);

fn malformed(message: &str) -> OpnsenseError {
    OpnsenseError::Malformed(message.to_owned())
}

/// `list_opnsense_pf_states`: pf state table, paged. Sent as a `POST`.
///
/// # Errors
/// [`OpnsenseError::Config`] for a bad page request, else transport or shape errors.
pub async fn list_pf_states(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<Value, OpnsenseError> {
    let page = page_request(args)?;
    to_json(&search_page(client, endpoints::PF_STATES_SEARCH, args, &page).await?)
}

/// `list_opnsense_arp`: the ARP table, paged.
///
/// # Errors
/// As [`list_pf_states`].
pub async fn list_arp(client: &OpnsenseClient, args: &ListArgs) -> Result<Value, OpnsenseError> {
    let page = page_request(args)?;
    to_json(&search_page(client, endpoints::ARP_SEARCH, args, &page).await?)
}

/// `list_opnsense_ndp`: the IPv6 neighbour table, paged.
///
/// # Errors
/// As [`list_pf_states`].
pub async fn list_ndp(client: &OpnsenseClient, args: &ListArgs) -> Result<Value, OpnsenseError> {
    let page = page_request(args)?;
    to_json(&search_page(client, endpoints::NDP_SEARCH, args, &page).await?)
}

/// `get_opnsense_pf_statistics`: pf counters.
///
/// # Errors
/// Transport errors, or [`OpnsenseError::Malformed`] when `info` is not an object.
pub async fn pf_statistics(client: &OpnsenseClient) -> Result<Value, OpnsenseError> {
    let raw = client.get(endpoints::PF_STATISTICS_INFO).await?;
    require_object(&raw)?;
    if !raw.get("info").is_some_and(Value::is_object) {
        return Err(malformed("pf statistics response has no info object"));
    }
    Ok(raw)
}

/// `list_opnsense_firewall_log`: the newest log entries first, paged by slicing.
///
/// The device only takes a `limit`, so `offset + limit` entries are fetched
/// and the first `offset` are skipped. `total` is null.
///
/// # Errors
/// [`OpnsenseError::Config`] for any `search_phrase`, a bad page request, or
/// `offset + limit` over 5000; [`OpnsenseError::Malformed`] if the answer is
/// not an array of objects.
pub async fn list_firewall_log(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<Value, OpnsenseError> {
    refuse_search_phrase(args, "list_opnsense_firewall_log")?;
    let page = page_request(args)?;
    let end = page.offset.saturating_add(page.limit);
    if end > MAX_LOG_ROWS {
        return Err(OpnsenseError::Config(format!(
            "offset + limit must be at most {MAX_LOG_ROWS}, got {end}"
        )));
    }
    let Value::Array(entries) = client.get(&endpoints::firewall_log(end)).await? else {
        return Err(malformed("firewall log response is not an array"));
    };
    let mut rows = Vec::new();
    for mut entry in entries.into_iter().skip(page.offset as usize) {
        let Some(object) = entry.as_object_mut() else {
            return Err(malformed("firewall log entry is not an object"));
        };
        object.remove("__spec__");
        object.remove("__digest__");
        rows.push(entry);
    }
    let mut result = page_from(rows, None, &page);
    if end >= MAX_LOG_ROWS {
        result.next_offset = None;
    }
    to_json(&result)
}

/// Cut a process command line to its executable. Kernel threads such as
/// `[idle{idle: cpu0}]` are kept whole; arguments may hold credentials.
fn executable_only(command: &str) -> &str {
    let command = command.trim();
    if command.starts_with('[') {
        return command;
    }
    command.split_whitespace().next().unwrap_or_default()
}

/// `get_opnsense_activity`: the `top` header lines and process list, with
/// each command cut to its executable.
///
/// # Errors
/// Transport errors, or [`OpnsenseError::Malformed`] for a wrong shape.
pub async fn activity(client: &OpnsenseClient) -> Result<Value, OpnsenseError> {
    let raw = client.get(endpoints::ACTIVITY).await?;
    let (Some(headers @ Value::Array(_)), Some(Value::Array(details))) =
        (raw.get("headers"), raw.get("details"))
    else {
        return Err(malformed(
            "activity response needs headers and details arrays",
        ));
    };
    let mut processes = Vec::new();
    for detail in details {
        if !detail.is_object() {
            return Err(malformed("activity process is not an object"));
        }
        let mut process = PROCESS_FIELDS.project(detail);
        if let Some(command) = process.get("COMMAND") {
            let Some(command) = command.as_str() else {
                return Err(malformed("activity COMMAND is not a string"));
            };
            process["COMMAND"] = json!(executable_only(command));
        }
        processes.push(process);
    }
    Ok(json!({"headers": headers, "processes": processes}))
}

/// `get_opnsense_carp_status`: VIP rows and the CARP state.
///
/// # Errors
/// Transport errors, or [`OpnsenseError::Malformed`] unless `rows` is an array
/// and `carp` an object.
pub async fn carp_status(client: &OpnsenseClient) -> Result<Value, OpnsenseError> {
    let raw = client
        .post(endpoints::VIP_STATUS, &json!({"rowCount": -1}))
        .await?;
    let (Some(vips @ Value::Array(_)), Some(carp @ Value::Object(_))) =
        (raw.get("rows"), raw.get("carp"))
    else {
        return Err(malformed(
            "CARP status needs a rows array and a carp object",
        ));
    };
    Ok(json!({"vips": vips, "carp": carp}))
}
