//! DHCPv6 leases, Unbound, and FRR reads.

use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::OpnsenseError;
use crate::tools::read::{
    ListArgs, PageRequest, backend_enabled, page_request, page_slice, refuse_search_phrase,
    search_page, to_json,
};
use mecmcp_redact::projection::FieldAllowlist;
use serde_json::{Value, json};

const BGP_NEIGHBOR: FieldAllowlist = FieldAllowlist::new(&[
    "neighbor",
    "nbrDesc",
    "remoteAs",
    "localAs",
    "nbrExternalLink",
    "nbrInternalLink",
    "hostLocal",
    "hostForeign",
    "portForeign",
    "remoteRouterId",
    "localRouterId",
    "bgpState",
    "bgpTimerUpString",
    "bgpTimerUpMsec",
    "addressFamilyInfo",
    "lastResetDueTo",
    "connectionsEstablished",
    "connectionsDropped",
]);

/// Two collections share one result, so each gets half the byte budget.
fn half(page: PageRequest) -> PageRequest {
    PageRequest {
        max_bytes: page.max_bytes / 2,
        ..page
    }
}

/// `list_opnsense_dhcpv6_leases`: Kea DHCPv6 leases, one page.
///
/// # Errors
/// [`OpnsenseError::Config`] naming Kea when Kea DHCPv6 is not enabled
/// (ISC DHCPv6 is absent on 26.7.5, and Dnsmasq leases are in the DHCPv4
/// tool); otherwise as the other list tools.
pub async fn list_dhcpv6_leases(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<Value, OpnsenseError> {
    let page = page_request(args)?;
    if !backend_enabled(client, endpoints::KEA_DHCPV6_GET, "/dhcpv6/general/enabled").await? {
        return Err(OpnsenseError::Config(
            "Kea DHCPv6 is not enabled; DHCPv6 leases are only read from Kea".to_owned(),
        ));
    }
    to_json(&search_page(client, endpoints::KEA_LEASES6_SEARCH, args, &page).await?)
}

/// `list_opnsense_unbound_overrides`: Unbound host overrides and query
/// forwards, one page each.
///
/// # Errors
/// As the other list tools, for either sub-request.
pub async fn list_unbound_overrides(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<Value, OpnsenseError> {
    let share = half(page_request(args)?);
    let host_overrides = search_page(
        client,
        endpoints::UNBOUND_HOST_OVERRIDES_SEARCH,
        args,
        &share,
    )
    .await?;
    let forwards = search_page(client, endpoints::UNBOUND_FORWARDS_SEARCH, args, &share).await?;
    Ok(json!({
        "host_overrides": to_json(&host_overrides)?,
        "forwards": to_json(&forwards)?,
    }))
}

/// `get_opnsense_unbound_stats`: Unbound's statistics.
///
/// # Errors
/// [`OpnsenseError::Malformed`] when the device's `status` is not `ok` or
/// `data` is not an object.
pub async fn unbound_stats(client: &OpnsenseClient) -> Result<Value, OpnsenseError> {
    let raw = client.get(endpoints::UNBOUND_STATS).await?;
    let status = raw
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("absent");
    if status != "ok" {
        return Err(OpnsenseError::Malformed(format!(
            "unbound stats status is {status:?}, not \"ok\""
        )));
    }
    match raw.get("data") {
        Some(data) if data.is_object() => Ok(data.clone()),
        _ => Err(OpnsenseError::Malformed(
            "unbound stats response has no data object".to_owned(),
        )),
    }
}

/// Map the 404 an absent os-frr answers to a clear refusal.
fn frr_absent<T>(result: Result<T, OpnsenseError>) -> Result<T, OpnsenseError> {
    match result {
        Err(OpnsenseError::Upstream { status: 404, .. }) => Err(OpnsenseError::Config(
            "os-frr is not installed on this device (its FRR endpoints answered 404)".to_owned(),
        )),
        other => other,
    }
}

/// `list_opnsense_frr_bgp_neighbors`: FRR BGP neighbours, allow-listed fields
/// only, paged locally. `search_phrase` is refused.
///
/// # Errors
/// [`OpnsenseError::Config`] when os-frr is not installed;
/// [`OpnsenseError::Malformed`] when `response` is neither an object nor the
/// empty array PHP encodes an empty map as.
pub async fn list_frr_bgp_neighbors(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<Value, OpnsenseError> {
    refuse_search_phrase(args, "list_opnsense_frr_bgp_neighbors")?;
    let page = page_request(args)?;
    let raw = frr_absent(client.get(endpoints::FRR_BGP_NEIGHBORS).await)?;
    let rows = match raw.get("response") {
        Some(Value::Object(peers)) => peers
            .iter()
            .map(|(peer, neighbor)| {
                let mut row = neighbor.clone();
                let object = row.as_object_mut().ok_or_else(|| {
                    OpnsenseError::Malformed(format!("BGP neighbour {peer} is not an object"))
                })?;
                object.insert("neighbor".to_owned(), peer.clone().into());
                Ok(BGP_NEIGHBOR.project(&row))
            })
            .collect::<Result<Vec<_>, OpnsenseError>>()?,
        Some(Value::Array(empty)) if empty.is_empty() => Vec::new(),
        _ => {
            return Err(OpnsenseError::Malformed(
                "BGP neighbours response is not an object".to_owned(),
            ));
        }
    };
    to_json(&page_slice(rows, &page))
}

/// `list_opnsense_frr_routes`: FRR IPv4 and IPv6 routes, one page each.
///
/// # Errors
/// [`OpnsenseError::Config`] when os-frr is not installed; otherwise as the
/// other list tools.
pub async fn list_frr_routes(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<Value, OpnsenseError> {
    let share = half(page_request(args)?);
    let ipv4 = frr_absent(search_page(client, endpoints::FRR_ROUTES4_SEARCH, args, &share).await)?;
    let ipv6 = frr_absent(search_page(client, endpoints::FRR_ROUTES6_SEARCH, args, &share).await)?;
    Ok(json!({"ipv4": to_json(&ipv4)?, "ipv6": to_json(&ipv6)?}))
}
