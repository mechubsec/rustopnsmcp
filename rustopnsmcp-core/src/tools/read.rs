//! The configuration and status read tools.
//!
//! Each function is transport-independent: it takes an already-resolved
//! [`OpnsenseClient`] and returns JSON, so the MCP wiring in the binary crate
//! is the only place that knows about `rmcp`.

use crate::changeset::fingerprint::whole_collection;
use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::OpnsenseError;
use crate::model::{SearchResponse, require_object};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Arguments shared by every read tool: which device to query.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
}

/// Arguments for every `list_opnsense_*` tool.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Which device, by its name in `devices.json`.
    pub device: String,
    /// Free-text filter, matched against the resource's usual search fields.
    /// Refused by tools whose device endpoint cannot search.
    #[serde(default)]
    pub search_phrase: Option<String>,
    /// Page size, 1 to 1000. Defaults to 200.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Rows to skip. Must be a multiple of `limit`, because OPNsense pages by
    /// page number. Defaults to 0.
    #[serde(default)]
    pub offset: Option<u32>,
    /// Upper bound, in bytes, on the page's serialized rows: 1024 to 507904.
    /// Rows past the bound are dropped from the end and the result says
    /// `truncated_to_fit_max_bytes: true`.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Upper bound on `limit`.
const MAX_LIMIT: u32 = 1_000;

/// Upper bound on `offset`. Large enough for any real OPNsense collection;
/// small enough that `offset / limit + 1` (the device's 1-based page number,
/// computed in `u32`) can never overflow for any `limit` this module allows.
const MAX_OFFSET: u32 = 1_000_000;

/// Upper bound on `search_phrase`, in bytes.
const MAX_SEARCH_PHRASE_BYTES: usize = 256;

/// The largest device-output text a result may carry (spec §3.1). The
/// server's `respond::MAX_DEVICE_TEXT_BYTES` is defined as this constant,
/// so the two bounds can't drift apart; `rustopnsmcp` cannot be depended on
/// from here, so the direction runs core -> binary.
pub const MAX_DEVICE_TEXT_BYTES: usize = 512 * 1024;

/// Default and upper bound for `max_bytes`: headroom under
/// [`MAX_DEVICE_TEXT_BYTES`] for the page envelope, the NAT wrapper, and
/// redaction placeholders, which can be longer than the secret they replace.
///
/// A page sized to this ceiling is measured the same way it will be
/// rendered: compact JSON, matching `respond_device`'s compact render. If
/// the two ever measured differently again, a page that "fits" could still
/// be refused as oversized.
pub const MAX_BYTES_CEILING: usize = MAX_DEVICE_TEXT_BYTES - 16 * 1024;

/// Lower bound for `max_bytes`: below this not even one row is useful.
pub const MIN_MAX_BYTES: usize = 1024;

/// A validated page request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    /// Page size.
    pub limit: u32,
    /// Rows skipped; a multiple of `limit`.
    pub offset: u32,
    /// Byte bound on the page's serialized rows.
    pub max_bytes: usize,
}

/// One page of a collection, as every `list_opnsense_*` tool returns it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Page {
    /// The rows on this page.
    pub rows: Vec<serde_json::Value>,
    /// The collection's size, when the device reports it.
    pub total: Option<u32>,
    /// The page size requested.
    pub limit: u32,
    /// The offset requested.
    pub offset: u32,
    /// Where the next page starts; `null` on the last page or after
    /// truncation.
    pub next_offset: Option<u32>,
    /// Whether rows were dropped to fit `max_bytes`.
    pub truncated_to_fit_max_bytes: bool,
}

/// Validate a list request. Fail closed: nothing is clamped.
///
/// # Errors
/// Returns [`OpnsenseError::Config`] naming the first bound exceeded.
pub fn page_request(args: &ListArgs) -> Result<PageRequest, OpnsenseError> {
    let limit = args.limit.unwrap_or(endpoints::DEFAULT_ROW_COUNT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(OpnsenseError::Config(format!(
            "limit must be between 1 and {MAX_LIMIT}, got {limit}"
        )));
    }
    let offset = args.offset.unwrap_or(0);
    if offset > MAX_OFFSET {
        return Err(OpnsenseError::Config(format!(
            "offset must be at most {MAX_OFFSET}, got {offset}"
        )));
    }
    if !offset.is_multiple_of(limit) {
        return Err(OpnsenseError::Config(format!(
            "offset must be a multiple of limit ({limit}), got {offset}"
        )));
    }
    let max_bytes = args.max_bytes.unwrap_or(MAX_BYTES_CEILING);
    if !(MIN_MAX_BYTES..=MAX_BYTES_CEILING).contains(&max_bytes) {
        return Err(OpnsenseError::Config(format!(
            "max_bytes must be between {MIN_MAX_BYTES} and {MAX_BYTES_CEILING}, got {max_bytes}"
        )));
    }
    if let Some(phrase) = &args.search_phrase
        && phrase.len() > MAX_SEARCH_PHRASE_BYTES
    {
        return Err(OpnsenseError::Config(format!(
            "search_phrase must be at most {MAX_SEARCH_PHRASE_BYTES} bytes, got {}",
            phrase.len()
        )));
    }
    Ok(PageRequest {
        limit,
        offset,
        max_bytes,
    })
}

/// The `search_*` request body for a page.
fn search_body(args: &ListArgs, page: &PageRequest) -> serde_json::Value {
    serde_json::json!({
        "current": page.offset / page.limit + 1,
        "rowCount": page.limit,
        "searchPhrase": args.search_phrase.clone().unwrap_or_default(),
    })
}

/// Refuse `search_phrase` on a tool whose endpoint cannot search, instead of
/// ignoring it.
pub(crate) fn refuse_search_phrase(args: &ListArgs, tool: &str) -> Result<(), OpnsenseError> {
    if args.search_phrase.is_some() {
        return Err(OpnsenseError::Config(format!(
            "search_phrase is not supported by {tool}"
        )));
    }
    Ok(())
}

/// Build a page from one device page of rows, fitting it to `max_bytes`.
///
/// `rows` and `total` are device-reported and untrusted: a device can send
/// more or fewer rows than `limit`, or a `total` inconsistent with what it
/// actually returned. The page the caller sees never carries more than
/// `limit` rows, and `next_offset`, when present, is always `offset + limit`
/// -- a value `page_request` will accept on the caller's next call -- never
/// a number derived from how many rows the device happened to send.
#[must_use]
pub fn page_from(rows: Vec<serde_json::Value>, total: Option<u32>, page: &PageRequest) -> Page {
    let limit = page.limit as usize;
    let full_page = rows.len() >= limit;
    let mut rows = rows;
    rows.truncate(limit);

    let sizes: Vec<usize> = rows
        .iter()
        .map(|row| serde_json::to_vec(row).map_or(usize::MAX, |bytes| bytes.len()))
        .collect();

    let mut kept = rows.len();
    let array_bytes = |count: usize| -> usize {
        let body: usize = sizes[..count]
            .iter()
            .fold(0, |sum, size| sum.saturating_add(*size));
        body.saturating_add(2)
            .saturating_add(count.saturating_sub(1))
    };
    while kept > 0 && array_bytes(kept) > page.max_bytes {
        kept -= 1;
    }
    let byte_truncated = kept < rows.len();
    rows.truncate(kept);

    let end = page.offset.saturating_add(page.limit);
    let next_offset = if byte_truncated || !full_page {
        None
    } else {
        match total {
            Some(total) if end < total => Some(end),
            Some(_) => None,
            None => Some(end),
        }
    };

    Page {
        rows,
        total,
        limit: page.limit,
        offset: page.offset,
        next_offset,
        truncated_to_fit_max_bytes: byte_truncated,
    }
}

/// Page a collection the device returns whole.
#[must_use]
pub fn page_slice(all: Vec<serde_json::Value>, page: &PageRequest) -> Page {
    let total = u32::try_from(all.len()).unwrap_or(u32::MAX);
    let start = (page.offset as usize).min(all.len());
    let end = start.saturating_add(page.limit as usize).min(all.len());
    let rows = all[start..end].to_vec();
    page_from(rows, Some(total), page)
}

/// Run one `search_*` page and shape it.
pub(crate) async fn search_page(
    client: &OpnsenseClient,
    path: &str,
    args: &ListArgs,
    page: &PageRequest,
) -> Result<Page, OpnsenseError> {
    let raw = client.post(path, &search_body(args, page)).await?;
    let parsed = SearchResponse::parse(&raw)?;
    Ok(page_from(parsed.rows, parsed.total, page))
}

/// [`search_page`] for a collection whose rows hold secrets.
///
/// The device matches a phrase against every field of a row, hidden ones
/// included, so `total` would confirm a guessed secret one prefix at a time.
/// The phrase is therefore never sent: rows are projected and redacted first,
/// then matched here (every word, any field, ignoring case, as the device does).
pub(crate) async fn search_visible(
    client: &OpnsenseClient,
    path: &str,
    args: &ListArgs,
    page: &PageRequest,
    project: impl Fn(&serde_json::Value) -> serde_json::Value,
) -> Result<Page, OpnsenseError> {
    let phrase = args.search_phrase.as_deref().unwrap_or_default();
    let words: Vec<String> = phrase.split_whitespace().map(str::to_lowercase).collect();
    if words.is_empty() {
        // Projected before paging, so the byte bound measures what is returned.
        let raw = client.post(path, &search_body(args, page)).await?;
        let parsed = SearchResponse::parse(&raw)?;
        let rows = parsed.rows.iter().map(project).collect();
        return Ok(page_from(rows, parsed.total, page));
    }
    let mut rows: Vec<serde_json::Value> = whole_collection(client, path)
        .await?
        .iter()
        .map(project)
        .collect();
    rows.iter_mut().for_each(mecmcp_redact::redact_json_value);
    rows.retain(|row| {
        let fields: Vec<String> = row
            .as_object()
            .into_iter()
            .flat_map(|object| object.values())
            .map(|value| match value {
                serde_json::Value::String(text) => text.to_lowercase(),
                other => other.to_string().to_lowercase(),
            })
            .collect();
        words
            .iter()
            .all(|word| fields.iter().any(|field| field.contains(word)))
    });
    Ok(page_slice(rows, page))
}

pub(crate) fn to_json(page: &Page) -> Result<serde_json::Value, OpnsenseError> {
    serde_json::to_value(page).map_err(|error| OpnsenseError::Malformed(error.to_string()))
}

/// `get_opnsense_system_status`: the device's system status.
///
/// # Errors
/// Returns [`OpnsenseError`] on a transport failure, a non-2xx response, or a
/// response that is not a JSON object.
pub async fn system_status(client: &OpnsenseClient) -> Result<serde_json::Value, OpnsenseError> {
    let raw = client.get(endpoints::SYSTEM_STATUS).await?;
    require_object(&raw)?;
    Ok(raw)
}

/// `gather_device_facts`: the fact sheet, from system time and firmware status.
///
/// # Errors
/// As [`system_status`].
pub async fn device_facts(
    client: &OpnsenseClient,
    device: &str,
) -> Result<serde_json::Value, OpnsenseError> {
    let time = client.get(endpoints::SYSTEM_TIME).await?;
    require_object(&time)?;
    let firmware = firmware_status(client).await?;
    Ok(crate::tools::fleet::facts_from(device, &time, &firmware))
}

/// `get_opnsense_firmware_status`: installed firmware and available-update status.
///
/// # Errors
/// As [`system_status`].
pub async fn firmware_status(client: &OpnsenseClient) -> Result<serde_json::Value, OpnsenseError> {
    let mut raw = client.get(endpoints::FIRMWARE_STATUS).await?;
    require_object(&raw)?;
    // Subscription licence data, whose shape OPNsense core does not define.
    if let Some(product) = raw
        .get_mut("product")
        .and_then(serde_json::Value::as_object_mut)
    {
        product.remove("product_license");
    }
    Ok(raw)
}

/// `list_opnsense_interfaces`: the interfaces overview, paged here.
///
/// The overview answers with `rows` as an object keyed by interface
/// identifier. Each entry becomes a row carrying that key as `identifier`,
/// sorted by identifier so pages are stable.
///
/// # Errors
/// As [`system_status`], and [`OpnsenseError::Config`] for a bad page request
/// or any `search_phrase`.
pub async fn list_interfaces(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    refuse_search_phrase(args, "list_opnsense_interfaces")?;
    let page = page_request(args)?;
    let raw = client.get(endpoints::INTERFACES_OVERVIEW).await?;
    require_object(&raw)?;
    let mut all: Vec<serde_json::Value> = match raw.get("rows") {
        Some(serde_json::Value::Object(map)) => map
            .iter()
            .map(|(identifier, body)| {
                let mut row = body.clone();
                if let Some(object) = row.as_object_mut() {
                    object.insert(
                        "identifier".to_owned(),
                        serde_json::Value::String(identifier.clone()),
                    );
                }
                row
            })
            .collect(),
        Some(serde_json::Value::Array(rows)) => rows.clone(),
        _ => {
            return Err(OpnsenseError::Malformed(
                "interfacesInfo response has no rows".to_owned(),
            ));
        }
    };
    // The raw config.xml nodes; OPNsense's own per-interface call drops both.
    for row in all.iter_mut().filter_map(serde_json::Value::as_object_mut) {
        row.remove("config");
        row.remove("carp");
    }
    all.sort_by(|left, right| {
        let key = |row: &serde_json::Value| {
            row.get("identifier")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        key(left).cmp(&key(right))
    });
    to_json(&page_slice(all, &page))
}

/// `list_opnsense_gateways`: gateway status, paged here.
///
/// # Errors
/// As [`list_interfaces`].
pub async fn list_gateways(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    refuse_search_phrase(args, "list_opnsense_gateways")?;
    let page = page_request(args)?;
    let raw = client.get(endpoints::GATEWAYS_STATUS).await?;
    require_object(&raw)?;
    let Some(items) = raw.get("items").and_then(serde_json::Value::as_array) else {
        return Err(OpnsenseError::Malformed(
            "gateway status response has no items".to_owned(),
        ));
    };
    to_json(&page_slice(items.clone(), &page))
}

/// Whether a firewall-rule listing includes legacy GUI rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCoverage {
    /// 25.1 or later: MVC and legacy GUI rules.
    Complete,
    /// Before 25.1: MVC/automation rules only; GUI rules are missing.
    MvcOnly,
    /// The version could not be read; completeness is not claimed.
    Unknown,
}

/// Classify a firmware `product_version` such as `26.7.1` or `24.7.12_4`.
#[must_use]
pub fn rule_listing_coverage(product_version: Option<&str>) -> RuleCoverage {
    let Some(version) = product_version else {
        return RuleCoverage::Unknown;
    };
    let mut parts = version.split(['.', '_']);
    let major = parts.next().and_then(|part| part.parse::<u32>().ok());
    let minor = parts.next().and_then(|part| part.parse::<u32>().ok());
    match (major, minor) {
        (Some(major), Some(minor)) if (major, minor) >= (25, 1) => RuleCoverage::Complete,
        (Some(_), Some(_)) => RuleCoverage::MvcOnly,
        _ => RuleCoverage::Unknown,
    }
}

/// `list_opnsense_firewall_rules`: firewall filter rules, one page.
///
/// `search_rule` merges legacy GUI rules into its result only from OPNsense
/// 25.1 on. The result's `coverage` field says whether this listing is
/// complete, mvc_only (legacy GUI rules are missing), or unknown, so a
/// caller never has to trust a device version it was not told.
///
/// # Errors
/// Returns [`OpnsenseError`] on a transport failure, a non-2xx response, or a
/// response missing the `rows` envelope.
pub async fn list_firewall_rules(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    let page = page_request(args)?;
    let listed = search_page(client, endpoints::FIREWALL_RULES_SEARCH, args, &page).await?;
    // Read, not assumed: the same call on 24.7 and on 25.1 returns different
    // sets of rules, and the result must say which it is. A failed firmware
    // read is recorded as Unknown coverage and does not fail the listing.
    let product_version = client
        .get(endpoints::FIRMWARE_STATUS)
        .await
        .ok()
        .and_then(|firmware| {
            firmware
                .pointer("/product/product_version")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
    let mut result = to_json(&listed)?;
    if let Some(object) = result.as_object_mut() {
        object.insert(
            "coverage".to_owned(),
            serde_json::to_value(rule_listing_coverage(product_version.as_deref()))
                .map_err(|error| OpnsenseError::Malformed(error.to_string()))?,
        );
        object.insert(
            "product_version".to_owned(),
            product_version.map_or(serde_json::Value::Null, serde_json::Value::String),
        );
    }
    Ok(result)
}

/// `list_opnsense_aliases`: firewall aliases, one page.
///
/// # Errors
/// As [`list_firewall_rules`].
pub async fn list_aliases(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    let page = page_request(args)?;
    to_json(&search_visible(client, endpoints::ALIASES_SEARCH, args, &page, Clone::clone).await?)
}

/// `list_opnsense_routes`: static routes, one page.
///
/// # Errors
/// As [`list_firewall_rules`].
pub async fn list_routes(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    let page = page_request(args)?;
    to_json(&search_page(client, endpoints::ROUTES_SEARCH, args, &page).await?)
}

/// `list_opnsense_vlans`: VLANs, one page.
///
/// # Errors
/// As [`list_firewall_rules`].
pub async fn list_vlans(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    let page = page_request(args)?;
    to_json(&search_page(client, endpoints::VLAN_SEARCH, args, &page).await?)
}

/// `list_opnsense_virtual_ips`: virtual IPs, one page, without the CARP
/// password.
///
/// # Errors
/// As [`list_firewall_rules`].
pub async fn list_virtual_ips(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    let page = page_request(args)?;
    let project = |row: &serde_json::Value| {
        let mut shown = row.clone();
        if let Some(fields) = shown.as_object_mut() {
            fields.remove("password");
        }
        shown
    };
    to_json(&search_visible(client, endpoints::VIP_SEARCH, args, &page, project).await?)
}

/// `list_opnsense_dhcp_hosts`: Dnsmasq hosts and DHCP reservations, one page.
///
/// # Errors
/// As [`list_firewall_rules`].
pub async fn list_dhcp_hosts(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    let page = page_request(args)?;
    to_json(&search_page(client, endpoints::DNSMASQ_HOSTS_SEARCH, args, &page).await?)
}

/// Which DHCPv4 service answers lease queries on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DhcpBackend {
    Dnsmasq,
    Kea,
    Isc,
}

impl DhcpBackend {
    const fn label(self) -> &'static str {
        match self {
            Self::Dnsmasq => "dnsmasq",
            Self::Kea => "kea",
            Self::Isc => "isc",
        }
    }
    const fn leases_path(self) -> &'static str {
        match self {
            Self::Dnsmasq => endpoints::DNSMASQ_LEASES_SEARCH,
            Self::Kea => endpoints::KEA_LEASES4_SEARCH,
            Self::Isc => endpoints::DHCP_LEASES_SEARCH,
        }
    }
}

/// Whether a backend's settings say it is enabled; an absent (404) endpoint counts as not enabled.
pub(crate) async fn backend_enabled(
    client: &OpnsenseClient,
    path: &str,
    pointer: &str,
) -> Result<bool, OpnsenseError> {
    match client.get(path).await {
        Ok(settings) => Ok(settings
            .pointer(pointer)
            .and_then(serde_json::Value::as_str)
            == Some("1")),
        Err(OpnsenseError::Upstream { status: 404, .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The enabled backends: Dnsmasq and/or Kea by their settings, else legacy ISC.
///
/// Both can run at once (on different interfaces), so both are returned.
async fn dhcp_backends(client: &OpnsenseClient) -> Result<Vec<DhcpBackend>, OpnsenseError> {
    let dnsmasq =
        backend_enabled(client, endpoints::DNSMASQ_SETTINGS_GET, "/dnsmasq/enable").await?;
    let kea = backend_enabled(client, endpoints::KEA_DHCPV4_GET, "/dhcpv4/general/enabled").await?;
    let mut enabled = Vec::new();
    if dnsmasq {
        enabled.push(DhcpBackend::Dnsmasq);
    }
    if kea {
        enabled.push(DhcpBackend::Kea);
    }
    if enabled.is_empty() {
        enabled.push(DhcpBackend::Isc);
    }
    Ok(enabled)
}

/// `list_opnsense_dhcp_leases`: DHCPv4 leases from the enabled backend(s), one page each.
///
/// The result's `backend` field says which service answered. When Dnsmasq and
/// Kea are both enabled, `backend` is `"dnsmasq+kea"` and each backend's page
/// sits under its own key.
///
/// # Errors
/// As [`list_firewall_rules`], and [`OpnsenseError::Config`] when no backend is
/// enabled (Dnsmasq and Kea off and the legacy ISC endpoint absent).
pub async fn list_dhcp_leases(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    let page = page_request(args)?;
    let backends = dhcp_backends(client).await?;
    // Two collections share one result, so each gets half the byte budget.
    let share = if backends.len() > 1 {
        PageRequest {
            max_bytes: page.max_bytes / 2,
            ..page
        }
    } else {
        page
    };
    let mut pages = Vec::new();
    for backend in &backends {
        let found = match search_page(client, backend.leases_path(), args, &share).await {
            Err(OpnsenseError::Upstream { status: 404, .. }) if *backend == DhcpBackend::Isc => {
                return Err(OpnsenseError::Config(
                    "no supported DHCP backend is enabled (checked Dnsmasq, Kea and legacy ISC)"
                        .to_owned(),
                ));
            }
            other => other?,
        };
        pages.push(to_json(&found)?);
    }
    if let [only] = backends.as_slice() {
        let mut result = pages.remove(0);
        if let Some(object) = result.as_object_mut() {
            object.insert("backend".to_owned(), only.label().into());
        }
        return Ok(result);
    }
    let mut result = serde_json::Map::new();
    result.insert("backend".to_owned(), "dnsmasq+kea".into());
    for (backend, found) in backends.iter().zip(pages) {
        result.insert(backend.label().to_owned(), found);
    }
    Ok(serde_json::Value::Object(result))
}

/// `list_opnsense_nat_rules`: every kind of NAT rule, one page each.
///
/// OPNsense splits NAT across four controllers with no combined listing
/// endpoint, so this tool fetches all of them and returns them side by side
/// rather than making a caller learn the split to see NAT at all.
///
/// # Errors
/// As [`list_firewall_rules`], for any sub-request.
pub async fn list_nat_rules(
    client: &OpnsenseClient,
    args: &ListArgs,
) -> Result<serde_json::Value, OpnsenseError> {
    const COLLECTIONS: [(&str, &str); 4] = [
        ("outbound", endpoints::NAT_OUTBOUND_SEARCH),
        ("one_to_one", endpoints::NAT_ONE_TO_ONE_SEARCH),
        ("port_forwards", endpoints::NAT_PORT_FORWARD_SEARCH),
        ("npt", endpoints::NAT_NPT_SEARCH),
    ];
    let page = page_request(args)?;
    // The collections share one result, so each gets an equal byte budget.
    let share = PageRequest {
        max_bytes: page.max_bytes / COLLECTIONS.len(),
        ..page
    };
    let mut result = serde_json::Map::new();
    for (name, path) in COLLECTIONS {
        let listed = search_page(client, path, args, &share).await?;
        result.insert(name.to_owned(), to_json(&listed)?);
    }
    Ok(serde_json::Value::Object(result))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args(limit: Option<u32>, offset: Option<u32>, max_bytes: Option<usize>) -> ListArgs {
        ListArgs {
            device: "fw".to_owned(),
            search_phrase: None,
            limit,
            offset,
            max_bytes,
        }
    }

    fn rows(count: usize) -> Vec<serde_json::Value> {
        (0..count)
            .map(|index| serde_json::json!({ "uuid": format!("row-{index}") }))
            .collect()
    }

    #[test]
    fn defaults_are_the_first_page_of_200_under_the_ceiling() {
        let page = page_request(&args(None, None, None)).unwrap();
        assert_eq!(
            (page.limit, page.offset, page.max_bytes),
            (endpoints::DEFAULT_ROW_COUNT, 0, MAX_BYTES_CEILING)
        );
    }

    #[test]
    fn an_offset_that_is_not_a_multiple_of_limit_is_refused() {
        assert!(page_request(&args(Some(50), Some(75), None)).is_err());
        assert!(page_request(&args(Some(50), Some(100), None)).is_ok());
    }

    #[test]
    fn limit_and_max_bytes_are_bounded_without_clamping() {
        assert!(page_request(&args(Some(0), None, None)).is_err());
        assert!(page_request(&args(Some(MAX_LIMIT + 1), None, None)).is_err());
        assert!(page_request(&args(None, None, Some(MIN_MAX_BYTES - 1))).is_err());
        assert!(page_request(&args(None, None, Some(MAX_BYTES_CEILING + 1))).is_err());
    }

    #[test]
    fn an_offset_that_would_overflow_the_devices_page_number_is_refused() {
        assert!(page_request(&args(Some(1), Some(u32::MAX), None)).is_err());
        assert!(page_request(&args(Some(1), Some(MAX_OFFSET + 1), None)).is_err());
        assert!(page_request(&args(Some(1), Some(MAX_OFFSET), None)).is_ok());
    }

    #[test]
    fn the_search_body_asks_for_the_page_the_offset_names() {
        let list = ListArgs {
            search_phrase: Some("wan".to_owned()),
            ..args(Some(50), Some(100), None)
        };
        let page = page_request(&list).unwrap();
        let body = search_body(&list, &page);
        assert_eq!(body["current"], 3);
        assert_eq!(body["rowCount"], 50);
        assert_eq!(body["searchPhrase"], "wan");
    }

    #[test]
    fn next_offset_follows_the_total() {
        let page = page_request(&args(Some(2), Some(0), None)).unwrap();
        assert_eq!(page_from(rows(2), Some(5), &page).next_offset, Some(2));
        let last = page_request(&args(Some(2), Some(4), None)).unwrap();
        assert_eq!(page_from(rows(1), Some(5), &last).next_offset, None);
    }

    #[test]
    fn a_device_that_sends_more_rows_than_limit_is_capped_and_still_pages_cleanly() {
        let page = page_request(&args(Some(2), Some(0), None)).unwrap();
        let fitted = page_from(rows(5), None, &page);
        assert_eq!(fitted.rows.len(), 2, "never more than limit rows");
        assert_eq!(
            fitted.next_offset,
            Some(2),
            "next_offset must be offset + limit, a value page_request will accept"
        );
        assert!(page_request(&args(Some(2), fitted.next_offset, None)).is_ok());
    }

    #[test]
    fn a_device_that_undercounts_total_does_not_offer_a_next_offset_past_a_short_page() {
        // total claims more rows exist than the device actually returned for
        // this page; a short page is trusted as the end, not the total.
        let page = page_request(&args(Some(5), Some(0), None)).unwrap();
        let fitted = page_from(rows(3), Some(100), &page);
        assert_eq!(fitted.next_offset, None);
    }

    #[test]
    fn a_page_over_max_bytes_drops_rows_and_says_so() {
        let page = page_request(&args(Some(200), None, Some(MIN_MAX_BYTES))).unwrap();
        let fitted = page_from(rows(200), Some(1000), &page);
        assert!(fitted.truncated_to_fit_max_bytes);
        assert!(fitted.rows.len() < 200);
        assert_eq!(fitted.next_offset, None);
        assert!(serde_json::to_vec(&fitted.rows).unwrap().len() <= MIN_MAX_BYTES);
    }

    #[test]
    fn page_slice_pages_a_collection_the_device_does_not_page() {
        let page = page_request(&args(Some(2), Some(2), None)).unwrap();
        let sliced = page_slice(rows(5), &page);
        assert_eq!(sliced.rows, rows(5)[2..4].to_vec());
        assert_eq!(sliced.total, Some(5));
        assert_eq!(sliced.next_offset, Some(4));
    }

    #[test]
    fn search_phrase_is_bounded() {
        let too_long = ListArgs {
            search_phrase: Some("x".repeat(MAX_SEARCH_PHRASE_BYTES + 1)),
            ..args(None, None, None)
        };
        assert!(page_request(&too_long).is_err());
    }

    #[test]
    fn rule_listing_coverage_reports_mvc_only_below_25_1() {
        assert_eq!(rule_listing_coverage(Some("24.7")), RuleCoverage::MvcOnly);
        assert_eq!(
            rule_listing_coverage(Some("24.7.12_4")),
            RuleCoverage::MvcOnly
        );
        assert_eq!(rule_listing_coverage(Some("25.1")), RuleCoverage::Complete);
        assert_eq!(
            rule_listing_coverage(Some("26.7.1")),
            RuleCoverage::Complete
        );
    }

    #[test]
    fn an_unparseable_version_is_reported_as_unknown_not_complete() {
        assert_eq!(rule_listing_coverage(None), RuleCoverage::Unknown);
        assert_eq!(rule_listing_coverage(Some("")), RuleCoverage::Unknown);
        assert_eq!(rule_listing_coverage(Some("next")), RuleCoverage::Unknown);
        assert_eq!(rule_listing_coverage(Some("25")), RuleCoverage::Unknown);
    }
}
