//! The VPN report: IPsec, OpenVPN and WireGuard.
//!
//! Every row is projected through an allow-list, so a field a later OPNsense
//! release adds (a key, a PSK) is dropped instead of leaked.

use crate::client::OpnsenseClient;
use crate::endpoints;
use crate::error::OpnsenseError;
use crate::model::SearchResponse;
use mecmcp_redact::projection::FieldAllowlist;
use serde_json::{Value, json};

/// Rows kept per section (and per phase 1 row's children).
const SECTION_ROWS: usize = 200;

const IPSEC_PHASE1: FieldAllowlist = FieldAllowlist::new(&[
    "name",
    "ikeid",
    "phase1desc",
    "connected",
    "version",
    "local-addrs",
    "remote-addrs",
    "local-id",
    "remote-id",
    "local-class",
    "remote-class",
    "install-time",
    "bytes-in",
    "bytes-out",
    "packets-in",
    "packets-out",
]);

const IPSEC_PHASE2: FieldAllowlist = FieldAllowlist::new(&[
    "name",
    "reqid",
    "state",
    "mode",
    "protocol",
    "encr-alg",
    "encr-keysize",
    "integ-alg",
    "dh-group",
    "local-ts",
    "remote-ts",
    "remote-host",
    "phase2desc",
    "install-time",
    "rekey-time",
    "life-time",
    "bytes-in",
    "bytes-out",
    "packets-in",
    "packets-out",
]);

const OPENVPN: FieldAllowlist = FieldAllowlist::new(&[
    "id",
    "type",
    "description",
    "status",
    "connected_since",
    "common_name",
    "real_address",
    "virtual_address",
    "virtual_ipv6_address",
    "bytes_received",
    "bytes_sent",
    "data_channel_cipher",
    "is_client",
]);

const WIREGUARD: FieldAllowlist = FieldAllowlist::new(&[
    "if",
    "ifname",
    "name",
    "type",
    "status",
    "peer-status",
    "public-key",
    "endpoint",
    "listen-port",
    "allowed-ips",
    "latest-handshake-epoch",
    "latest-handshake-age",
    "transfer-rx",
    "transfer-tx",
    "persistent-keepalive",
]);

/// POST one search for up to [`SECTION_ROWS`] rows and project each through
/// `allowlist`. Returns the rows and the device's total.
async fn project_rows(
    client: &OpnsenseClient,
    path: &str,
    extra: Value,
    allowlist: &FieldAllowlist,
) -> Result<(Vec<Value>, usize), OpnsenseError> {
    let mut body = json!({"current": 1, "rowCount": SECTION_ROWS, "searchPhrase": ""});
    if let (Some(target), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        target.extend(extra.clone());
    }
    let parsed = SearchResponse::parse(&client.post(path, &body).await?)?;
    let total = parsed
        .total
        .map_or(parsed.rows.len(), |total| total as usize)
        .max(parsed.rows.len());
    let rows = parsed
        .rows
        .iter()
        .take(SECTION_ROWS)
        .map(|row| match allowlist.project(row) {
            Value::Null => Err(OpnsenseError::Malformed(format!(
                "a row from {path} is not an object"
            ))),
            projected => Ok(projected),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rows, total))
}

fn section(rows: Vec<Value>, total: usize) -> Value {
    json!({"rows": rows, "total": total, "truncated": total > rows.len()})
}

/// A 404 means the section's service is absent; any other error is the caller's.
fn unavailable_on_404(result: Result<Value, OpnsenseError>) -> Result<Value, OpnsenseError> {
    match result {
        Err(OpnsenseError::Upstream { status: 404, .. }) => Ok(json!({"available": false})),
        other => other,
    }
}

async fn ipsec_section(client: &OpnsenseClient) -> Result<Value, OpnsenseError> {
    let (mut rows, total) = project_rows(
        client,
        endpoints::IPSEC_PHASE1_SEARCH,
        json!({}),
        &IPSEC_PHASE1,
    )
    .await?;
    for row in &mut rows {
        if row.get("connected") != Some(&Value::Bool(true)) {
            continue;
        }
        let name = row
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| OpnsenseError::Malformed("a connected phase 1 row has no name".into()))?
            .to_owned();
        let (children, child_total) = project_rows(
            client,
            endpoints::IPSEC_PHASE2_SEARCH,
            json!({"id": name}),
            &IPSEC_PHASE2,
        )
        .await?;
        row["children"] = section(children, child_total);
    }
    Ok(section(rows, total))
}

async fn simple_section(
    client: &OpnsenseClient,
    path: &str,
    allowlist: &FieldAllowlist,
) -> Result<Value, OpnsenseError> {
    let (rows, total) = project_rows(client, path, json!({}), allowlist).await?;
    Ok(section(rows, total))
}

/// `get_opnsense_vpn_report`: IPsec (with phase 2 children of connected
/// tunnels), OpenVPN and WireGuard sessions, at most 200 rows each.
///
/// A section whose endpoint answers 404 is `{"available": false}`.
///
/// # Errors
/// Any section failing with something other than a 404 fails the report, so a
/// broken section is never shown as an empty one.
pub async fn vpn_report(client: &OpnsenseClient) -> Result<Value, OpnsenseError> {
    Ok(json!({
        "ipsec": unavailable_on_404(ipsec_section(client).await)?,
        "openvpn": unavailable_on_404(
            simple_section(client, endpoints::OPENVPN_SESSIONS_SEARCH, &OPENVPN).await,
        )?,
        "wireguard": unavailable_on_404(
            simple_section(client, endpoints::WIREGUARD_SHOW, &WIREGUARD).await,
        )?,
    }))
}
