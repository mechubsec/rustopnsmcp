//! The table of governed resource kinds.
//!
//! Every kind is one [`KindSpec`]: the API paths, the body envelope, the
//! fields a change set may write and the field that names a row. The client,
//! the validator and the fingerprint are all driven from this table, so adding
//! a kind is one row here and nothing else. Paths and field names were read
//! from the OPNsense 26.7.5 controllers and models.

use super::preimage::ResourceKind;
use crate::endpoints;
use serde_json::Value;

/// How OPNsense stores the case of a `protocol` value for one model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolCase {
    /// `TCP`; the model's `ProtocolField` default. `any` stays lower case.
    Upper,
    /// `tcp`; the port-forward model sets `ChangeCase` to lower.
    Lower,
}

/// Everything the server needs to know about one resource kind.
#[derive(Debug)]
pub struct KindSpec {
    /// The noun used in previews and error messages.
    pub noun: &'static str,
    /// The device-side call that loads staged writes, for the descriptions.
    pub commit_verb: &'static str,
    /// The name of this kind's rows in the fingerprint.
    pub collection: &'static str,
    /// The key the controller wraps a body under, for reads and writes.
    pub envelope: &'static str,
    /// The body field that names a row; a create is looked up by it.
    pub label_field: &'static str,
    /// Paginated search path. Rows carry `uuid`.
    pub search: &'static str,
    /// Path prefix of the single-row read; the uuid is appended.
    pub get: &'static str,
    /// Create path.
    pub add: &'static str,
    /// Path prefix of the update; the uuid is appended.
    pub set: &'static str,
    /// Path prefix of the delete; the uuid is appended.
    pub del: &'static str,
    /// The call that loads staged writes into the live system.
    pub commit: &'static str,
    /// Body fields a change set may write.
    pub writable: &'static [&'static str],
    /// Writable fields that hold an object whose subkeys are
    /// [`NESTED_SUBKEYS`].
    pub nested: &'static [&'static str],
    /// Body fields a create must name.
    pub required: &'static [&'static str],
    /// The case of a `protocol` value, for kinds that have one.
    pub protocol_case: Option<ProtocolCase>,
}

/// The only subkeys a nested object (`source`, `destination`) may carry.
/// `address` is volatile and never written back.
pub const NESTED_SUBKEYS: &[&str] = &["network", "port", "not"];

const ALIAS: KindSpec = KindSpec {
    noun: "alias",
    commit_verb: "reconfigure",
    collection: "aliases",
    envelope: "alias",
    label_field: "name",
    search: endpoints::ALIASES_SEARCH,
    get: "/api/firewall/alias/getItem",
    add: "/api/firewall/alias/addItem",
    set: "/api/firewall/alias/setItem",
    del: "/api/firewall/alias/delItem",
    commit: "/api/firewall/alias/reconfigure",
    writable: &[
        "name",
        "type",
        "content",
        "description",
        "enabled",
        "proto",
        "updatefreq",
        "counters",
        "interface",
        "categories",
    ],
    nested: &[],
    required: &["name", "type"],
    protocol_case: None,
};

// Field names verified against `getRule` on 26.7.5.
const RULE: KindSpec = KindSpec {
    noun: "firewall rule",
    commit_verb: "apply",
    collection: "rules",
    envelope: "rule",
    label_field: "description",
    search: endpoints::FIREWALL_RULES_SEARCH,
    get: "/api/firewall/filter/getRule",
    add: "/api/firewall/filter/addRule",
    set: "/api/firewall/filter/setRule",
    del: "/api/firewall/filter/delRule",
    commit: "/api/firewall/filter/apply",
    writable: &[
        "sequence",
        "action",
        "quick",
        "interface",
        "direction",
        "ipprotocol",
        "protocol",
        "source_net",
        "source_not",
        "source_port",
        "destination_net",
        "destination_not",
        "destination_port",
        "description",
        "enabled",
        "log",
        "gateway",
        "categories",
    ],
    nested: &[],
    required: &["action", "interface"],
    protocol_case: Some(ProtocolCase::Upper),
};

// Not writable: `pass` (can register a second, untracked filter rule),
// `categories` (volatile; `category` is the stored field), `audit`,
// `created`, `associated-rule-id`, `sort_order`, `prio_group`.
const PORT_FORWARD: KindSpec = KindSpec {
    noun: "port forward",
    commit_verb: "apply",
    collection: "port_forwards",
    envelope: "rule",
    label_field: "descr",
    search: endpoints::NAT_PORT_FORWARD_SEARCH,
    get: "/api/firewall/d_nat/get_rule",
    add: "/api/firewall/d_nat/add_rule",
    set: "/api/firewall/d_nat/set_rule",
    del: "/api/firewall/d_nat/del_rule",
    commit: "/api/firewall/filter/apply",
    writable: &[
        "sequence",
        "disabled",
        "nordr",
        "interface",
        "ipprotocol",
        "protocol",
        "source",
        "destination",
        "target",
        "local-port",
        "poolopts",
        "log",
        "category",
        "descr",
        "tag",
        "tagged",
        "nosync",
        "natreflection",
    ],
    nested: &["source", "destination"],
    required: &["interface"],
    protocol_case: Some(ProtocolCase::Lower),
};

const OUTBOUND_NAT: KindSpec = KindSpec {
    noun: "outbound NAT rule",
    commit_verb: "apply",
    collection: "outbound_nat",
    envelope: "rule",
    label_field: "description",
    search: endpoints::NAT_OUTBOUND_SEARCH,
    get: "/api/firewall/source_nat/get_rule",
    add: "/api/firewall/source_nat/add_rule",
    set: "/api/firewall/source_nat/set_rule",
    del: "/api/firewall/source_nat/del_rule",
    commit: "/api/firewall/filter/apply",
    writable: &[
        "enabled",
        "nonat",
        "nosync",
        "sequence",
        "interface",
        "ipprotocol",
        "protocol",
        "source_net",
        "source_not",
        "source_port",
        "destination_net",
        "destination_not",
        "destination_port",
        "target",
        "target_port",
        "poolopts",
        "poolopts_sourcehashkey",
        "staticnatport",
        "log",
        "categories",
        "tag",
        "tagged",
        "endpoint-independent",
        "description",
    ],
    nested: &[],
    required: &["interface"],
    protocol_case: Some(ProtocolCase::Upper),
};

const ONE_TO_ONE_NAT: KindSpec = KindSpec {
    noun: "1:1 NAT rule",
    commit_verb: "apply",
    collection: "one_to_one_nat",
    envelope: "rule",
    label_field: "description",
    search: endpoints::NAT_ONE_TO_ONE_SEARCH,
    get: "/api/firewall/one_to_one/get_rule",
    add: "/api/firewall/one_to_one/add_rule",
    set: "/api/firewall/one_to_one/set_rule",
    del: "/api/firewall/one_to_one/del_rule",
    commit: "/api/firewall/filter/apply",
    writable: &[
        "enabled",
        "log",
        "sequence",
        "interface",
        "type",
        "source_net",
        "source_not",
        "destination_net",
        "destination_not",
        "external",
        "natreflection",
        "categories",
        "description",
    ],
    nested: &[],
    required: &["interface", "source_net", "external"],
    protocol_case: None,
};

const NPT: KindSpec = KindSpec {
    noun: "NPTv6 rule",
    commit_verb: "apply",
    collection: "npt",
    envelope: "rule",
    label_field: "description",
    search: endpoints::NAT_NPT_SEARCH,
    get: "/api/firewall/npt/get_rule",
    add: "/api/firewall/npt/add_rule",
    set: "/api/firewall/npt/set_rule",
    del: "/api/firewall/npt/del_rule",
    commit: "/api/firewall/filter/apply",
    writable: &[
        "enabled",
        "log",
        "sequence",
        "interface",
        "source_net",
        "destination_net",
        "trackif",
        "categories",
        "description",
    ],
    nested: &[],
    required: &["interface", "source_net"],
    protocol_case: None,
};

const ROUTE: KindSpec = KindSpec {
    noun: "static route",
    commit_verb: "reconfigure",
    collection: "routes",
    envelope: "route",
    label_field: "descr",
    search: endpoints::ROUTES_SEARCH,
    get: "/api/routes/routes/getroute",
    add: "/api/routes/routes/addroute",
    set: "/api/routes/routes/setroute",
    del: "/api/routes/routes/delroute",
    commit: "/api/routes/routes/reconfigure",
    writable: &["network", "gateway", "descr", "enabled"],
    nested: &[],
    required: &["network", "gateway"],
    protocol_case: None,
};

// `vlanif` is writable so that rolling back a delete restores the old device
// name instead of letting the controller pick a new one.
const VLAN: KindSpec = KindSpec {
    noun: "VLAN",
    commit_verb: "reconfigure",
    collection: "vlans",
    envelope: "vlan",
    label_field: "descr",
    search: endpoints::VLAN_SEARCH,
    get: "/api/interfaces/vlan_settings/get_item",
    add: "/api/interfaces/vlan_settings/add_item",
    set: "/api/interfaces/vlan_settings/set_item",
    del: "/api/interfaces/vlan_settings/del_item",
    commit: "/api/interfaces/vlan_settings/reconfigure",
    writable: &["if", "tag", "pcp", "proto", "descr", "vlanif"],
    nested: &[],
    required: &["if", "tag"],
    protocol_case: None,
};

// `network` (address/bits) is the controller's overlay field; `subnet` and
// `subnet_bits` are not accepted. `password` is never writable or readable.
const VIP: KindSpec = KindSpec {
    noun: "virtual IP",
    commit_verb: "reconfigure",
    collection: "vips",
    envelope: "vip",
    label_field: "descr",
    search: endpoints::VIP_SEARCH,
    get: "/api/interfaces/vip_settings/get_item",
    add: "/api/interfaces/vip_settings/add_item",
    set: "/api/interfaces/vip_settings/set_item",
    del: "/api/interfaces/vip_settings/del_item",
    commit: "/api/interfaces/vip_settings/reconfigure",
    writable: &[
        "interface",
        "mode",
        "network",
        "gateway",
        "noexpand",
        "nobind",
        "vhid",
        "advbase",
        "advskew",
        "peer",
        "peer6",
        "nosync",
        "descr",
    ],
    nested: &[],
    required: &["interface", "network"],
    protocol_case: None,
};

const DHCP_HOST: KindSpec = KindSpec {
    noun: "DHCP host",
    commit_verb: "reconfigure",
    collection: "dhcp_hosts",
    envelope: "host",
    label_field: "descr",
    search: endpoints::DNSMASQ_HOSTS_SEARCH,
    get: "/api/dnsmasq/settings/get_host",
    add: "/api/dnsmasq/settings/add_host",
    set: "/api/dnsmasq/settings/set_host",
    del: "/api/dnsmasq/settings/del_host",
    commit: "/api/dnsmasq/service/reconfigure",
    writable: &[
        "host",
        "domain",
        "local",
        "ip",
        "cnames",
        "client_id",
        "hwaddr",
        "lease_time",
        "ignore",
        "set_tag",
        "descr",
        "comments",
        "aliases",
    ],
    nested: &[],
    // A reservation may name only a MAC, a record only a host: the device
    // decides what is enough.
    required: &[],
    protocol_case: None,
};

impl ResourceKind {
    /// Every governed kind, in fingerprint order.
    pub const ALL: [Self; 10] = [
        Self::Alias,
        Self::Rule,
        Self::PortForward,
        Self::OutboundNat,
        Self::OneToOneNat,
        Self::Npt,
        Self::Route,
        Self::Vlan,
        Self::Vip,
        Self::DhcpHost,
    ];

    /// The table row for this kind.
    #[must_use]
    pub const fn spec(self) -> &'static KindSpec {
        match self {
            Self::Alias => &ALIAS,
            Self::Rule => &RULE,
            Self::PortForward => &PORT_FORWARD,
            Self::OutboundNat => &OUTBOUND_NAT,
            Self::OneToOneNat => &ONE_TO_ONE_NAT,
            Self::Npt => &NPT,
            Self::Route => &ROUTE,
            Self::Vlan => &VLAN,
            Self::Vip => &VIP,
            Self::DhcpHost => &DHCP_HOST,
        }
    }

    /// The noun this kind uses in previews and error messages.
    #[must_use]
    pub const fn noun(self) -> &'static str {
        self.spec().noun
    }

    /// The name of the device-side call that loads staged writes for this kind.
    #[must_use]
    pub const fn commit_verb(self) -> &'static str {
        self.spec().commit_verb
    }
}

impl KindSpec {
    /// The label of a staged or stored body, if it has a non-empty one.
    #[must_use]
    pub fn label_of<'a>(&self, body: &'a Value) -> Option<&'a str> {
        body.get(self.label_field)
            .and_then(Value::as_str)
            .filter(|label| !label.is_empty())
    }

    /// The uuids of the search rows named `label`. Automatic rows (the ones
    /// the device derives itself) are not rows a change set can collide with.
    #[must_use]
    pub fn uuids_labelled(&self, rows: &[Value], label: &str) -> Vec<String> {
        rows.iter()
            .filter(|row| row.get("is_automatic") != Some(&Value::Bool(true)))
            .filter(|row| row.get(self.label_field).and_then(Value::as_str) == Some(label))
            .filter_map(|row| row.get("uuid").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    }
}
