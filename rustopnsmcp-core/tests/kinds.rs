//! The eight kinds added after alias and rule, against the mock device: exact
//! paths and envelopes, rollback, the writable-field refusal, the fingerprint,
//! and the planning rules D3 (whole update), D4 (no CARP, no password) and D5
//! (a create must be findable).
#![allow(clippy::unwrap_used)]

mod common;

use common::{Reply, envelope, mock};
use rustopnsmcp_core::changeset::{
    ControllerOps, FeedOrigins, Preimage, Reconciled, ResourceKind, StagedMutation, State,
    apply_sequentially, check_writable_fields, config_fingerprint, flatten_for_write, prepare_plan,
};
use rustopnsmcp_core::tools::read::list_virtual_ips;
use serde_json::{Value, json};

const UUID: &str = "11111111-1111-4111-8111-111111111111";
const CREATED: &str = "22222222-2222-4222-8222-222222222222";
const PASSWORD_MARKER: &str = "S3CRET-MARKER";

/// One kind's expected wire shape and a realistic `getItem` body.
struct Case {
    kind: ResourceKind,
    envelope: &'static str,
    search: &'static str,
    get: &'static str,
    add: &'static str,
    set: &'static str,
    del: &'static str,
    commit: &'static str,
    label_field: &'static str,
    /// A minimal valid create body.
    create: Value,
    /// What `getItem` answers under the envelope.
    prior: Value,
    /// What `flatten_for_write` must make of `prior`.
    flat: Value,
}

fn chosen(options: &[(&str, bool)]) -> Value {
    options
        .iter()
        .map(|(name, selected)| {
            (
                (*name).to_owned(),
                json!({"value": name, "selected": i32::from(*selected)}),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            kind: ResourceKind::PortForward,
            envelope: "rule",
            search: "/api/firewall/d_nat/search_rule",
            get: "/api/firewall/d_nat/get_rule",
            add: "/api/firewall/d_nat/add_rule",
            set: "/api/firewall/d_nat/set_rule",
            del: "/api/firewall/d_nat/del_rule",
            commit: "/api/firewall/filter/apply",
            label_field: "descr",
            create: json!({"interface": "lan", "protocol": "tcp", "descr": "web",
                "destination": {"network": "wan_address", "port": "443"}}),
            prior: json!({
                "interface": chosen(&[("lan", true), ("wan", false)]),
                "protocol": chosen(&[("tcp", true), ("udp", false)]),
                "source": {"network": chosen(&[("any", true)]),
                    "address": "198.51.100.1", "port": "", "not": "0"},
                "destination": {"network": chosen(&[("wan_address", true)]),
                    "address": "203.0.113.5", "port": "443", "not": "0"},
                "target": "192.0.2.10", "local-port": "8443", "descr": "web",
                "disabled": "0", "sort_order": "400000.0000001",
                "associated-rule-id": "x", "audit": {"created": "t"},
            }),
            flat: json!({
                "interface": "lan", "protocol": "tcp",
                "source": {"network": "any", "port": "", "not": "0"},
                "destination": {"network": "wan_address", "port": "443", "not": "0"},
                "target": "192.0.2.10", "local-port": "8443", "descr": "web",
                "disabled": "0",
            }),
        },
        Case {
            kind: ResourceKind::OutboundNat,
            envelope: "rule",
            search: "/api/firewall/source_nat/search_rule",
            get: "/api/firewall/source_nat/get_rule",
            add: "/api/firewall/source_nat/add_rule",
            set: "/api/firewall/source_nat/set_rule",
            del: "/api/firewall/source_nat/del_rule",
            commit: "/api/firewall/filter/apply",
            label_field: "description",
            create: json!({"interface": "wan", "description": "snat lab"}),
            prior: json!({
                "enabled": "1", "interface": chosen(&[("wan", true), ("lan", false)]),
                "protocol": chosen(&[("any", true), ("TCP", false)]),
                "source_net": chosen(&[("192.0.2.0/24", true)]),
                "categories": chosen(&[("c1", false)]),
                "description": "snat lab", "sequence": "100", "sort_order": "500000.1",
            }),
            flat: json!({
                "enabled": "1", "interface": "wan", "protocol": "any",
                "source_net": "192.0.2.0/24", "categories": "",
                "description": "snat lab", "sequence": "100",
            }),
        },
        Case {
            kind: ResourceKind::OneToOneNat,
            envelope: "rule",
            search: "/api/firewall/one_to_one/search_rule",
            get: "/api/firewall/one_to_one/get_rule",
            add: "/api/firewall/one_to_one/add_rule",
            set: "/api/firewall/one_to_one/set_rule",
            del: "/api/firewall/one_to_one/del_rule",
            commit: "/api/firewall/filter/apply",
            label_field: "description",
            create: json!({"interface": "wan", "source_net": "192.0.2.10",
                "external": "203.0.113.10", "description": "1to1 lab"}),
            prior: json!({
                "enabled": "1", "interface": chosen(&[("wan", true)]),
                "type": chosen(&[("binat", true), ("nat", false)]),
                "source_net": "192.0.2.10", "external": "203.0.113.10",
                "description": "1to1 lab", "audit": {"created": "t"},
            }),
            flat: json!({
                "enabled": "1", "interface": "wan", "type": "binat",
                "source_net": "192.0.2.10", "external": "203.0.113.10",
                "description": "1to1 lab",
            }),
        },
        Case {
            kind: ResourceKind::Npt,
            envelope: "rule",
            search: "/api/firewall/npt/search_rule",
            get: "/api/firewall/npt/get_rule",
            add: "/api/firewall/npt/add_rule",
            set: "/api/firewall/npt/set_rule",
            del: "/api/firewall/npt/del_rule",
            commit: "/api/firewall/filter/apply",
            label_field: "description",
            create: json!({"interface": "lan", "source_net": "2001:db8:1::/48",
                "destination_net": "2001:db8:2::/48", "description": "npt lab"}),
            prior: json!({
                "enabled": "1", "interface": chosen(&[("lan", true)]),
                "source_net": "2001:db8:1::/48", "destination_net": "2001:db8:2::/48",
                "trackif": chosen(&[("", true), ("wan", false)]),
                "description": "npt lab",
            }),
            flat: json!({
                "enabled": "1", "interface": "lan",
                "source_net": "2001:db8:1::/48", "destination_net": "2001:db8:2::/48",
                "trackif": "", "description": "npt lab",
            }),
        },
        Case {
            kind: ResourceKind::Route,
            envelope: "route",
            search: "/api/routes/routes/search_route",
            get: "/api/routes/routes/getroute",
            add: "/api/routes/routes/addroute",
            set: "/api/routes/routes/setroute",
            del: "/api/routes/routes/delroute",
            commit: "/api/routes/routes/reconfigure",
            label_field: "descr",
            create: json!({"network": "198.51.100.0/24", "gateway": "GW1", "descr": "lab route"}),
            prior: json!({
                "network": "198.51.100.0/24",
                "gateway": chosen(&[("GW1", true), ("GW2", false)]),
                "descr": "lab route", "enabled": "1",
            }),
            flat: json!({
                "network": "198.51.100.0/24", "gateway": "GW1",
                "descr": "lab route", "enabled": "1",
            }),
        },
        Case {
            kind: ResourceKind::Vlan,
            envelope: "vlan",
            search: "/api/interfaces/vlan_settings/search_item",
            get: "/api/interfaces/vlan_settings/get_item",
            add: "/api/interfaces/vlan_settings/add_item",
            set: "/api/interfaces/vlan_settings/set_item",
            del: "/api/interfaces/vlan_settings/del_item",
            commit: "/api/interfaces/vlan_settings/reconfigure",
            label_field: "descr",
            create: json!({"if": "igb0", "tag": "10", "descr": "lab vlan"}),
            prior: json!({
                "if": chosen(&[("igb0", true), ("igb1", false)]), "tag": "10",
                "pcp": chosen(&[("0", true), ("1", false)]),
                "proto": chosen(&[("", true), ("802.1q", false)]),
                "descr": "lab vlan", "vlanif": "vlan0.10",
            }),
            flat: json!({
                "if": "igb0", "tag": "10", "pcp": "0", "proto": "",
                "descr": "lab vlan", "vlanif": "vlan0.10",
            }),
        },
        Case {
            kind: ResourceKind::Vip,
            envelope: "vip",
            search: "/api/interfaces/vip_settings/search_item",
            get: "/api/interfaces/vip_settings/get_item",
            add: "/api/interfaces/vip_settings/add_item",
            set: "/api/interfaces/vip_settings/set_item",
            del: "/api/interfaces/vip_settings/del_item",
            commit: "/api/interfaces/vip_settings/reconfigure",
            label_field: "descr",
            create: json!({"interface": "lan", "network": "192.0.2.5/32", "descr": "lab vip"}),
            prior: vip_prior("ipalias"),
            flat: json!({
                "interface": "lan", "mode": "ipalias", "network": "192.0.2.5/32",
                "gateway": "", "noexpand": "0", "nobind": "0", "vhid": "",
                "advbase": "1", "advskew": "0", "peer": "", "peer6": "", "nosync": "0",
                "descr": "lab vip",
            }),
        },
        Case {
            kind: ResourceKind::DhcpHost,
            envelope: "host",
            search: "/api/dnsmasq/settings/search_host",
            get: "/api/dnsmasq/settings/get_host",
            add: "/api/dnsmasq/settings/add_host",
            set: "/api/dnsmasq/settings/set_host",
            del: "/api/dnsmasq/settings/del_host",
            commit: "/api/dnsmasq/service/reconfigure",
            label_field: "descr",
            create: json!({"host": "printer", "ip": "192.0.2.50", "descr": "printer"}),
            prior: json!({
                "host": "printer", "domain": "example.org",
                "ip": chosen(&[("192.0.2.50", true)]),
                "hwaddr": chosen(&[("", true)]), "cnames": chosen(&[("", true)]),
                "aliases": chosen(&[("", true)]), "set_tag": "",
                "descr": "printer", "local": "0", "ignore": "0", "lease_time": "",
                "client_id": "", "comments": "",
            }),
            flat: json!({
                "host": "printer", "domain": "example.org", "ip": "192.0.2.50",
                "hwaddr": "", "cnames": "", "aliases": "", "set_tag": "",
                "descr": "printer", "local": "0", "ignore": "0", "lease_time": "",
                "client_id": "", "comments": "",
            }),
        },
    ]
}

/// A VIP's `getItem` body, with the CARP password the device would send.
fn vip_prior(mode: &str) -> Value {
    json!({
        "interface": chosen(&[("lan", true), ("wan", false)]),
        "mode": chosen(&[("ipalias", mode == "ipalias"), ("carp", mode == "carp")]),
        "network": "192.0.2.5/32", "gateway": "", "noexpand": "0", "nobind": "0",
        "password": PASSWORD_MARKER, "vhid": "", "advbase": "1", "advskew": "0",
        "peer": "", "peer6": "", "nosync": "0", "descr": "lab vip", "address": "192.0.2.5",
    })
}

fn case(kind: ResourceKind) -> Case {
    cases().into_iter().find(|case| case.kind == kind).unwrap()
}

fn at(prefix: &str) -> String {
    format!("{prefix}/{UUID}")
}

/// A mock that answers the whole write surface of one kind.
async fn device(case: &Case, rows: Value, prior: &Value) -> common::Mock {
    let (get, set, del) = (at(case.get), at(case.set), at(case.del));
    mock(vec![
        (get.as_str(), Reply::Json(json!({ case.envelope: prior }))),
        (case.search, envelope(rows)),
        (
            case.add,
            Reply::Json(json!({"result": "saved", "uuid": CREATED})),
        ),
        (set.as_str(), Reply::Json(json!({"result": "saved"}))),
        (del.as_str(), Reply::Json(json!({"result": "deleted"}))),
        (case.commit, Reply::Json(json!({"status": "ok"}))),
    ])
    .await
}

fn requests(device: &common::Mock) -> Vec<(String, String, String)> {
    device.seen.lock().unwrap().clone()
}

#[tokio::test]
async fn create_update_delete_and_commit_send_the_exact_path_and_envelope() {
    for case in cases() {
        let device = device(&case, json!([]), &case.prior).await;
        let client = &device.client;
        let update = json!({ case.label_field: "changed" });

        assert_eq!(
            client.add_item(case.kind, &case.create).await.unwrap(),
            CREATED
        );
        client.set_item(case.kind, UUID, &update).await.unwrap();
        client.delete_item(case.kind, UUID).await.unwrap();
        client.commit(case.kind).await.unwrap();

        let seen: Vec<(String, String, Value)> = requests(&device)
            .into_iter()
            .map(|(method, path, body)| (method, path, serde_json::from_str(&body).unwrap()))
            .collect();
        let expected = vec![
            (
                "POST".to_owned(),
                case.add.to_owned(),
                json!({ case.envelope: case.create }),
            ),
            (
                "POST".to_owned(),
                at(case.set),
                json!({ case.envelope: update }),
            ),
            ("POST".to_owned(), at(case.del), json!({})),
            ("POST".to_owned(), case.commit.to_owned(), json!({})),
        ];
        assert_eq!(seen, expected, "{:?}", case.kind);
    }
}

#[tokio::test]
async fn get_item_reads_the_kind_path_and_unwraps_its_envelope() {
    for case in cases() {
        let device = device(&case, json!([]), &case.prior).await;
        let body = device.client.get_item(case.kind, UUID).await.unwrap();
        assert_eq!(body["uuid"], UUID, "{:?}", case.kind);
        assert_eq!(requests(&device)[0].1, at(case.get), "{:?}", case.kind);
    }
}

#[tokio::test]
async fn flattening_a_prior_body_gives_the_write_shape_for_every_kind() {
    for case in cases() {
        let mut prior = case.prior.clone();
        // The password is dropped when the body is read; flattening must also
        // never emit it.
        prior["uuid"] = json!(UUID);
        assert_eq!(
            flatten_for_write(case.kind, &prior),
            case.flat,
            "{:?}",
            case.kind
        );
    }
}

#[tokio::test]
async fn rollback_of_each_kind_replays_the_pre_image_on_the_same_paths() {
    for case in cases() {
        // A delete rolls back through a read that finds nothing, then an add.
        let (get, set, del) = (at(case.get), at(case.set), at(case.del));
        let del_created = format!("{}/{CREATED}", case.del);
        let device = mock(vec![
            (
                del_created.as_str(),
                Reply::Json(json!({"result": "deleted"})),
            ),
            (get.as_str(), Reply::Json(json!([]))),
            (
                case.add,
                Reply::Json(json!({"result": "saved", "uuid": CREATED})),
            ),
            (set.as_str(), Reply::Json(json!({"result": "saved"}))),
            (del.as_str(), Reply::Json(json!({"result": "deleted"}))),
        ])
        .await;
        let mut prior = case.prior.clone();
        prior["uuid"] = json!(UUID);
        let client = &device.client;

        let created = StagedMutation::create(case.kind, case.create.clone());
        client
            .rollback_mutation(&created, None, Some(CREATED))
            .await
            .unwrap();
        let updated = StagedMutation::update(case.kind, UUID, json!({}));
        client
            .rollback_mutation(&updated, Some(&prior), None)
            .await
            .unwrap();
        let deleted = StagedMutation::delete(case.kind, UUID);
        client
            .rollback_mutation(&deleted, Some(&prior), None)
            .await
            .unwrap();

        let seen: Vec<(String, Value)> = requests(&device)
            .into_iter()
            // The read is a GET, with no body.
            .map(|(_, path, body)| (path, serde_json::from_str(&body).unwrap_or(Value::Null)))
            .collect();
        let expected = vec![
            (format!("{}/{CREATED}", case.del), json!({})),
            (at(case.set), json!({ case.envelope: case.flat })),
            (at(case.get), Value::Null),
            (case.add.to_owned(), json!({ case.envelope: case.flat })),
        ];
        assert_eq!(seen, expected, "{:?}", case.kind);
    }
}

#[tokio::test]
async fn a_controller_exception_on_set_or_delete_stays_an_error() {
    let (set, del) = (
        at(case(ResourceKind::Vlan).set),
        at(case(ResourceKind::Vlan).del),
    );
    let device = mock(vec![
        (set.as_str(), Reply::Status(500)),
        (del.as_str(), Reply::Status(500)),
    ])
    .await;
    let set_error = device
        .client
        .set_item(ResourceKind::Vlan, UUID, &json!({"descr": "x"}))
        .await
        .unwrap_err();
    let delete_error = device
        .client
        .delete_item(ResourceKind::Vlan, UUID)
        .await
        .unwrap_err();
    for error in [set_error, delete_error] {
        assert!(
            matches!(
                error,
                rustopnsmcp_core::error::OpnsenseError::Upstream { status: 500, .. }
            ),
            "{error}"
        );
    }
}

#[tokio::test]
async fn a_field_outside_the_kind_is_refused() {
    for case in cases() {
        let mut create = case.create.clone();
        create["bogus"] = json!("x");
        let staged = [StagedMutation::create(case.kind, create)];
        let error = check_writable_fields(&staged, &FeedOrigins::default()).unwrap_err();
        assert!(
            error.to_string().contains("bogus"),
            "{:?}: {error}",
            case.kind
        );
    }
}

#[tokio::test]
async fn never_writable_fields_are_refused() {
    for (kind, field) in [
        (ResourceKind::Vip, "password"),
        (ResourceKind::Vip, "subnet"),
        (ResourceKind::PortForward, "audit"),
        (ResourceKind::PortForward, "created"),
        (ResourceKind::PortForward, "associated-rule-id"),
        (ResourceKind::PortForward, "sort_order"),
        (ResourceKind::PortForward, "prio_group"),
        (ResourceKind::PortForward, "pass"),
        (ResourceKind::OutboundNat, "sort_order"),
        (ResourceKind::Route, "uuid"),
    ] {
        let create = json!({ field: "x" });
        let staged = [StagedMutation::update(kind, UUID, create)];
        assert!(
            check_writable_fields(&staged, &FeedOrigins::default()).is_err(),
            "{kind:?} {field}"
        );
    }
}

#[tokio::test]
async fn a_port_forward_refuses_every_nested_key_but_network_port_and_not() {
    let staged = |nested: Value| {
        [StagedMutation::update(
            ResourceKind::PortForward,
            UUID,
            nested,
        )]
    };
    let accepted = staged(json!({"source": {"network": "any", "port": "80", "not": "1"}}));
    assert!(check_writable_fields(&accepted, &FeedOrigins::default()).is_ok());
    for refused in [
        json!({"source": {"address": "192.0.2.1"}}),
        json!({"destination": {"network": "any", "extra": "x"}}),
        json!({"destination": "wan_address"}),
    ] {
        assert!(
            check_writable_fields(&staged(refused.clone()), &FeedOrigins::default()).is_err(),
            "{refused}"
        );
    }
}

#[tokio::test]
async fn a_create_missing_a_required_field_is_refused() {
    for case in cases() {
        let required = case.kind.spec().required;
        let Some(first) = required.first() else {
            continue;
        };
        let mut create = case.create.clone();
        create.as_object_mut().unwrap().remove(*first);
        let staged = [StagedMutation::create(case.kind, create)];
        assert!(
            check_writable_fields(&staged, &FeedOrigins::default()).is_err(),
            "{:?}",
            case.kind
        );
    }
}

fn empty_listing(path: &str) -> (&str, Reply) {
    (path, envelope(json!([])))
}

/// Mock every kind's search; `changed` answers one row instead of none.
async fn fingerprint_device(changed: Option<(ResourceKind, Value)>) -> common::Mock {
    let routes = ResourceKind::ALL
        .iter()
        .map(|kind| match &changed {
            Some((changed_kind, row)) if changed_kind == kind => {
                (kind.spec().search, envelope(json!([row])))
            }
            _ => empty_listing(kind.spec().search),
        })
        .collect();
    mock(routes).await
}

#[tokio::test]
async fn the_fingerprint_changes_with_any_single_collection_and_only_then() {
    let baseline = config_fingerprint(&fingerprint_device(None).await.client)
        .await
        .unwrap();
    assert_eq!(
        baseline,
        config_fingerprint(&fingerprint_device(None).await.client)
            .await
            .unwrap(),
        "nothing changed"
    );
    for kind in ResourceKind::ALL {
        let row = json!({"uuid": UUID, "descr": "new"});
        let changed = fingerprint_device(Some((kind, row))).await;
        let fingerprint = config_fingerprint(&changed.client).await.unwrap();
        assert_ne!(baseline, fingerprint, "{kind:?}");
    }
}

/// The fingerprint is a plain hash callers see. If it covered a password,
/// guesses could be tested against it offline.
#[tokio::test]
async fn the_fingerprint_does_not_cover_passwords() {
    for kind in [ResourceKind::Vip, ResourceKind::Alias] {
        let mut fingerprints = std::collections::BTreeSet::new();
        for password in [PASSWORD_MARKER, "another"] {
            let row = json!({"uuid": UUID, "name": "a", "password": password});
            let device = fingerprint_device(Some((kind, row))).await;
            fingerprints.insert(config_fingerprint(&device.client).await.unwrap());
        }
        assert_eq!(fingerprints.len(), 1, "{kind:?}");
    }
}

#[tokio::test]
async fn the_fingerprint_refuses_a_partial_or_unsized_listing_of_a_new_kind() {
    let search = ResourceKind::Vlan.spec().search;
    for reply in [
        Reply::Json(json!({"rows": [], "total": 3})),
        Reply::Json(json!({"rows": []})),
    ] {
        let routes = ResourceKind::ALL
            .iter()
            .map(|kind| match kind.spec().search {
                path if path == search => (path, reply_clone(&reply)),
                path => empty_listing(path),
            })
            .collect();
        let error = config_fingerprint(&mock(routes).await.client)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(search), "{error}");
    }
}

fn reply_clone(reply: &Reply) -> Reply {
    match reply {
        Reply::Json(value) => Reply::Json(value.clone()),
        Reply::Text(text) => Reply::Text(text.clone()),
        Reply::Status(status) => Reply::Status(*status),
        Reply::Sequence(bodies) => {
            Reply::Sequence(std::sync::Mutex::new(bodies.lock().unwrap().clone()))
        }
    }
}

/// Stage `body` as an update of `kind` and plan it against `prior`.
async fn plan_update(
    kind: ResourceKind,
    prior: &Value,
    body: Value,
) -> (common::Mock, Vec<StagedMutation>, Preimage) {
    let case = case(kind);
    let device = device(&case, json!([]), prior).await;
    let staged = vec![StagedMutation::update(kind, UUID, body)];
    let (mutations, preimage) = prepare_plan(&device.client, staged).await.unwrap();
    (device, mutations, preimage)
}

/// Apply the first planned mutation and return the body the device received.
async fn sent_body(device: &common::Mock, mutation: &StagedMutation) -> Value {
    device.client.apply_mutation(mutation).await.unwrap();
    let seen = requests(device);
    serde_json::from_str(&seen.last().unwrap().2).unwrap()
}

#[tokio::test]
async fn unsent_fields_of_an_update_arrive_unchanged() {
    for (kind, staged, changed) in [
        (
            ResourceKind::Route,
            json!({"descr": "renamed"}),
            json!({"descr": "renamed"}),
        ),
        (
            ResourceKind::Vlan,
            json!({"descr": "renamed"}),
            json!({"descr": "renamed"}),
        ),
        (
            ResourceKind::Vip,
            json!({"descr": "renamed"}),
            json!({"descr": "renamed"}),
        ),
        (
            ResourceKind::PortForward,
            json!({"destination": {"port": "8443"}}),
            json!({"destination": {"network": "wan_address", "port": "8443", "not": "0"}}),
        ),
    ] {
        let case = case(kind);
        let (device, mutations, _) = plan_update(kind, &case.prior, staged).await;
        let mut expected = case.flat.clone();
        for (key, value) in changed.as_object().unwrap() {
            expected[key] = value.clone();
        }
        let StagedMutation::Update { body, .. } = &mutations[0] else {
            panic!("an update stays an update");
        };
        assert_eq!(body, &expected, "{kind:?}");
        assert_eq!(
            sent_body(&device, &mutations[0]).await,
            json!({ case.envelope: expected }),
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn a_nested_update_drops_the_volatile_address_and_keeps_the_rest() {
    let case = case(ResourceKind::PortForward);
    let (_, mutations, _) = plan_update(
        ResourceKind::PortForward,
        &case.prior,
        json!({"source": {"port": "1024-65535"}}),
    )
    .await;
    let StagedMutation::Update { body, .. } = &mutations[0] else {
        panic!("an update stays an update");
    };
    assert_eq!(
        body["source"],
        json!({"network": "any", "port": "1024-65535", "not": "0"})
    );
    assert!(
        body["source"].get("address").is_none() && body["destination"].get("address").is_none()
    );
}

#[tokio::test]
async fn alias_and_rule_updates_stay_partial() {
    // The pre-image of a rule is read, but its body is not merged in.
    let rule_get = format!("{}/{UUID}", ResourceKind::Rule.spec().get);
    let device = mock(vec![
        (
            rule_get.as_str(),
            Reply::Json(json!({"rule": {"description": "r", "action": chosen(&[("pass", true)])}})),
        ),
        (ResourceKind::Rule.spec().search, envelope(json!([]))),
    ])
    .await;
    let staged = vec![StagedMutation::update(
        ResourceKind::Rule,
        UUID,
        json!({"log": "1"}),
    )];
    let (mutations, _) = prepare_plan(&device.client, staged.clone()).await.unwrap();
    assert_eq!(mutations, staged);
}

#[tokio::test]
async fn a_vip_password_never_reaches_the_pre_image_preview_or_staged_body() {
    let prior = vip_prior("ipalias");
    let (device, mutations, preimage) =
        plan_update(ResourceKind::Vip, &prior, json!({"descr": "renamed"})).await;
    let sent = sent_body(&device, &mutations[0]).await;
    let everything = [
        serde_json::to_string(&preimage).unwrap(),
        serde_json::to_string(&mutations).unwrap(),
        mutations
            .iter()
            .map(StagedMutation::preview)
            .collect::<String>(),
        sent.to_string(),
        requests(&device)
            .iter()
            .map(|request| request.2.clone())
            .collect::<String>(),
    ];
    for text in everything {
        assert!(!text.contains(PASSWORD_MARKER), "{text}");
    }
    let vip = case(ResourceKind::Vip);
    assert!(
        vip.prior.to_string().contains(PASSWORD_MARKER),
        "the device did send it"
    );
}

#[tokio::test]
async fn carp_is_refused_for_create_update_and_delete() {
    let vip = case(ResourceKind::Vip);
    let carp_prior = vip_prior("carp");
    let attempts: Vec<(&str, Value, StagedMutation)> = vec![
        (
            "create",
            vip_prior("ipalias"),
            StagedMutation::create(
                ResourceKind::Vip,
                json!({"interface": "lan", "network": "192.0.2.6/32", "mode": "carp"}),
            ),
        ),
        (
            "update to carp",
            vip_prior("ipalias"),
            StagedMutation::update(ResourceKind::Vip, UUID, json!({"mode": "carp"})),
        ),
        (
            "update of a carp vip",
            carp_prior.clone(),
            StagedMutation::update(ResourceKind::Vip, UUID, json!({"descr": "x"})),
        ),
        (
            "update of a carp vip away from carp",
            carp_prior.clone(),
            StagedMutation::update(ResourceKind::Vip, UUID, json!({"mode": "ipalias"})),
        ),
        (
            "delete",
            carp_prior,
            StagedMutation::delete(ResourceKind::Vip, UUID),
        ),
    ];
    for (name, prior, staged) in attempts {
        let device = device(&vip, json!([]), &prior).await;
        let error = prepare_plan(&device.client, vec![staged])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("CARP"), "{name}: {error}");
    }
    // An ipalias VIP is planned.
    let (_, mutations, _) = plan_update(
        ResourceKind::Vip,
        &vip_prior("ipalias"),
        json!({"descr": "x"}),
    )
    .await;
    assert_eq!(mutations.len(), 1);
}

#[tokio::test]
async fn a_duplicate_label_is_refused_in_the_collection_and_inside_the_change_set() {
    let route = case(ResourceKind::Route);
    let existing = json!([{"uuid": CREATED, "descr": "lab route"}]);
    let device = device(&route, existing, &route.prior).await;
    let error = prepare_plan(
        &device.client,
        vec![StagedMutation::create(
            ResourceKind::Route,
            route.create.clone(),
        )],
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("already exists"), "{error}");

    let device = self::device(&route, json!([]), &route.prior).await;
    let twice = vec![
        StagedMutation::create(ResourceKind::Route, route.create.clone()),
        StagedMutation::create(ResourceKind::Route, route.create.clone()),
    ];
    let error = prepare_plan(&device.client, twice).await.unwrap_err();
    assert!(error.to_string().contains("same label"), "{error}");

    let mut other = route.create.clone();
    other["descr"] = json!("another route");
    let distinct = vec![
        StagedMutation::create(ResourceKind::Route, route.create.clone()),
        StagedMutation::create(ResourceKind::Route, other),
    ];
    assert!(prepare_plan(&device.client, distinct).await.is_ok());
}

#[tokio::test]
async fn the_duplicate_check_reads_the_whole_collection_not_one_page() {
    let route = case(ResourceKind::Route);
    let rows: Vec<Value> = (0..120)
        .map(|index| json!({"uuid": format!("{index:08}-0000-4000-8000-000000000000"), "descr": format!("r{index}")}))
        .collect();
    let device = device(&route, Value::Array(rows), &route.prior).await;
    let mut create = route.create.clone();
    create["descr"] = json!("r119");
    let result = prepare_plan(
        &device.client,
        vec![StagedMutation::create(ResourceKind::Route, create)],
    )
    .await;
    assert!(result.is_err());
    let search = requests(&device)
        .into_iter()
        .find(|request| request.1 == route.search)
        .unwrap();
    assert!(search.2.contains("\"rowCount\":-1"), "{}", search.2);
}

#[tokio::test]
async fn an_unlabelled_create_that_times_out_is_reported_unknown_and_nothing_is_deleted() {
    let route = case(ResourceKind::Route);
    let device = mock(vec![
        (route.add, Reply::Status(504)),
        (route.search, envelope(json!([]))),
    ])
    .await;
    let unlabelled = StagedMutation::create(
        ResourceKind::Route,
        json!({"network": "198.51.100.0/24", "gateway": "GW1"}),
    );
    let outcome = apply_sequentially(
        &device.client,
        &Preimage::from_resources(Vec::new()),
        &[unlabelled],
    )
    .await;
    assert_eq!(outcome.state, State::PartialRollbackFailed);
    assert!(
        outcome
            .rollback_failures
            .iter()
            .any(|failure| failure.contains("unknown")),
        "{:?}",
        outcome.rollback_failures
    );
    assert!(
        requests(&device)
            .iter()
            .all(|request| !request.1.contains("del"))
    );
}

#[tokio::test]
async fn a_same_label_object_that_predates_the_create_is_never_deleted() {
    let route = case(ResourceKind::Route);
    // Both the older row and a row the lost create made carry the label.
    let device = mock(vec![
        (route.add, Reply::Status(504)),
        (
            route.search,
            envelope(json!([
                {"uuid": UUID, "descr": "lab route"},
                {"uuid": CREATED, "descr": "lab route"},
            ])),
        ),
    ])
    .await;
    let create = StagedMutation::create(ResourceKind::Route, route.create.clone());
    let outcome = apply_sequentially(
        &device.client,
        &Preimage::from_resources(Vec::new()),
        &[create],
    )
    .await;
    assert_eq!(outcome.state, State::PartialRollbackFailed);
    assert!(
        requests(&device)
            .iter()
            .all(|request| !request.1.contains("del"))
    );
}

#[tokio::test]
async fn a_labelled_create_is_found_by_its_label_when_exactly_one_row_has_it() {
    let route = case(ResourceKind::Route);
    let create = StagedMutation::create(ResourceKind::Route, route.create.clone());
    let reconcile = |rows: Value| {
        let create = create.clone();
        async move {
            let device = mock(vec![(route.search, envelope(rows))]).await;
            device.client.reconcile_indeterminate(&create).await
        }
    };
    assert_eq!(
        reconcile(json!([{"uuid": CREATED, "descr": "lab route"}]))
            .await
            .unwrap(),
        Reconciled::Applied(Some(CREATED.to_owned()))
    );
    assert_eq!(
        reconcile(json!([{"uuid": CREATED, "descr": "other"}]))
            .await
            .unwrap(),
        Reconciled::NotApplied
    );
}

/// Outside hybrid and manual mode the device leaves manual outbound NAT rules
/// out of its listing, so a change to one could not be checked for drift.
#[tokio::test]
async fn outbound_nat_is_refused_while_the_device_hides_manual_rules() {
    let settings = |mode: &str| {
        let selected = |name: &str| json!({"value": name, "selected": u8::from(name == mode)});
        Reply::Json(json!({"filter": {"general": {"snat_mode": {
            "automatic": selected("automatic"), "hybrid": selected("hybrid"),
            "advanced": selected("advanced"), "disabled": selected("disabled"),
        }}}}))
    };
    let create = || {
        vec![StagedMutation::Create {
            kind: ResourceKind::OutboundNat,
            body: json!({"description": "new"}),
        }]
    };
    for (mode, allowed) in [
        ("automatic", false),
        ("disabled", false),
        ("hybrid", true),
        ("advanced", true),
    ] {
        let device = common::mock(vec![
            (
                rustopnsmcp_core::endpoints::SOURCE_NAT_SETTINGS,
                settings(mode),
            ),
            (ResourceKind::OutboundNat.spec().search, envelope(json!([]))),
        ])
        .await;
        let planned = prepare_plan(&device.client, create()).await;
        assert_eq!(planned.is_ok(), allowed, "{mode}: {planned:?}");
    }
}

#[tokio::test]
async fn a_virtual_ip_listing_never_shows_or_matches_the_carp_password() {
    let vip = json!([{"uuid": "v-1", "descr": "gw", "mode": "carp", "password": "MARKCARP"}]);
    let device = common::mock(vec![(ResourceKind::Vip.spec().search, envelope(vip))]).await;
    let mut args = common::list_args();
    let listed = list_virtual_ips(&device.client, &args).await.unwrap();
    assert_eq!(listed["rows"][0]["descr"], "gw");
    assert!(listed["rows"][0].get("password").is_none());
    args.search_phrase = Some("MARKCARP".to_owned());
    let found = list_virtual_ips(&device.client, &args).await.unwrap();
    assert_eq!(found["total"], 0);
}

/// Updates are completed from one pre-image, so a second action on the same
/// resource would undo the first.
#[tokio::test]
async fn two_actions_on_one_resource_are_refused() {
    let device = common::mock(vec![]).await;
    let update =
        |body: Value| StagedMutation::update(ResourceKind::DhcpHost, CREATED.to_owned(), body);
    let error = prepare_plan(
        &device.client,
        vec![
            update(json!({"host": "a"})),
            update(json!({"ip": "192.0.2.9"})),
        ],
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("more than one action"),
        "{error}"
    );
    assert!(requests(&device).is_empty());
}

/// A lost create answer is resolved by label, so a label an update assigns in
/// the same change set would point at the renamed resource.
#[tokio::test]
async fn a_create_may_not_take_a_label_an_update_assigns() {
    let route = case(ResourceKind::Route);
    let device = device(&route, json!([]), &route.prior).await;
    let mut create = route.create.clone();
    create["descr"] = json!("renamed");
    let error = prepare_plan(
        &device.client,
        vec![
            StagedMutation::update(
                ResourceKind::Route,
                UUID.to_owned(),
                json!({"descr": "renamed"}),
            ),
            StagedMutation::create(ResourceKind::Route, create),
        ],
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("same label"), "{error}");
}
