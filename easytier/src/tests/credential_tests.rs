//! Credential system integration tests
//!
//! These tests verify the credential-based authentication system where:
//! - Admin nodes hold network_secret and can generate credentials
//! - Credential nodes use X25519 keypairs to authenticate without network_secret
//! - Credentials can be revoked and propagate across the network

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use easytier_core::{
    foundation::stats::{LabelSet, LabelType, MetricName},
    peers::credential_manager::{
        CredentialCreateOptions, CredentialInfo, CredentialPubkeyRegisterOptions,
        CredentialPubkeyRenewOptions, CredentialSource, CredentialUpsertOptions,
    },
    process_runtime::CoreProcessRuntime,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(feature = "wireguard")]
use crate::{
    common::config::{VpnPortalClientConfig, VpnPortalConfig},
    tests::three_node::{run_wireguard_client, wireguard_ifname},
    vpn_portal::wireguard::test_wireguard_keys,
};
use crate::{
    common::{
        config::{
            ConfigLoader, ManagedCredentialConfig as TomlManagedCredentialConfig, NetworkIdentity,
            PeerConfig, TomlConfigLoader,
        },
        global_ctx::GlobalCtxEvent,
        netns::NetNS,
    },
    instance::test_instance::TestInstance as Instance,
    proto::{
        acl::{Acl, AclV1, Action, Chain, ChainType, Protocol, Rule},
        api::{
            config::InstanceConfigPatch,
            manage::{ManagedCredentialConfig as ManagedCredentialConfigPb, ManagedCredentialSet},
        },
    },
    tests::three_node::{generate_secure_mode_config, generate_secure_mode_config_with_key},
    tunnel::common::tests::{wait_for_condition, wait_for_condition_named},
};
#[cfg(feature = "wireguard")]
use defguard_wireguard_rs::key::Key;
#[cfg(feature = "wireguard")]
use easytier_core::gateway::vpn_portal::PortalClientState;

use super::{InstanceTestExt as _, drop_insts, network::TestNetwork, ping_test};

use rstest::rstest;

const PUBLIC_SERVER_NETWORK_NAME: &str = "__public_server__";
const PUBLIC_SERVER_SHARED_SECRET: &str = "public-server-shared-secret";
const NEED_P2P_ADMIN_NETWORK_NAME: &str = "need_p2p_credential_test_network";

async fn generate_credential(
    admin: &Instance,
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    ttl: Duration,
) -> (String, String) {
    generate_credential_with_options(
        admin,
        groups,
        allow_relay,
        allowed_proxy_cidrs,
        ttl,
        None,
        true,
    )
    .await
}

async fn generate_credential_with_options(
    admin: &Instance,
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    ttl: Duration,
    credential_id: Option<String>,
    reusable: bool,
) -> (String, String) {
    let generated = admin
        .get_core_instance()
        .generate_credential(CredentialCreateOptions {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id,
            reusable,
        })
        .unwrap();
    (generated.credential_id, generated.secret)
}

fn disable_p2p(config: &TomlConfigLoader) {
    let mut flags = config.get_flags();
    flags.disable_p2p = true;
    config.set_flags(flags);
}

async fn set_prefer_peer_relay(inst: &Instance, prefer_peer_relay: bool) {
    inst.get_config_patcher()
        .apply_patch(InstanceConfigPatch {
            prefer_peer_relay: Some(prefer_peer_relay),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        inst.get_global_ctx().get_flags().prefer_peer_relay,
        prefer_peer_relay
    );
}

fn forwarded_data_packets_for_network(inst: &Instance, network_name: &str) -> u64 {
    let labels = LabelSet::new().with_label_type(LabelType::NetworkName(network_name.to_owned()));
    inst.get_core_instance()
        .metric_snapshots()
        .into_iter()
        .find(|metric| {
            metric.name == MetricName::TrafficPacketsForwarded && metric.labels == labels
        })
        .map_or(0, |metric| metric.value)
}

fn forwarded_data_packets(inst: &Instance) -> u64 {
    forwarded_data_packets_for_network(
        inst,
        &inst.get_global_ctx().get_network_identity().network_name,
    )
}

async fn assert_ping_forwarded_by(
    src_ns: &str,
    dst_ip: &str,
    expected_forwarder: &Instance,
    forbidden_forwarders: &[&Instance],
) {
    wait_ping_reachability(src_ns, dst_ip, true, Duration::from_secs(10)).await;
    let expected_before = forwarded_data_packets(expected_forwarder);
    let forbidden_before: Vec<_> = forbidden_forwarders
        .iter()
        .map(|inst| forwarded_data_packets(inst))
        .collect();
    for _ in 0..3 {
        assert!(ping_test(src_ns, dst_ip, None).await);
    }
    wait_for_condition(
        || async { forwarded_data_packets(expected_forwarder) > expected_before },
        Duration::from_secs(5),
    )
    .await;
    for (forbidden_forwarder, forwarded_before) in forbidden_forwarders.iter().zip(forbidden_before)
    {
        assert_eq!(
            forwarded_data_packets(forbidden_forwarder),
            forwarded_before,
            "data packets unexpectedly traversed a forbidden forwarder"
        );
    }
}

async fn wait_route_next_hop(
    inst: &Instance,
    peer_id: u32,
    next_hop_peer_id: u32,
    timeout: Duration,
    label: &str,
) {
    wait_for_condition(
        || async {
            let routes = inst.get_core_instance().route_snapshots().await;
            let next_hop = routes
                .iter()
                .find(|route| route.peer_id == peer_id)
                .map(|route| route.next_hop_peer_id);
            println!(
                "{label}: next_hop={next_hop:?}, target={peer_id}, expected={next_hop_peer_id}"
            );
            next_hop == Some(next_hop_peer_id)
        },
        timeout,
    )
    .await;
}

async fn disconnect_connector(inst: &Instance, url: &url::Url, peer_id: u32) {
    assert!(inst.get_core_instance().remove_connector(url));
    let conn_ids = inst
        .get_core_instance()
        .peer_snapshots()
        .await
        .into_iter()
        .find(|peer| peer.peer_id == peer_id)
        .map(|peer| peer.directly_connected_conns)
        .unwrap_or_default();
    assert!(
        !conn_ids.is_empty(),
        "direct peer has no connection to close"
    );
    for conn_id in conn_ids {
        let _ = inst
            .get_core_instance()
            .close_peer_conn(peer_id, &conn_id)
            .await;
    }
    wait_for_condition(
        || async {
            !inst
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&peer_id)
        },
        Duration::from_secs(10),
    )
    .await;
}

/// Prepare network namespaces for credential tests
/// Topology:
///   br_a (10.1.1.0/24): ns_adm (10.1.1.1), ns_c1 (10.1.1.2), ns_c2 (10.1.1.3), ns_c3 (10.1.1.4), ns_c4 (10.1.1.5)
///   br_b (10.1.2.0/24): ns_adm2 (10.1.2.1) - for multi-admin tests
/// Note: Using short names (max 15 chars for veth interfaces)
fn prepare_credential_network() -> TestNetwork {
    let mut network = TestNetwork::new();
    // Create bridge br_a for admin and credentials
    network.create_bridge("br_a");

    // Create namespaces and add to bridge
    network.create_namespace("ns_adm", "10.1.1.1/24", "fd11::1/64");
    network.add_to_bridge("br_a", "ns_adm");

    network.create_namespace("ns_c1", "10.1.1.2/24", "fd11::2/64");
    network.add_to_bridge("br_a", "ns_c1");

    network.create_namespace("ns_c2", "10.1.1.3/24", "fd11::3/64");
    network.add_to_bridge("br_a", "ns_c2");

    // Create ns_c3 for relay tests (needs 4 nodes)
    network.create_namespace("ns_c3", "10.1.1.4/24", "fd11::4/64");
    network.add_to_bridge("br_a", "ns_c3");

    // Create ns_c4 for multi-admin credential tests (needs 5 nodes)
    network.create_namespace("ns_c4", "10.1.1.5/24", "fd11::5/64");
    network.add_to_bridge("br_a", "ns_c4");

    // Create bridge br_b for second admin (multi-admin tests)
    network.create_bridge("br_b");

    network.create_namespace("ns_adm2", "10.1.2.1/24", "fd12::1/64");
    network.add_to_bridge("br_b", "ns_adm2");
    network
}

fn credential_private_key_from_secret(credential_secret: &str) -> x25519_dalek::StaticSecret {
    let privkey_bytes: [u8; 32] = base64::prelude::BASE64_STANDARD
        .decode(credential_secret)
        .unwrap()
        .try_into()
        .unwrap();

    x25519_dalek::StaticSecret::from(privkey_bytes)
}

fn build_credential_config(
    network_name: String,
    private_key: &x25519_dalek::StaticSecret,
    inst_name: &str,
    ns: Option<&str>,
    ipv4: &str,
    ipv6: &str,
) -> TomlConfigLoader {
    let config = TomlConfigLoader::default();
    config.set_inst_name(inst_name.to_owned());
    config.set_netns(ns.map(|s| s.to_owned()));
    config.set_ipv4(Some(ipv4.parse().unwrap()));
    config.set_ipv6(Some(ipv6.parse().unwrap()));
    config.set_listeners(vec![]);
    config.set_network_identity(NetworkIdentity::new_credential(network_name));
    config.set_secure_mode(Some(generate_secure_mode_config_with_key(private_key)));

    config
}

/// Helper: Create credential node config with generated credential
async fn create_credential_config(
    admin_inst: &Instance,
    inst_name: &str,
    ns: Option<&str>,
    ipv4: &str,
    ipv6: &str,
) -> TomlConfigLoader {
    let (_cred_id, cred_secret) =
        generate_credential(admin_inst, vec![], false, vec![], Duration::from_secs(3600)).await;

    build_credential_config(
        admin_inst
            .get_global_ctx()
            .get_network_identity()
            .network_name
            .clone(),
        &credential_private_key_from_secret(&cred_secret),
        inst_name,
        ns,
        ipv4,
        ipv6,
    )
}

fn create_credential_config_from_secret(
    network_name: String,
    credential_secret: &str,
    inst_name: &str,
    ns: Option<&str>,
    ipv4: &str,
    ipv6: &str,
) -> TomlConfigLoader {
    build_credential_config(
        network_name,
        &credential_private_key_from_secret(credential_secret),
        inst_name,
        ns,
        ipv4,
        ipv6,
    )
}

/// Helper: Create credential node config with a random, unknown key
fn create_unknown_credential_config(
    network_name: String,
    inst_name: &str,
    ns: Option<&str>,
    ipv4: &str,
    ipv6: &str,
) -> TomlConfigLoader {
    let random_private = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    build_credential_config(network_name, &random_private, inst_name, ns, ipv4, ipv6)
}

/// Helper: Create admin node config
fn create_admin_config(
    inst_name: &str,
    ns: Option<&str>,
    ipv4: &str,
    ipv6: &str,
) -> TomlConfigLoader {
    let config = TomlConfigLoader::default();
    config.set_inst_name(inst_name.to_owned());
    config.set_netns(ns.map(|s| s.to_owned()));
    config.set_ipv4(Some(ipv4.parse().unwrap()));
    config.set_ipv6(Some(ipv6.parse().unwrap()));
    config.set_listeners(vec![
        "tcp://0.0.0.0:11010".parse().unwrap(),
        "udp://0.0.0.0:11010".parse().unwrap(),
    ]);
    config.set_network_identity(NetworkIdentity::new(
        "test_network".to_string(),
        "test_secret".to_string(),
    ));
    config.set_secure_mode(Some(generate_secure_mode_config()));

    config
}

fn create_shared_config(
    inst_name: &str,
    ns: Option<&str>,
    ipv4: &str,
    ipv6: &str,
) -> TomlConfigLoader {
    let config = TomlConfigLoader::default();
    config.set_inst_name(inst_name.to_owned());
    config.set_netns(ns.map(|s| s.to_owned()));
    config.set_ipv4(Some(ipv4.parse().unwrap()));
    config.set_ipv6(Some(ipv6.parse().unwrap()));
    config.set_listeners(vec![
        "tcp://0.0.0.0:11010".parse().unwrap(),
        "udp://0.0.0.0:11010".parse().unwrap(),
    ]);
    config.set_network_identity(NetworkIdentity::new(
        "shared_network".to_string(),
        "".to_string(),
    ));
    config.set_secure_mode(Some(generate_secure_mode_config()));
    config
}

fn create_public_server_config(network: &TestNetwork) -> TomlConfigLoader {
    let config = TomlConfigLoader::default();
    config.set_inst_name(PUBLIC_SERVER_NETWORK_NAME.to_string());
    config.set_hostname(Some("public-server".to_string()));
    config.set_netns(Some(network.namespace("ns_adm").to_string()));
    config.set_listeners(vec!["udp://0.0.0.0:11010".parse().unwrap()]);
    config.set_network_identity(NetworkIdentity::new(
        PUBLIC_SERVER_NETWORK_NAME.to_string(),
        PUBLIC_SERVER_SHARED_SECRET.to_string(),
    ));
    config.set_secure_mode(Some(generate_secure_mode_config()));

    let mut flags = config.get_flags();
    flags.no_tun = true;
    flags.private_mode = true;
    flags.relay_all_peer_rpc = true;
    flags.relay_network_whitelist = "".to_string();
    config.set_flags(flags);

    config
}

fn create_need_p2p_admin_config(network: &TestNetwork, listener_scheme: &str) -> TomlConfigLoader {
    let config = TomlConfigLoader::default();
    config.set_inst_name(NEED_P2P_ADMIN_NETWORK_NAME.to_string());
    config.set_hostname(Some("need-p2p-admin".to_string()));
    config.set_netns(Some(network.namespace("ns_c3").to_string()));
    config.set_listeners(vec![
        format!("{listener_scheme}://0.0.0.0:0").parse().unwrap(),
    ]);
    config.set_network_identity(NetworkIdentity::new(
        NEED_P2P_ADMIN_NETWORK_NAME.to_string(),
        PUBLIC_SERVER_SHARED_SECRET.to_string(),
    ));
    config.set_secure_mode(Some(generate_secure_mode_config()));

    let mut flags = config.get_flags();
    flags.no_tun = true;
    flags.relay_all_peer_rpc = true;
    flags.need_p2p = true;
    flags.disable_udp_hole_punching = true;
    flags.disable_tcp_hole_punching = true;
    flags.disable_sym_hole_punching = true;
    config.set_flags(flags);

    config
}

#[allow(clippy::too_many_arguments)]
fn create_public_server_credential_config(
    credential_secret: &str,
    inst_name: &str,
    hostname: &str,
    ns: &str,
    ipv4: &str,
    ipv6: &str,
    tcp_listener_port: u16,
    udp_listener_port: u16,
    proxy_cidrs: &[&str],
) -> TomlConfigLoader {
    let config = create_credential_config_from_secret(
        NEED_P2P_ADMIN_NETWORK_NAME.to_string(),
        credential_secret,
        inst_name,
        Some(ns),
        ipv4,
        ipv6,
    );
    config.set_hostname(Some(hostname.to_string()));
    config.set_listeners(vec![
        format!("tcp://0.0.0.0:{tcp_listener_port}")
            .parse()
            .unwrap(),
        format!("udp://0.0.0.0:{udp_listener_port}")
            .parse()
            .unwrap(),
    ]);
    for cidr in proxy_cidrs {
        config
            .add_proxy_cidr((*cidr).parse().unwrap(), None)
            .unwrap();
    }

    let mut flags = config.get_flags();
    flags.disable_p2p = true;
    config.set_flags(flags);

    config
}

async fn wait_direct_peer(inst: &Instance, peer_id: u32, timeout: Duration, label: &str) {
    wait_for_condition(
        || async {
            let peers = inst.get_core_instance().connected_peers().await;
            let connected = peers.contains(&peer_id);
            println!("{label}: direct peers={:?}, target={}", peers, peer_id);
            connected
        },
        timeout,
    )
    .await;
}

async fn wait_running_listener(inst: &Instance, scheme: &str, timeout: Duration, label: &str) {
    wait_for_condition(
        || async {
            let listeners = inst.get_core_instance().running_listeners();
            let matched = listeners.iter().any(|listener| {
                listener.scheme() == scheme && listener.port().is_some_and(|p| p != 0)
            });
            println!("{label}: running listeners={:?}", listeners);
            matched
        },
        timeout,
    )
    .await;
}

async fn wait_route_cost(inst: &Instance, peer_id: u32, cost: i32, timeout: Duration, label: &str) {
    wait_for_condition(
        || async {
            let routes = inst.get_core_instance().route_snapshots().await;
            let matched = routes
                .iter()
                .any(|route| route.peer_id == peer_id && route.cost == cost);
            println!(
                "{label}: routes={:?}, target={}, cost={}",
                routes
                    .iter()
                    .map(|route| (route.peer_id, route.cost))
                    .collect::<Vec<_>>(),
                peer_id,
                cost
            );
            matched
        },
        timeout,
    )
    .await;
}

async fn wait_foreign_network_count(inst: &Instance, expected: usize, timeout: Duration) {
    wait_for_condition(
        || async {
            let foreign_networks = inst
                .get_core_instance()
                .foreign_network_snapshots(false)
                .await;
            println!("foreign networks: {:?}", foreign_networks);
            foreign_networks.len() == expected
        },
        timeout,
    )
    .await;
}

/// Regression coverage for a public-server-mediated credential topology:
/// Public server <- admin peer (need_p2p) <- two credential peers.
///
/// Credential peers set `disable_p2p=true`, while the admin peer advertises `need_p2p=true`.
/// The credential peers should still proactively build direct peers with the admin peer through
/// peer RPC forwarded by the public server, even when the admin listener binds an ephemeral port.
#[rstest]
#[case("quic")]
#[case("wss")]
#[case("tcp")]
#[case("udp")]
#[tokio::test]
async fn credential_peers_p2p_to_need_p2p_admin_through_public_server(
    #[case] admin_listener_scheme: &str,
) {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let mut public_server_inst = Instance::new_with_process_runtime(
        create_public_server_config(&network),
        process_runtime.clone(),
    );
    public_server_inst.run().await.unwrap();

    let mut admin_inst = Instance::new_with_process_runtime(
        create_need_p2p_admin_config(&network, admin_listener_scheme),
        process_runtime.clone(),
    );
    admin_inst.run().await.unwrap();
    wait_running_listener(
        &admin_inst,
        admin_listener_scheme,
        Duration::from_secs(10),
        "admin ephemeral listener",
    )
    .await;
    admin_inst.add_connector_url("udp://10.1.1.1:11010".parse().unwrap());

    wait_foreign_network_count(&public_server_inst, 1, Duration::from_secs(10)).await;

    let (_credential_a_id, credential_a_secret) = generate_credential_with_options(
        &admin_inst,
        vec![],
        false,
        vec!["10.1.0.0/24".to_string()],
        Duration::from_secs(3600),
        Some("credential-peer-a".to_string()),
        false,
    )
    .await;
    let (_credential_b_id, credential_b_secret) = generate_credential_with_options(
        &admin_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
        Some("credential-peer-b".to_string()),
        false,
    )
    .await;
    admin_inst
        .get_global_ctx()
        .issue_event(GlobalCtxEvent::CredentialChanged);

    wait_foreign_network_count(&public_server_inst, 1, Duration::from_secs(10)).await;

    let mut credential_a_inst = Instance::new_with_process_runtime(
        create_public_server_credential_config(
            &credential_a_secret,
            "credential-peer-a",
            "credential-a",
            network.namespace("ns_c1"),
            "10.154.0.1",
            "fd00::1/64",
            11030,
            11031,
            &["10.1.0.0/24"],
        ),
        process_runtime.clone(),
    );
    let mut credential_b_inst = Instance::new_with_process_runtime(
        create_public_server_credential_config(
            &credential_b_secret,
            "credential-peer-b",
            "credential-b",
            network.namespace("ns_c2"),
            "10.154.0.2",
            "fd00::2/64",
            11040,
            11041,
            &[],
        ),
        process_runtime.clone(),
    );
    credential_a_inst.run().await.unwrap();
    credential_b_inst.run().await.unwrap();

    credential_a_inst.add_connector_url("udp://10.1.1.1:11010".parse().unwrap());
    credential_b_inst.add_connector_url("udp://10.1.1.1:11010".parse().unwrap());

    let admin_peer_id = admin_inst.peer_id();
    let credential_a_peer_id = credential_a_inst.peer_id();
    let credential_b_peer_id = credential_b_inst.peer_id();
    println!(
        "admin={}, credential_a={}, credential_b={}, admin_listener_scheme={}",
        admin_peer_id, credential_a_peer_id, credential_b_peer_id, admin_listener_scheme
    );

    wait_direct_peer(
        &credential_a_inst,
        admin_peer_id,
        Duration::from_secs(30),
        "credential_a -> admin",
    )
    .await;
    wait_direct_peer(
        &credential_b_inst,
        admin_peer_id,
        Duration::from_secs(30),
        "credential_b -> admin",
    )
    .await;
    wait_direct_peer(
        &admin_inst,
        credential_a_peer_id,
        Duration::from_secs(10),
        "admin -> credential_a",
    )
    .await;
    wait_direct_peer(
        &admin_inst,
        credential_b_peer_id,
        Duration::from_secs(10),
        "admin -> credential_b",
    )
    .await;
    wait_route_cost(
        &credential_a_inst,
        admin_peer_id,
        1,
        Duration::from_secs(10),
        "credential_a route to admin",
    )
    .await;
    wait_route_cost(
        &credential_b_inst,
        admin_peer_id,
        1,
        Duration::from_secs(10),
        "credential_b route to admin",
    )
    .await;

    drop_insts(vec![
        public_server_inst,
        admin_inst,
        credential_a_inst,
        credential_b_inst,
    ])
    .await;
}

#[cfg(feature = "wireguard")]
#[tokio::test]
async fn credential_peer_reconnects_to_admin_with_portal_client_online() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let public_server_config = create_public_server_config(&network);
    let mut public_server_flags = public_server_config.get_flags();
    public_server_flags.disable_relay_data = true;
    public_server_config.set_flags(public_server_flags);
    let mut public_server_inst =
        Instance::new_with_process_runtime(public_server_config, process_runtime.clone());
    public_server_inst.run().await.unwrap();

    let admin_config = create_need_p2p_admin_config(&network, "udp");
    admin_config.set_vpn_portal_config(VpnPortalConfig {
        enabled: None,
        wireguard_listen: "0.0.0.0:22121".parse().unwrap(),
        wireguard_private_key: Some(BASE64_STANDARD.encode([42u8; 32])),
        clients: vec![VpnPortalClientConfig {
            name: "portal-client".to_owned(),
            virtual_ip: "10.154.0.10/24".parse().unwrap(),
            groups: Vec::new(),
        }],
    });
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();
    admin_inst.add_connector_url("udp://10.1.1.1:11010".parse().unwrap());
    wait_foreign_network_count(&public_server_inst, 1, Duration::from_secs(10)).await;

    let (_credential_id, credential_secret) = generate_credential_with_options(
        &admin_inst,
        Vec::new(),
        false,
        Vec::new(),
        Duration::from_secs(3600),
        Some("portal-p2p-credential".to_owned()),
        false,
    )
    .await;
    admin_inst
        .get_global_ctx()
        .issue_event(GlobalCtxEvent::CredentialChanged);

    let credential_config = create_public_server_credential_config(
        &credential_secret,
        "portal-credential-peer",
        "portal-credential-peer",
        network.namespace("ns_c1"),
        "10.154.0.1",
        "fd00::1/64",
        11030,
        11031,
        &[],
    );
    let mut credential_inst =
        Instance::new_with_process_runtime(credential_config, process_runtime);
    credential_inst.run().await.unwrap();
    credential_inst.add_connector_url("udp://10.1.1.1:11010".parse().unwrap());

    let admin_peer_id = admin_inst.peer_id();
    let credential_peer_id = credential_inst.peer_id();
    wait_direct_peer(
        &credential_inst,
        admin_peer_id,
        Duration::from_secs(30),
        "credential -> admin before portal client",
    )
    .await;
    wait_direct_peer(
        &admin_inst,
        credential_peer_id,
        Duration::from_secs(10),
        "admin -> credential before portal client",
    )
    .await;
    wait_route_cost(
        &credential_inst,
        admin_peer_id,
        1,
        Duration::from_secs(10),
        "credential route to admin before portal client",
    )
    .await;

    let portal_config = admin_inst
        .get_global_ctx()
        .config
        .get_vpn_portal_config()
        .unwrap();
    let (server_public, client_private) =
        test_wireguard_keys(&portal_config, "portal-client").unwrap();
    {
        let net_ns = crate::common::netns::NetNS::new(Some(network.namespace("ns_c4").to_owned()));
        let _guard = net_ns.guard();
        run_wireguard_client(
            &wireguard_ifname("wg0"),
            "10.1.1.4:22121".parse().unwrap(),
            Key::try_from(server_public.as_slice()).unwrap(),
            Key::try_from(client_private.as_slice()).unwrap(),
            vec!["10.154.0.0/24".to_owned()],
            "10.154.0.10".to_owned(),
        )
        .unwrap();
    }

    let public_server_forwarded_before =
        forwarded_data_packets_for_network(&public_server_inst, NEED_P2P_ADMIN_NETWORK_NAME);
    wait_for_condition(
        || async {
            ping_test(network.namespace("ns_c4"), "10.154.0.1", None).await;
            admin_inst
                .get_core_instance()
                .vpn_portal_info()
                .await
                .clients
                .iter()
                .any(|client| client.state == PortalClientState::Online)
        },
        Duration::from_secs(10),
    )
    .await;

    let old_conn_ids = credential_inst
        .get_core_instance()
        .peer_snapshots()
        .await
        .into_iter()
        .find(|peer| peer.peer_id == admin_peer_id)
        .map(|peer| peer.directly_connected_conns)
        .unwrap_or_default();
    assert!(
        !old_conn_ids.is_empty(),
        "credential peer must have a direct admin connection to replace"
    );
    for conn_id in &old_conn_ids {
        credential_inst
            .get_core_instance()
            .close_peer_conn(admin_peer_id, conn_id)
            .await
            .unwrap();
    }

    wait_for_condition(
        || async {
            let has_new_connection = credential_inst
                .get_core_instance()
                .peer_snapshots()
                .await
                .into_iter()
                .find(|peer| peer.peer_id == admin_peer_id)
                .is_some_and(|peer| {
                    peer.directly_connected_conns
                        .iter()
                        .any(|conn_id| !old_conn_ids.contains(conn_id))
                });
            let has_direct_route = credential_inst
                .get_core_instance()
                .route_snapshots()
                .await
                .iter()
                .any(|route| {
                    route.peer_id == admin_peer_id
                        && route.next_hop_peer_id == admin_peer_id
                        && route.cost == 1
                });
            has_new_connection && has_direct_route
        },
        Duration::from_secs(30),
    )
    .await;

    wait_ping_reachability(
        network.namespace("ns_c1"),
        "10.154.0.10",
        true,
        Duration::from_secs(10),
    )
    .await;
    for _ in 0..3 {
        assert!(ping_test(network.namespace("ns_c1"), "10.154.0.10", None).await);
    }
    assert_eq!(
        forwarded_data_packets_for_network(&public_server_inst, NEED_P2P_ADMIN_NETWORK_NAME),
        public_server_forwarded_before,
        "public server forwarded data despite disable_relay_data"
    );

    drop_insts(vec![public_server_inst, admin_inst, credential_inst]).await;
}

async fn create_generated_credential_config(
    admin_inst: &Instance,
    inst_name: &str,
    ns: Option<&str>,
    ipv4: &str,
    ipv6: &str,
) -> (TomlConfigLoader, String) {
    let (cred_id, cred_secret) =
        generate_credential(admin_inst, vec![], false, vec![], Duration::from_secs(3600)).await;
    let config = build_credential_config(
        admin_inst
            .get_global_ctx()
            .get_network_identity()
            .network_name
            .clone(),
        &credential_private_key_from_secret(&cred_secret),
        inst_name,
        ns,
        ipv4,
        ipv6,
    );

    (config, cred_id)
}

async fn wait_ping_reachability(src_ns: &str, dst_ip: &str, reachable: bool, timeout: Duration) {
    wait_for_condition(
        || async {
            let ping_result = ping_test(src_ns, dst_ip, None).await;
            if reachable { ping_result } else { !ping_result }
        },
        timeout,
    )
    .await;
}

async fn wait_route_presence_on_admins(
    admin_a_inst: &Instance,
    admin_c_inst: &Instance,
    peer_id: u32,
    should_exist: bool,
    timeout: Duration,
) {
    wait_for_condition(
        || async {
            let admin_a_routes = admin_a_inst.get_core_instance().route_snapshots().await;
            let admin_c_routes = admin_c_inst.get_core_instance().route_snapshots().await;
            let admin_a_has = admin_a_routes.iter().any(|r| r.peer_id == peer_id);
            let admin_c_has = admin_c_routes.iter().any(|r| r.peer_id == peer_id);
            if should_exist {
                admin_a_has || admin_c_has
            } else {
                !admin_a_has && !admin_c_has
            }
        },
        timeout,
    )
    .await;
}

async fn assert_shared_visibility_stable(
    network: &TestNetwork,
    admin_a_inst: &Instance,
    admin_c_inst: &Instance,
    peer_id: u32,
    peer_ip: &str,
    should_exist: bool,
    label: &str,
) {
    for _ in 0..5 {
        let admin_a_routes = admin_a_inst.get_core_instance().route_snapshots().await;
        let admin_c_routes = admin_c_inst.get_core_instance().route_snapshots().await;
        let admin_a_has = admin_a_routes.iter().any(|r| r.peer_id == peer_id);
        let admin_c_has = admin_c_routes.iter().any(|r| r.peer_id == peer_id);
        if should_exist {
            assert!(
                admin_a_has || admin_c_has,
                "{} should exist via shared path but routes are admin_a={:?} admin_c={:?}",
                label,
                admin_a_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>(),
                admin_c_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>()
            );
        } else {
            assert!(
                !admin_a_has && !admin_c_has,
                "{} should be absent via shared path but routes are admin_a={:?} admin_c={:?}",
                label,
                admin_a_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>(),
                admin_c_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>()
            );
        }

        let (ping_from_admin_a, ping_from_admin_c) = tokio::join!(
            ping_test(network.namespace("ns_adm"), peer_ip, None),
            ping_test(network.namespace("ns_c3"), peer_ip, None),
        );
        if should_exist {
            assert!(ping_from_admin_a, "admin_a should reach {}", label);
            assert!(ping_from_admin_c, "admin_c should reach {}", label);
        } else {
            assert!(!ping_from_admin_a, "admin_a should not reach {}", label);
            assert!(!ping_from_admin_c, "admin_c should not reach {}", label);
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn wait_credential_routes_on_admins(
    admin_a_inst: &Instance,
    admin_c_inst: &Instance,
    present_peer_id: u32,
    absent_peer_id: u32,
) {
    wait_for_condition(
        || async {
            let admin_a_routes = admin_a_inst.get_core_instance().route_snapshots().await;
            let admin_c_routes = admin_c_inst.get_core_instance().route_snapshots().await;
            [&admin_a_routes, &admin_c_routes].iter().all(|routes| {
                routes.iter().any(|r| r.peer_id == present_peer_id)
                    && !routes.iter().any(|r| r.peer_id == absent_peer_id)
            })
        },
        Duration::from_secs(10),
    )
    .await;
}

/// Test 1: Basic credential node connectivity with and without an admin key pin
/// Topology: Admin ← Credential
/// Verifies that a credential node can connect to an admin node and appears in routes
#[rstest]
#[case(false)]
#[case(true)]
#[tokio::test]
async fn credential_basic_connectivity(#[case] pin_admin: bool) {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    // Create admin node
    let admin_config = create_admin_config(
        "admin",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let admin_public_key = admin_config
        .get_secure_mode()
        .and_then(|config| config.local_public_key)
        .unwrap();
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();

    // Create credential node
    let cred_config = create_credential_config(
        &admin_inst,
        "cred",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    )
    .await;
    if pin_admin {
        cred_config.set_peers(vec![PeerConfig {
            uri: "tcp://10.1.1.1:11010".parse().unwrap(),
            peer_public_key: Some(admin_public_key),
        }]);
    }
    let mut cred_inst = Instance::new_with_process_runtime(cred_config, process_runtime.clone());
    cred_inst.run().await.unwrap();

    // Credential connects to admin
    if !pin_admin {
        cred_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    }

    let cred_peer_id = cred_inst.peer_id();
    let admin_peer_id = admin_inst.peer_id();
    println!(
        "Admin peer_id: {}, Credential peer_id: {}",
        admin_peer_id, cred_peer_id
    );

    // Wait a bit for connection attempt
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Check peers and connections
    let admin_peers = admin_inst.get_core_instance().connected_peers().await;
    let cred_peers = cred_inst.get_core_instance().connected_peers().await;
    println!("Admin peers: {:?}", admin_peers);
    println!("Credential peers: {:?}", cred_peers);

    // Wait for credential to appear in admin's route table
    wait_for_condition(
        || async {
            let routes = admin_inst.get_core_instance().route_snapshots().await;
            let cred_routes = cred_inst.get_core_instance().route_snapshots().await;
            let admin_peers = admin_inst.get_core_instance().connected_peers().await;
            let cred_peers = cred_inst.get_core_instance().connected_peers().await;
            println!(
                "Admin peers: {:?}, routes: {:?}",
                admin_peers,
                routes
                    .iter()
                    .map(|r| (r.peer_id, r.ipv4_addr))
                    .collect::<Vec<_>>()
            );
            println!(
                "Credential peers: {:?}, routes: {:?}",
                cred_peers,
                cred_routes
                    .iter()
                    .map(|r| (r.peer_id, r.ipv4_addr))
                    .collect::<Vec<_>>()
            );
            routes.iter().any(|r| r.peer_id == cred_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;

    // Verify connectivity
    wait_for_condition(
        || async { ping_test(network.namespace("ns_adm"), "10.144.144.2", None).await },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("ns_c1"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(vec![admin_inst, cred_inst]).await;
}

/// A credential node must reject an admin whose Noise key does not match its pin.
#[tokio::test]
async fn credential_rejects_incorrect_admin_pin() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let admin_config = create_admin_config(
        "admin",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let admin_public_key = admin_config
        .get_secure_mode()
        .and_then(|config| config.local_public_key)
        .unwrap();
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();

    let cred_config = create_credential_config(
        &admin_inst,
        "cred",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    )
    .await;
    let incorrect_admin_public_key = generate_secure_mode_config().local_public_key.unwrap();
    assert_ne!(incorrect_admin_public_key, admin_public_key);
    cred_config.set_peers(vec![PeerConfig {
        uri: "tcp://10.1.1.1:11010".parse().unwrap(),
        peer_public_key: Some(incorrect_admin_public_key),
    }]);

    let mut cred_inst = Instance::new_with_process_runtime(cred_config, process_runtime.clone());
    cred_inst.run().await.unwrap();

    let admin_peer_id = admin_inst.peer_id();
    let cred_peer_id = cred_inst.peer_id();
    for _ in 0..5 {
        let admin_peers = admin_inst.get_core_instance().connected_peers().await;
        let cred_peers = cred_inst.get_core_instance().connected_peers().await;
        let admin_routes = admin_inst.get_core_instance().route_snapshots().await;
        let cred_routes = cred_inst.get_core_instance().route_snapshots().await;

        assert!(!admin_peers.contains(&cred_peer_id));
        assert!(!cred_peers.contains(&admin_peer_id));
        assert!(
            !admin_routes
                .iter()
                .any(|route| route.peer_id == cred_peer_id)
        );
        assert!(
            !cred_routes
                .iter()
                .any(|route| route.peer_id == admin_peer_id)
        );

        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    drop_insts(vec![admin_inst, cred_inst]).await;
}

/// Test 5-6: Prefer Peer Relay with one admin and an allow_relay credential
/// Topology: Admin ← Credential_A, Admin ← Credential_B, Admin ← Credential_C(listener, allow_relay)
/// Verifies routing behavior based on allow_relay flag:
/// - allow_relay=true: A→B route goes through C (cost 2 via C)
/// - allow_relay=false: A→B route goes through Admin (cost 2 via Admin)
#[rstest]
#[case(true)]
#[case(false)]
#[tokio::test]
async fn prefer_peer_relay_single_admin(#[case] allow_relay: bool) {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    // Create admin node
    let admin_config = create_admin_config(
        "admin",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();

    let admin_peer_id = admin_inst.peer_id();

    // Generate credentials for A, B, C
    // C has configurable allow_relay
    let (_cred_a_id, cred_a_secret) = generate_credential(
        &admin_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
    )
    .await;

    let (_cred_b_id, cred_b_secret) = generate_credential(
        &admin_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
    )
    .await;

    let (_cred_c_id, cred_c_secret) = generate_credential(
        &admin_inst,
        vec![],
        allow_relay,
        vec![],
        Duration::from_secs(3600),
    )
    .await;

    // Create credential A on ns_c1
    let cred_a_config = {
        use base64::Engine as _;
        let privkey_bytes: [u8; 32] = base64::prelude::BASE64_STANDARD
            .decode(&cred_a_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let private = x25519_dalek::StaticSecret::from(privkey_bytes);
        let config = TomlConfigLoader::default();
        config.set_inst_name("cred_a".to_string());
        config.set_netns(Some(network.namespace("ns_c1").to_string()));
        config.set_ipv4(Some("10.144.144.2".parse().unwrap()));
        config.set_ipv6(Some("fd00::2/64".parse().unwrap()));
        config.set_network_identity(NetworkIdentity::new_credential(
            admin_inst
                .get_global_ctx()
                .get_network_identity()
                .network_name
                .clone(),
        ));
        config.set_secure_mode(Some(generate_secure_mode_config_with_key(&private)));
        disable_p2p(&config);
        config
    };
    let mut cred_a_inst =
        Instance::new_with_process_runtime(cred_a_config, process_runtime.clone());
    cred_a_inst.run().await.unwrap();

    // Create credential B on ns_c2
    let cred_b_config = {
        use base64::Engine as _;
        let privkey_bytes: [u8; 32] = base64::prelude::BASE64_STANDARD
            .decode(&cred_b_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let private = x25519_dalek::StaticSecret::from(privkey_bytes);
        let config = TomlConfigLoader::default();
        config.set_inst_name("cred_b".to_string());
        config.set_netns(Some(network.namespace("ns_c2").to_string()));
        config.set_ipv4(Some("10.144.144.3".parse().unwrap()));
        config.set_ipv6(Some("fd00::3/64".parse().unwrap()));
        config.set_network_identity(NetworkIdentity::new_credential(
            admin_inst
                .get_global_ctx()
                .get_network_identity()
                .network_name
                .clone(),
        ));
        config.set_secure_mode(Some(generate_secure_mode_config_with_key(&private)));
        disable_p2p(&config);
        config
    };
    let mut cred_b_inst =
        Instance::new_with_process_runtime(cred_b_config, process_runtime.clone());
    cred_b_inst.run().await.unwrap();

    // Create credential C on ns_c3 WITH listener (so A and B can connect to it)
    let cred_c_config = {
        use base64::Engine as _;
        let privkey_bytes: [u8; 32] = base64::prelude::BASE64_STANDARD
            .decode(&cred_c_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let private = x25519_dalek::StaticSecret::from(privkey_bytes);
        let config = TomlConfigLoader::default();
        config.set_inst_name("cred_c".to_string());
        config.set_netns(Some(network.namespace("ns_c3").to_string()));
        config.set_ipv4(Some("10.144.144.4".parse().unwrap()));
        config.set_ipv6(Some("fd00::4/64".parse().unwrap()));
        // C has listener so A and B can connect to it
        config.set_listeners(vec!["tcp://0.0.0.0:11020".parse().unwrap()]);
        config.set_network_identity(NetworkIdentity::new_credential(
            admin_inst
                .get_global_ctx()
                .get_network_identity()
                .network_name
                .clone(),
        ));
        config.set_secure_mode(Some(generate_secure_mode_config_with_key(&private)));
        disable_p2p(&config);
        config
    };
    let mut cred_c_inst =
        Instance::new_with_process_runtime(cred_c_config, process_runtime.clone());
    cred_c_inst.run().await.unwrap();

    let cred_a_peer_id = cred_a_inst.peer_id();
    let cred_b_peer_id = cred_b_inst.peer_id();
    let cred_c_peer_id = cred_c_inst.peer_id();

    // All credentials connect to admin
    cred_a_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    cred_b_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    cred_c_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());

    // B connects to C first. A remains Admin-only so changing the Admin's
    // advertised edge produces an observable 2 -> 3 -> 2 transition.
    cred_b_inst.add_connector_url("tcp://10.1.1.4:11020".parse().unwrap());
    // print all peer ids
    println!("Admin peer id: {:?}", admin_peer_id);
    println!("Cred A peer id: {:?}", cred_a_peer_id);
    println!("Cred B peer id: {:?}", cred_b_peer_id);
    println!("Cred C peer id: {:?}", cred_c_peer_id);

    // Wait for all nodes to appear in admin's route table
    wait_for_condition(
        || async {
            let routes = admin_inst.get_core_instance().route_snapshots().await;
            let has_a = routes.iter().any(|r| r.peer_id == cred_a_peer_id);
            let has_b = routes.iter().any(|r| r.peer_id == cred_b_peer_id);
            let has_c = routes.iter().any(|r| r.peer_id == cred_c_peer_id);
            println!("Admin routes: a={}, b={}, c={}", has_a, has_b, has_c);
            has_a && has_b && has_c
        },
        Duration::from_secs(30),
    )
    .await;

    // Wait for B and C to establish the candidate relay edge.
    wait_for_condition(
        || async {
            let peers_b = cred_b_inst.get_core_instance().connected_peers().await;
            let peers_c = cred_c_inst.get_core_instance().connected_peers().await;

            let b_connected_c = peers_b.contains(&cred_c_peer_id);
            let c_connected_b = peers_c.contains(&cred_b_peer_id);

            println!(
                "P2P: B->C={}, C->B={}, allow_relay={}",
                b_connected_c, c_connected_b, allow_relay
            );
            b_connected_c && c_connected_b
        },
        Duration::from_secs(30),
    )
    .await;

    wait_route_cost(
        &cred_a_inst,
        cred_b_peer_id,
        2,
        Duration::from_secs(15),
        "preference disabled on converged single-admin topology",
    )
    .await;

    set_prefer_peer_relay(&admin_inst, true).await;
    wait_route_cost(
        &cred_a_inst,
        cred_b_peer_id,
        if allow_relay { 3 } else { 2 },
        Duration::from_secs(20),
        "enabling preference projects only authorized relay coverage",
    )
    .await;

    if allow_relay {
        set_prefer_peer_relay(&admin_inst, false).await;
        wait_route_cost(
            &cred_a_inst,
            cred_b_peer_id,
            2,
            Duration::from_secs(20),
            "disabling preference restores the admin edge",
        )
        .await;
        set_prefer_peer_relay(&admin_inst, true).await;
        wait_route_cost(
            &cred_a_inst,
            cred_b_peer_id,
            3,
            Duration::from_secs(20),
            "re-enabling preference removes the admin edge again",
        )
        .await;

        cred_a_inst.add_connector_url("tcp://10.1.1.4:11020".parse().unwrap());
        wait_direct_peer(
            &cred_a_inst,
            cred_c_peer_id,
            Duration::from_secs(10),
            "credential A -> relay C",
        )
        .await;
    }

    let expected_next_hop = if allow_relay {
        cred_c_peer_id
    } else {
        admin_peer_id
    };
    wait_route_next_hop(
        &cred_a_inst,
        cred_b_peer_id,
        expected_next_hop,
        Duration::from_secs(20),
        "single-admin data path",
    )
    .await;
    wait_route_next_hop(
        &cred_b_inst,
        cred_a_peer_id,
        expected_next_hop,
        Duration::from_secs(20),
        "single-admin return data path",
    )
    .await;

    wait_route_cost(
        &admin_inst,
        cred_b_peer_id,
        1,
        Duration::from_secs(10),
        "admin retains its direct credential route",
    )
    .await;

    let (expected_forwarder, forbidden_forwarder) = if allow_relay {
        (&cred_c_inst, &admin_inst)
    } else {
        (&admin_inst, &cred_c_inst)
    };
    assert_ping_forwarded_by(
        network.namespace("ns_c1"),
        "10.144.144.3",
        expected_forwarder,
        &[forbidden_forwarder],
    )
    .await;

    // Cleanup
    drop_insts(vec![admin_inst, cred_a_inst, cred_b_inst, cred_c_inst]).await;
}

/// Both admins must project coverage from a credential relay even though the
/// credential only maintains one OSPF initiator session. The other admin gets
/// the relay's source row through admin-to-admin propagation. After projection
/// is proven, the source connects to the credential relay and sends data
/// through it. Routing must keep working after one admin stops.
///
/// Initially source, target, and relay each connect to both admins, while the
/// target also connects to the relay. After both admins project the relay's
/// coverage, the source connects directly to the relay for the data-path probe.
///
/// The source connects to both admins. Therefore its route to the target only
/// grows from two to three hops when both admins suppress their direct target
/// edge. Each admin must still retain its own direct fallback route.
#[tokio::test]
async fn prefer_peer_relay_uses_forwarded_coverage_across_two_admins() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let admin_a_config = create_admin_config(
        "admin_a",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_a_inst =
        Instance::new_with_process_runtime(admin_a_config, process_runtime.clone());
    admin_a_inst.run().await.unwrap();

    let admin_b_config = create_admin_config(
        "admin_b",
        Some(network.namespace("ns_c3")),
        "10.144.144.4",
        "fd00::4/64",
    );
    let mut admin_b_inst =
        Instance::new_with_process_runtime(admin_b_config, process_runtime.clone());
    admin_b_inst.run().await.unwrap();

    admin_a_inst.add_connector_url("tcp://10.1.1.4:11010".parse().unwrap());
    let admin_a_peer_id = admin_a_inst.peer_id();
    let admin_b_peer_id = admin_b_inst.peer_id();
    wait_direct_peer(
        &admin_a_inst,
        admin_b_peer_id,
        Duration::from_secs(10),
        "admin_a -> admin_b",
    )
    .await;

    let (_, relay_secret) = generate_credential(
        &admin_a_inst,
        vec![],
        true,
        vec![],
        Duration::from_secs(3600),
    )
    .await;
    let (_, target_secret) = generate_credential(
        &admin_a_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
    )
    .await;
    let (_, source_secret) = generate_credential(
        &admin_a_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
    )
    .await;
    admin_a_inst
        .get_global_ctx()
        .issue_event(GlobalCtxEvent::CredentialChanged);

    let network_name = admin_a_inst
        .get_global_ctx()
        .get_network_identity()
        .network_name
        .clone();
    let relay_config = create_credential_config_from_secret(
        network_name.clone(),
        &relay_secret,
        "relay",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    );
    relay_config.set_listeners(vec!["tcp://0.0.0.0:11020".parse().unwrap()]);
    disable_p2p(&relay_config);

    let target_config = create_credential_config_from_secret(
        network_name.clone(),
        &target_secret,
        "target",
        Some(network.namespace("ns_c2")),
        "10.144.144.3",
        "fd00::3/64",
    );
    disable_p2p(&target_config);

    let source_config = create_credential_config_from_secret(
        network_name,
        &source_secret,
        "source",
        Some(network.namespace("ns_c4")),
        "10.144.144.5",
        "fd00::5/64",
    );
    disable_p2p(&source_config);

    let mut relay_inst = Instance::new_with_process_runtime(relay_config, process_runtime.clone());
    let mut target_inst =
        Instance::new_with_process_runtime(target_config, process_runtime.clone());
    let mut source_inst =
        Instance::new_with_process_runtime(source_config, process_runtime.clone());
    relay_inst.run().await.unwrap();
    target_inst.run().await.unwrap();
    source_inst.run().await.unwrap();

    let relay_listener_url: url::Url = "tcp://10.1.1.2:11020".parse().unwrap();
    relay_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    relay_inst.add_connector_url("tcp://10.1.1.4:11010".parse().unwrap());
    target_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    target_inst.add_connector_url("tcp://10.1.1.4:11010".parse().unwrap());
    target_inst.add_connector_url(relay_listener_url.clone());
    source_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    source_inst.add_connector_url("tcp://10.1.1.4:11010".parse().unwrap());

    let relay_peer_id = relay_inst.peer_id();
    let target_peer_id = target_inst.peer_id();
    let source_peer_id = source_inst.peer_id();
    for (admin, label) in [(&admin_a_inst, "admin_a"), (&admin_b_inst, "admin_b")] {
        wait_direct_peer(
            admin,
            relay_peer_id,
            Duration::from_secs(30),
            &format!("{label} -> relay"),
        )
        .await;
        wait_direct_peer(
            admin,
            target_peer_id,
            Duration::from_secs(30),
            &format!("{label} -> target"),
        )
        .await;
        wait_direct_peer(
            admin,
            source_peer_id,
            Duration::from_secs(30),
            &format!("{label} -> source"),
        )
        .await;
    }
    wait_direct_peer(
        &relay_inst,
        admin_a_peer_id,
        Duration::from_secs(10),
        "relay -> admin_a",
    )
    .await;
    wait_direct_peer(
        &relay_inst,
        admin_b_peer_id,
        Duration::from_secs(10),
        "relay -> admin_b",
    )
    .await;
    wait_direct_peer(
        &relay_inst,
        target_peer_id,
        Duration::from_secs(10),
        "relay -> target",
    )
    .await;

    wait_route_cost(
        &source_inst,
        target_peer_id,
        2,
        Duration::from_secs(30),
        "source uses an admin direct target edge",
    )
    .await;
    wait_ping_reachability(
        network.namespace("ns_c4"),
        "10.144.144.3",
        true,
        Duration::from_secs(10),
    )
    .await;

    for admin in [&admin_a_inst, &admin_b_inst] {
        set_prefer_peer_relay(admin, true).await;
    }

    wait_route_cost(
        &source_inst,
        target_peer_id,
        3,
        Duration::from_secs(30),
        "both admins use credential relay coverage",
    )
    .await;
    wait_route_cost(
        &admin_a_inst,
        target_peer_id,
        1,
        Duration::from_secs(10),
        "admin_a retains direct fallback",
    )
    .await;
    wait_route_cost(
        &admin_b_inst,
        target_peer_id,
        1,
        Duration::from_secs(10),
        "admin_b retains direct fallback",
    )
    .await;

    source_inst.add_connector_url(relay_listener_url.clone());
    wait_direct_peer(
        &source_inst,
        relay_peer_id,
        Duration::from_secs(10),
        "source -> relay before admin shutdown",
    )
    .await;
    wait_route_next_hop(
        &source_inst,
        target_peer_id,
        relay_peer_id,
        Duration::from_secs(20),
        "dual-admin data path before one admin stops",
    )
    .await;
    wait_route_next_hop(
        &target_inst,
        source_peer_id,
        relay_peer_id,
        Duration::from_secs(20),
        "dual-admin return data path before one admin stops",
    )
    .await;
    assert_ping_forwarded_by(
        network.namespace("ns_c4"),
        "10.144.144.3",
        &relay_inst,
        &[&admin_a_inst, &admin_b_inst],
    )
    .await;

    // Equivalent admin candidates are ordered by peer id. Stop the first
    // credential OSPF initiator so every credential must use the survivor.
    let (stopped_admin, surviving_admin) = if admin_a_peer_id < admin_b_peer_id {
        (admin_a_inst, admin_b_inst)
    } else {
        (admin_b_inst, admin_a_inst)
    };
    let stopped_admin_peer_id = stopped_admin.peer_id();
    let surviving_admin_peer_id = surviving_admin.peer_id();
    drop_insts(vec![stopped_admin]).await;

    wait_for_condition(
        || async {
            let peers = source_inst.get_core_instance().connected_peers().await;
            !peers.contains(&stopped_admin_peer_id) && peers.contains(&surviving_admin_peer_id)
        },
        Duration::from_secs(15),
    )
    .await;
    wait_route_next_hop(
        &source_inst,
        target_peer_id,
        relay_peer_id,
        Duration::from_secs(20),
        "dual-admin data path remains on relay after one admin stops",
    )
    .await;
    wait_route_next_hop(
        &target_inst,
        source_peer_id,
        relay_peer_id,
        Duration::from_secs(20),
        "dual-admin return path remains on relay after one admin stops",
    )
    .await;
    assert_ping_forwarded_by(
        network.namespace("ns_c4"),
        "10.144.144.3",
        &relay_inst,
        &[&surviving_admin],
    )
    .await;
    wait_route_cost(
        &surviving_admin,
        target_peer_id,
        1,
        Duration::from_secs(10),
        "surviving admin retains direct fallback",
    )
    .await;

    // Removing and restoring the Peer Relay's target edge changes its
    // source-owned connection row. The post-shutdown relay -> admin -> relay
    // next-hop transition proves that fresh rows pass through the surviving
    // admin; stale state cannot satisfy both observations.
    disconnect_connector(&target_inst, &relay_listener_url, relay_peer_id).await;
    wait_for_condition(
        || async {
            !relay_inst
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&target_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;
    wait_route_next_hop(
        &source_inst,
        target_peer_id,
        surviving_admin_peer_id,
        Duration::from_secs(30),
        "relay edge removal restores the surviving admin data path",
    )
    .await;
    wait_route_next_hop(
        &target_inst,
        source_peer_id,
        surviving_admin_peer_id,
        Duration::from_secs(30),
        "relay edge removal restores the surviving admin return path",
    )
    .await;
    assert_ping_forwarded_by(
        network.namespace("ns_c4"),
        "10.144.144.3",
        &surviving_admin,
        &[&relay_inst],
    )
    .await;

    target_inst.add_connector_url(relay_listener_url.clone());
    wait_direct_peer(
        &target_inst,
        relay_peer_id,
        Duration::from_secs(10),
        "target -> relay after admin shutdown",
    )
    .await;
    wait_direct_peer(
        &relay_inst,
        target_peer_id,
        Duration::from_secs(10),
        "relay -> target after admin shutdown",
    )
    .await;
    wait_route_next_hop(
        &source_inst,
        target_peer_id,
        relay_peer_id,
        Duration::from_secs(30),
        "relay edge restoration restores the Peer Relay data path",
    )
    .await;
    wait_route_next_hop(
        &target_inst,
        source_peer_id,
        relay_peer_id,
        Duration::from_secs(30),
        "relay edge restoration restores the Peer Relay return path",
    )
    .await;
    assert_ping_forwarded_by(
        network.namespace("ns_c4"),
        "10.144.144.3",
        &relay_inst,
        &[&surviving_admin],
    )
    .await;

    drop_insts(vec![surviving_admin, relay_inst, target_inst, source_inst]).await;
}

/// Test 2: Two credential nodes connect to same admin
/// Topology: Admin ← Credential_A, Admin ← Credential_B
/// Verifies that multiple credential nodes can connect to the same admin
#[tokio::test]
async fn credential_two_credentials_communicate_tcp() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    // Create admin node
    let admin_config = create_admin_config(
        "admin",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();

    // Create credential1 on ns_c1
    let cred1_config = create_credential_config(
        &admin_inst,
        "cred1",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    )
    .await;
    let mut cred1_inst = Instance::new_with_process_runtime(cred1_config, process_runtime.clone());
    cred1_inst.run().await.unwrap();

    // Create credential2 on ns_c2
    let cred2_config = create_credential_config(
        &admin_inst,
        "cred2",
        Some(network.namespace("ns_c2")),
        "10.144.144.3",
        "fd00::3/64",
    )
    .await;
    let mut cred2_inst = Instance::new_with_process_runtime(cred2_config, process_runtime.clone());
    cred2_inst.run().await.unwrap();

    // Both credentials connect to admin
    cred1_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    cred2_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());

    let cred1_peer_id = cred1_inst.peer_id();
    let cred2_peer_id = cred2_inst.peer_id();

    // Wait for both credentials to appear in admin's route table
    wait_for_condition(
        || async {
            let routes = admin_inst.get_core_instance().route_snapshots().await;
            routes.iter().any(|r| r.peer_id == cred1_peer_id)
                && routes.iter().any(|r| r.peer_id == cred2_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;

    // Verify admin can ping both credentials
    wait_for_condition(
        || async { ping_test(network.namespace("ns_adm"), "10.144.144.2", None).await },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("ns_adm"), "10.144.144.3", None).await },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(vec![admin_inst, cred1_inst, cred2_inst]).await;
}

/// Test 3: Credential revocation removes credential from route table
/// Topology: Admin ← Credential
/// Verifies that when credential is revoked, it's removed from admin's route table
#[tokio::test]
async fn credential_revocation_propagates() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    // Create admin on ns_adm (10.1.1.1)
    let admin_config = create_admin_config(
        "admin",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();

    // Generate credential on admin
    let (cred_id, cred_secret) = generate_credential(
        &admin_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
    )
    .await;

    // Create credential node
    let cred_config = {
        use base64::Engine as _;
        let privkey_bytes: [u8; 32] = base64::prelude::BASE64_STANDARD
            .decode(&cred_secret)
            .unwrap()
            .try_into()
            .unwrap();
        let private = x25519_dalek::StaticSecret::from(privkey_bytes);

        let config = TomlConfigLoader::default();
        config.set_inst_name("cred".to_string());
        config.set_netns(Some(network.namespace("ns_c1").to_string()));
        config.set_ipv4(Some("10.144.144.2".parse().unwrap()));
        config.set_ipv6(Some("fd00::2/64".parse().unwrap()));
        config.set_listeners(vec![]);
        config.set_network_identity(NetworkIdentity::new_credential(
            admin_inst
                .get_global_ctx()
                .get_network_identity()
                .network_name
                .clone(),
        ));
        config.set_secure_mode(Some(generate_secure_mode_config_with_key(&private)));
        config
    };

    let mut cred_inst = Instance::new_with_process_runtime(cred_config, process_runtime.clone());
    cred_inst.run().await.unwrap();

    // Credential connects to admin
    cred_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());

    let cred_peer_id = cred_inst.peer_id();

    // Wait for credential to appear in admin's route table
    wait_for_condition(
        || async {
            admin_inst
                .get_core_instance()
                .route_snapshots()
                .await
                .iter()
                .any(|r| r.peer_id == cred_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;

    // Verify connectivity before revocation
    wait_for_condition(
        || async { ping_test(network.namespace("ns_adm"), "10.144.144.2", None).await },
        Duration::from_secs(10),
    )
    .await;

    // Revoke the credential
    assert!(
        admin_inst
            .get_core_instance()
            .revoke_credential(&cred_id)
            .unwrap(),
        "Credential should be revoked successfully"
    );

    // Trigger OSPF sync
    admin_inst
        .get_global_ctx()
        .issue_event(GlobalCtxEvent::CredentialChanged);

    // Wait for credential to disappear from admin's route table
    wait_for_condition(
        || async {
            !admin_inst
                .get_core_instance()
                .route_snapshots()
                .await
                .iter()
                .any(|r| r.peer_id == cred_peer_id)
        },
        Duration::from_secs(15),
    )
    .await;

    wait_for_condition(
        || async { !ping_test(network.namespace("ns_adm"), "10.144.144.2", None).await },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async { !ping_test(network.namespace("ns_c1"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(vec![admin_inst, cred_inst]).await;
}

/// Test: A non-reusable credential only allows one peer at a time.
#[tokio::test]
async fn credential_non_reusable_allows_only_one_peer() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let admin_config = create_admin_config(
        "admin",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();

    let (_cred_id, cred_secret) = generate_credential_with_options(
        &admin_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
        None,
        false,
    )
    .await;

    let network_name = admin_inst
        .get_global_ctx()
        .get_network_identity()
        .network_name
        .clone();
    let cred1_config = create_credential_config_from_secret(
        network_name.clone(),
        &cred_secret,
        "cred1_single",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    );
    let cred2_config = create_credential_config_from_secret(
        network_name,
        &cred_secret,
        "cred2_single",
        Some(network.namespace("ns_c2")),
        "10.144.144.3",
        "fd00::3/64",
    );

    let mut cred1_inst = Some(Instance::new_with_process_runtime(
        cred1_config,
        process_runtime.clone(),
    ));
    cred1_inst.as_mut().unwrap().run().await.unwrap();
    cred1_inst
        .as_ref()
        .unwrap()
        .add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());

    let cred1_peer_id = cred1_inst.as_ref().unwrap().peer_id();
    wait_for_condition(
        || async {
            admin_inst
                .get_core_instance()
                .route_snapshots()
                .await
                .iter()
                .any(|r| r.peer_id == cred1_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;
    wait_ping_reachability(
        network.namespace("ns_adm"),
        "10.144.144.2",
        true,
        Duration::from_secs(10),
    )
    .await;

    let mut cred2_inst = Some(Instance::new_with_process_runtime(
        cred2_config,
        process_runtime.clone(),
    ));
    cred2_inst.as_mut().unwrap().run().await.unwrap();
    cred2_inst
        .as_ref()
        .unwrap()
        .add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());

    let cred2_peer_id = cred2_inst.as_ref().unwrap().peer_id();
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The non-reusable credential owner is elected by lowest peer_id, so either cred1 or cred2
    // may win. Determine the winner and loser dynamically.
    let admin_routes = admin_inst.get_core_instance().route_snapshots().await;
    let (winner_peer_id, winner_ip, winner_inst, loser_peer_id, loser_ip, loser_inst) =
        if admin_routes.iter().any(|r| r.peer_id == cred1_peer_id) {
            (
                cred1_peer_id,
                "10.144.144.2",
                &mut cred1_inst,
                cred2_peer_id,
                "10.144.144.3",
                &mut cred2_inst,
            )
        } else if admin_routes.iter().any(|r| r.peer_id == cred2_peer_id) {
            (
                cred2_peer_id,
                "10.144.144.3",
                &mut cred2_inst,
                cred1_peer_id,
                "10.144.144.2",
                &mut cred1_inst,
            )
        } else {
            panic!(
                "neither credential peer is present in routes: {:?}",
                admin_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>()
            );
        };

    for _ in 0..5 {
        let admin_routes = admin_inst.get_core_instance().route_snapshots().await;
        assert!(
            admin_routes.iter().any(|r| r.peer_id == winner_peer_id),
            "winning credential peer should remain present: {:?}",
            admin_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>()
        );
        assert!(
            ping_test(network.namespace("ns_adm"), winner_ip, None).await,
            "admin should still reach the winning credential peer"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    for _ in 0..5 {
        let admin_routes = admin_inst.get_core_instance().route_snapshots().await;
        assert!(
            !admin_routes.iter().any(|r| r.peer_id == loser_peer_id),
            "losing credential peer should not appear in routes: {:?}",
            admin_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>()
        );
        assert!(
            !ping_test(network.namespace("ns_adm"), loser_ip, None).await,
            "admin should not reach the losing credential peer"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    drop_insts(vec![winner_inst.take().unwrap()]).await;

    wait_for_condition(
        || async {
            let routes = admin_inst.get_core_instance().route_snapshots().await;
            !routes.iter().any(|r| r.peer_id == winner_peer_id)
                && routes.iter().any(|r| r.peer_id == loser_peer_id)
        },
        Duration::from_secs(20),
    )
    .await;
    wait_ping_reachability(
        network.namespace("ns_adm"),
        loser_ip,
        true,
        Duration::from_secs(20),
    )
    .await;

    drop_insts(vec![admin_inst, loser_inst.take().unwrap()]).await;
}

/// Test 4: Unknown credential (not in trusted list) is rejected
/// Topology: Admin
/// Verifies that credential nodes with unknown/random keys cannot connect
#[tokio::test]
async fn credential_unknown_rejected() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    // Create admin node
    let admin_config = create_admin_config(
        "admin",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_inst = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin_inst.run().await.unwrap();

    // Create credential node with random key (not generated by admin)
    let random_private = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let cred_config = {
        let config = TomlConfigLoader::default();
        config.set_inst_name("cred".to_string());
        config.set_netns(Some(network.namespace("ns_c1").to_string()));
        config.set_ipv4(Some("10.144.144.2".parse().unwrap()));
        config.set_ipv6(Some("fd00::2/64".parse().unwrap()));
        config.set_listeners(vec![]);
        config.set_network_identity(NetworkIdentity::new_credential(
            admin_inst
                .get_global_ctx()
                .get_network_identity()
                .network_name
                .clone(),
        ));
        config.set_secure_mode(Some(generate_secure_mode_config_with_key(&random_private)));
        config
    };

    let mut cred_inst = Instance::new_with_process_runtime(cred_config, process_runtime.clone());
    cred_inst.run().await.unwrap();

    // Attempt to connect to admin
    cred_inst.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());

    let cred_peer_id = cred_inst.peer_id();

    // Wait a bit for connection attempt
    tokio::time::sleep(Duration::from_secs(5)).await;

    // Verify credential does NOT appear in admin's route table
    let routes = admin_inst.get_core_instance().route_snapshots().await;
    assert!(
        !routes.iter().any(|r| r.peer_id == cred_peer_id),
        "Unknown credential node should NOT appear in admin's route table"
    );

    // Verify no connectivity
    let ping_result = ping_test(network.namespace("ns_adm"), "10.144.144.2", None).await;
    assert!(
        !ping_result,
        "Should NOT be able to ping unknown credential node"
    );

    drop_insts(vec![admin_inst, cred_inst]).await;
}

/// Regression test: an unknown credential must still be rejected when it first connects via a
/// shared node. If this fails, the shared path is incorrectly admitting the node into the target
/// network's route domain.
#[rstest::rstest]
#[tokio::test]
async fn credential_unknown_via_shared_rejected(#[values(true, false)] test_revoke: bool) {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let admin_a_config = create_admin_config(
        "admin_a",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_a_inst =
        Instance::new_with_process_runtime(admin_a_config, process_runtime.clone());
    admin_a_inst.run().await.unwrap();

    let shared_b_config = create_shared_config(
        "shared_b",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    );
    let mut shared_b_inst =
        Instance::new_with_process_runtime(shared_b_config, process_runtime.clone());
    shared_b_inst.run().await.unwrap();

    let admin_c_config = create_admin_config(
        "admin_c",
        Some(network.namespace("ns_c3")),
        "10.144.144.4",
        "fd00::4/64",
    );
    let mut admin_c_inst =
        Instance::new_with_process_runtime(admin_c_config, process_runtime.clone());
    admin_c_inst.run().await.unwrap();

    admin_a_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());
    admin_c_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

    let admin_c_peer_id = admin_c_inst.peer_id();
    wait_for_condition(
        || async {
            let a_routes = admin_a_inst.get_core_instance().route_snapshots().await;
            let c_routes = admin_c_inst.get_core_instance().route_snapshots().await;
            a_routes.iter().any(|r| r.peer_id == admin_c_peer_id)
                || c_routes.iter().any(|r| r.peer_id == admin_a_inst.peer_id())
        },
        Duration::from_secs(10),
    )
    .await;

    let (credential_config, credential_id) = if test_revoke {
        let (config, cred_id) = create_generated_credential_config(
            &admin_a_inst,
            "cred_d",
            Some(network.namespace("ns_c2")),
            "10.144.144.5",
            "fd00::5/64",
        )
        .await;
        (config, Some(cred_id))
    } else {
        (
            create_unknown_credential_config(
                admin_a_inst
                    .get_global_ctx()
                    .get_network_identity()
                    .network_name
                    .clone(),
                "unknown_d",
                Some(network.namespace("ns_c2")),
                "10.144.144.5",
                "fd00::5/64",
            ),
            None,
        )
    };
    let mut unknown_inst =
        Instance::new_with_process_runtime(credential_config, process_runtime.clone());
    unknown_inst.run().await.unwrap();

    unknown_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

    let unknown_peer_id = unknown_inst.peer_id();

    println!("unknown_peer_id: {:?}", unknown_peer_id);

    if test_revoke {
        wait_route_presence_on_admins(
            &admin_a_inst,
            &admin_c_inst,
            unknown_peer_id,
            true,
            Duration::from_secs(30),
        )
        .await;
        wait_ping_reachability(
            network.namespace("ns_adm"),
            "10.144.144.5",
            true,
            Duration::from_secs(20),
        )
        .await;
        wait_ping_reachability(
            network.namespace("ns_c3"),
            "10.144.144.5",
            true,
            Duration::from_secs(20),
        )
        .await;

        assert!(
            admin_a_inst
                .get_core_instance()
                .revoke_credential(credential_id.as_ref().unwrap())
                .unwrap(),
            "credential should be revoked successfully"
        );
        admin_a_inst
            .get_global_ctx()
            .issue_event(GlobalCtxEvent::CredentialChanged);

        wait_route_presence_on_admins(
            &admin_a_inst,
            &admin_c_inst,
            unknown_peer_id,
            false,
            Duration::from_secs(30),
        )
        .await;
        wait_ping_reachability(
            network.namespace("ns_adm"),
            "10.144.144.5",
            false,
            Duration::from_secs(5),
        )
        .await;
        wait_ping_reachability(
            network.namespace("ns_c3"),
            "10.144.144.5",
            false,
            Duration::from_secs(5),
        )
        .await;

        unknown_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

        assert_shared_visibility_stable(
            &network,
            &admin_a_inst,
            &admin_c_inst,
            unknown_peer_id,
            "10.144.144.5",
            false,
            "revoked credential",
        )
        .await;
    } else {
        assert_shared_visibility_stable(
            &network,
            &admin_a_inst,
            &admin_c_inst,
            unknown_peer_id,
            "10.144.144.5",
            false,
            "unknown credential",
        )
        .await;
    }

    println!("drop all");

    drop_insts(vec![
        admin_a_inst,
        shared_b_inst,
        admin_c_inst,
        unknown_inst,
    ])
    .await;
}

#[rstest::rstest]
#[tokio::test]
async fn credential_admin_shared_admin_credential_connectivity(
    #[values(true, false)] connect_to_admin: bool,
) {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    // Keep traffic on the shared/admin relay path; direct P2P would bypass it.

    // 10.1.1.1
    let admin_a_config = create_admin_config(
        "admin_a",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    disable_p2p(&admin_a_config);
    let mut admin_a_inst =
        Instance::new_with_process_runtime(admin_a_config, process_runtime.clone());
    admin_a_inst.run().await.unwrap();

    // 10.1.1.2
    let shared_b_config = create_shared_config(
        "shared_b",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    );
    disable_p2p(&shared_b_config);
    let mut shared_b_inst =
        Instance::new_with_process_runtime(shared_b_config, process_runtime.clone());
    shared_b_inst.run().await.unwrap();

    // 10.1.1.4
    let admin_c_config = create_admin_config(
        "admin_c",
        Some(network.namespace("ns_c3")),
        "10.144.144.4",
        "fd00::4/64",
    );
    disable_p2p(&admin_c_config);
    let mut admin_c_inst =
        Instance::new_with_process_runtime(admin_c_config, process_runtime.clone());
    admin_c_inst.run().await.unwrap();

    admin_a_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());
    admin_c_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

    // print all peer ids
    println!("admin_a_peer_id: {:?}", admin_a_inst.peer_id());
    println!("shared_b_peer_id: {:?}", shared_b_inst.peer_id());
    println!("admin_c_peer_id: {:?}", admin_c_inst.peer_id());

    let admin_c_peer_id = admin_c_inst.peer_id();
    wait_for_condition(
        || async {
            let a_routes = admin_a_inst.get_core_instance().route_snapshots().await;
            let c_routes = admin_c_inst.get_core_instance().route_snapshots().await;
            println!(
                "bootstrap routes: a={:?} c={:?}",
                a_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>(),
                c_routes.iter().map(|r| r.peer_id).collect::<Vec<_>>()
            );
            a_routes.iter().any(|r| r.peer_id == admin_c_peer_id)
                || c_routes.iter().any(|r| r.peer_id == admin_a_inst.peer_id())
        },
        Duration::from_secs(3),
    )
    .await;

    let cred_d_config = create_credential_config(
        &admin_a_inst,
        "cred_d",
        Some(network.namespace("ns_c2")),
        "10.144.144.5",
        "fd00::5/64",
    )
    .await;
    admin_a_inst
        .get_global_ctx()
        .issue_event(GlobalCtxEvent::CredentialChanged);

    disable_p2p(&cred_d_config);
    let mut cred_d_inst =
        Instance::new_with_process_runtime(cred_d_config, process_runtime.clone());
    cred_d_inst.run().await.unwrap();
    let cred_d_peer_id = cred_d_inst.peer_id();

    cred_d_inst.add_connector_url(if !connect_to_admin {
        // connect to shared node
        "tcp://10.1.1.2:11010".parse().unwrap()
    } else {
        // connect to admin node
        "tcp://10.1.1.4:11010".parse().unwrap()
    });
    // print all peer ids
    println!("cred_d_peer_id: {:?}", cred_d_peer_id);

    wait_for_condition(
        || async {
            admin_c_inst
                .get_core_instance()
                .route_snapshots()
                .await
                .iter()
                .any(|r| r.peer_id == cred_d_peer_id)
        },
        Duration::from_secs(60),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("ns_c3"), "10.144.144.5", None).await },
        Duration::from_secs(15),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("ns_adm"), "10.144.144.5", None).await },
        Duration::from_secs(15),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("ns_c2"), "10.144.144.4", None).await },
        Duration::from_secs(15),
    )
    .await;

    drop_insts(vec![admin_a_inst, shared_b_inst, admin_c_inst, cred_d_inst]).await;
}

#[tokio::test]
async fn credential_non_reusable_across_two_admins_allows_only_one_peer() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let admin_a_config = create_admin_config(
        "admin_a",
        Some(network.namespace("ns_adm")),
        "10.144.144.1",
        "fd00::1/64",
    );
    let mut admin_a_inst =
        Instance::new_with_process_runtime(admin_a_config, process_runtime.clone());
    admin_a_inst.run().await.unwrap();

    let shared_b_config = create_shared_config(
        "shared_b",
        Some(network.namespace("ns_c1")),
        "10.144.144.2",
        "fd00::2/64",
    );
    let mut shared_b_inst =
        Instance::new_with_process_runtime(shared_b_config, process_runtime.clone());
    shared_b_inst.run().await.unwrap();

    let admin_c_config = create_admin_config(
        "admin_c",
        Some(network.namespace("ns_c3")),
        "10.144.144.4",
        "fd00::4/64",
    );
    let mut admin_c_inst =
        Instance::new_with_process_runtime(admin_c_config, process_runtime.clone());
    admin_c_inst.run().await.unwrap();

    admin_a_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());
    admin_c_inst.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

    let admin_c_peer_id = admin_c_inst.peer_id();
    wait_for_condition(
        || async {
            let a_routes = admin_a_inst.get_core_instance().route_snapshots().await;
            let c_routes = admin_c_inst.get_core_instance().route_snapshots().await;
            a_routes.iter().any(|r| r.peer_id == admin_c_peer_id)
                && c_routes.iter().any(|r| r.peer_id == admin_a_inst.peer_id())
        },
        Duration::from_secs(20),
    )
    .await;

    let (_cred_id, cred_secret) = generate_credential_with_options(
        &admin_a_inst,
        vec![],
        false,
        vec![],
        Duration::from_secs(3600),
        None,
        false,
    )
    .await;
    admin_a_inst
        .get_global_ctx()
        .issue_event(GlobalCtxEvent::CredentialChanged);

    let network_name = admin_a_inst
        .get_global_ctx()
        .get_network_identity()
        .network_name
        .clone();
    let cred_left_config = create_credential_config_from_secret(
        network_name.clone(),
        &cred_secret,
        "cred_left",
        Some(network.namespace("ns_c2")),
        "10.144.144.5",
        "fd00::5/64",
    );
    let cred_right_config = create_credential_config_from_secret(
        network_name,
        &cred_secret,
        "cred_right",
        Some(network.namespace("ns_c4")),
        "10.144.144.6",
        "fd00::6/64",
    );

    let mut cred_left_inst = Some(Instance::new_with_process_runtime(
        cred_left_config,
        process_runtime.clone(),
    ));
    cred_left_inst.as_mut().unwrap().run().await.unwrap();
    cred_left_inst
        .as_ref()
        .unwrap()
        .add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());

    let mut cred_right_inst = Some(Instance::new_with_process_runtime(
        cred_right_config,
        process_runtime.clone(),
    ));
    cred_right_inst.as_mut().unwrap().run().await.unwrap();
    cred_right_inst
        .as_ref()
        .unwrap()
        .add_connector_url("tcp://10.1.1.4:11010".parse().unwrap());

    let cred_left_peer_id = cred_left_inst.as_ref().unwrap().peer_id();
    let cred_right_peer_id = cred_right_inst.as_ref().unwrap().peer_id();
    // Both candidates must be connected before checking election; an absent
    // route alone could otherwise mean the losing peer has not joined yet.
    wait_for_condition(
        || async {
            admin_a_inst
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&cred_left_peer_id)
                && admin_c_inst
                    .get_core_instance()
                    .connected_peers()
                    .await
                    .contains(&cred_right_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;

    // Owner election selects the lowest peer ID. Observing any one peer for
    // several samples can mistake a partially synced topology for convergence.
    let winner_peer_id = cred_left_peer_id.min(cred_right_peer_id);
    let (winner_peer_id, winner_ip, loser_peer_id, loser_ip) =
        if winner_peer_id == cred_left_peer_id {
            (
                cred_left_peer_id,
                "10.144.144.5",
                cred_right_peer_id,
                "10.144.144.6",
            )
        } else {
            (
                cred_right_peer_id,
                "10.144.144.6",
                cred_left_peer_id,
                "10.144.144.5",
            )
        };

    wait_credential_routes_on_admins(&admin_a_inst, &admin_c_inst, winner_peer_id, loser_peer_id)
        .await;
    tokio::join!(
        wait_ping_reachability(
            network.namespace("ns_adm"),
            winner_ip,
            true,
            Duration::from_secs(10),
        ),
        wait_ping_reachability(
            network.namespace("ns_c3"),
            winner_ip,
            true,
            Duration::from_secs(10),
        ),
    );
    let (admin_a_reaches_loser, admin_c_reaches_loser) = tokio::join!(
        ping_test(network.namespace("ns_adm"), loser_ip, None),
        ping_test(network.namespace("ns_c3"), loser_ip, None),
    );
    assert!(
        !admin_a_reaches_loser,
        "admin_a must not reach the losing peer"
    );
    assert!(
        !admin_c_reaches_loser,
        "admin_c must not reach the losing peer"
    );

    if winner_peer_id == cred_left_peer_id {
        drop_insts(vec![cred_left_inst.take().unwrap()]).await;
    } else {
        drop_insts(vec![cred_right_inst.take().unwrap()]).await;
    }

    wait_credential_routes_on_admins(&admin_a_inst, &admin_c_inst, loser_peer_id, winner_peer_id)
        .await;
    tokio::join!(
        wait_ping_reachability(
            network.namespace("ns_adm"),
            loser_ip,
            true,
            Duration::from_secs(10),
        ),
        wait_ping_reachability(
            network.namespace("ns_c3"),
            loser_ip,
            true,
            Duration::from_secs(10),
        ),
    );
    let (admin_a_reaches_winner, admin_c_reaches_winner) = tokio::join!(
        ping_test(network.namespace("ns_adm"), winner_ip, None),
        ping_test(network.namespace("ns_c3"), winner_ip, None),
    );
    assert!(
        !admin_a_reaches_winner,
        "admin_a must not reach the removed peer"
    );
    assert!(
        !admin_c_reaches_winner,
        "admin_c must not reach the removed peer"
    );

    if winner_peer_id == cred_left_peer_id {
        drop_insts(vec![
            admin_a_inst,
            shared_b_inst,
            admin_c_inst,
            cred_right_inst.take().unwrap(),
        ])
        .await;
    } else {
        drop_insts(vec![
            admin_a_inst,
            shared_b_inst,
            admin_c_inst,
            cred_left_inst.take().unwrap(),
        ])
        .await;
    }
}

// ---------------------------------------------------------------------------
// PR1: Dynamic pubkey leases, stateful ACL group revocation, and storage
// contract integration tests.
// ---------------------------------------------------------------------------

const PUBKEY_TEST_MANAGER_IPV4: &str = "10.144.144.1";
const PUBKEY_TEST_PEER_IPV4: &str = "10.144.144.2";
const PUBKEY_TEST_CLIENT_IPV4: &str = "10.144.144.3";
const ECHO_LISTEN_PORT: u16 = 22222;
const ECHO_SERVER_ADDRESS: &str = "10.144.144.2:22222";
const ECHO_PAYLOAD_LEN: usize = 16;
const SMOOTH_RENEWAL_INITIAL_TTL_SECS: i64 = 8;
const SMOOTH_RENEWAL_RENEWED_TTL_SECS: i64 = 60;
const SMOOTH_RENEWAL_POST_EXPIRY_SECS: i64 = 2;
const FAR_FUTURE_SAFE_EXPIRY_UNIX: i64 = 253_402_300_799;
const CLIENT_PROBE_FRAME_PREFIX: &[u8; 4] = b"CLNT";
const SERVER_PUSH_FRAME_PREFIX: &[u8; 4] = b"PUSH";

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after the unix epoch")
        .as_secs() as i64
}

fn random_x25519_secret() -> x25519_dalek::StaticSecret {
    x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng)
}

fn x25519_public_key_bytes(private: &x25519_dalek::StaticSecret) -> [u8; 32] {
    *x25519_dalek::PublicKey::from(private).as_bytes()
}

fn random_public_key() -> [u8; 32] {
    x25519_public_key_bytes(&random_x25519_secret())
}

fn register_dynamic_pubkey_lease(
    inst: &Instance,
    lease_id: &str,
    public_key: [u8; 32],
    groups: Vec<String>,
    expiry_unix: i64,
) -> anyhow::Result<bool> {
    inst.get_core_instance()
        .register_pubkey_credential(CredentialPubkeyRegisterOptions {
            credential_id: lease_id.to_string(),
            public_key,
            groups,
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            expiry_unix,
            reusable: false,
        })
}

fn renew_dynamic_pubkey_lease(
    inst: &Instance,
    lease_id: &str,
    public_key: [u8; 32],
    groups: Vec<String>,
    expiry_unix: i64,
) -> anyhow::Result<bool> {
    inst.get_core_instance()
        .renew_pubkey_credential(CredentialPubkeyRenewOptions {
            credential_id: lease_id.to_string(),
            public_key,
            groups,
            allow_relay: None,
            allowed_proxy_cidrs: None,
            expiry_unix,
            reusable: None,
        })
}

fn credential_snapshot(inst: &Instance, credential_id: &str) -> Option<CredentialInfo> {
    inst.get_core_instance()
        .credential_snapshots()
        .into_iter()
        .find(|info| info.credential_id == credential_id)
}

fn managed_credential_entry(
    credential_id: &str,
    secret_bytes: [u8; 32],
    groups: Vec<String>,
    expiry_unix: i64,
) -> TomlManagedCredentialConfig {
    TomlManagedCredentialConfig {
        credential_id: credential_id.to_string(),
        credential_secret: BASE64_STANDARD.encode(secret_bytes),
        groups,
        allow_relay: false,
        allowed_proxy_cidrs: Vec::new(),
        expiry_unix,
        reusable: true,
    }
}

fn managed_credential_patch_entry(
    credential_id: &str,
    credential_secret: String,
    groups: Vec<String>,
    expiry_unix: i64,
) -> ManagedCredentialConfigPb {
    ManagedCredentialConfigPb {
        credential_id: credential_id.to_string(),
        credential_secret,
        groups,
        allow_relay: false,
        allowed_proxy_cidrs: Vec::new(),
        expiry_unix,
        reusable: Some(true),
    }
}

fn managed_credentials_patch(entries: Vec<ManagedCredentialConfigPb>) -> InstanceConfigPatch {
    InstanceConfigPatch {
        managed_credentials: Some(ManagedCredentialSet { entries }),
        ..Default::default()
    }
}

async fn start_admin_pair(
    network: &TestNetwork,
    process_runtime: Arc<CoreProcessRuntime>,
    peer_acl: Option<Acl>,
) -> (Instance, Instance) {
    let manager_config = create_admin_config(
        "manager",
        Some(network.namespace("ns_adm")),
        PUBKEY_TEST_MANAGER_IPV4,
        "fd00::1/64",
    );
    let mut manager = Instance::new_with_process_runtime(manager_config, process_runtime.clone());
    manager.run().await.unwrap();

    let peer_config = create_admin_config(
        "peer",
        Some(network.namespace("ns_c1")),
        PUBKEY_TEST_PEER_IPV4,
        "fd00::2/64",
    );
    if let Some(acl) = peer_acl {
        peer_config.set_acl(Some(acl));
    }
    let mut peer = Instance::new_with_process_runtime(peer_config, process_runtime);
    peer.run().await.unwrap();

    peer.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    wait_direct_peer(
        &peer,
        manager.peer_id(),
        Duration::from_secs(10),
        "peer -> manager",
    )
    .await;
    (manager, peer)
}

async fn start_pubkey_credential_client(
    manager: &Instance,
    network: &TestNetwork,
    process_runtime: Arc<CoreProcessRuntime>,
    private_key: &x25519_dalek::StaticSecret,
) -> Instance {
    let network_name = manager
        .get_global_ctx()
        .get_network_identity()
        .network_name
        .clone();
    let client_config = build_credential_config(
        network_name,
        private_key,
        "credential-client",
        Some(network.namespace("ns_c2")),
        PUBKEY_TEST_CLIENT_IPV4,
        "fd00::3/64",
    );
    let mut client = Instance::new_with_process_runtime(client_config, process_runtime);
    client.run().await.unwrap();
    client.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    client
}

async fn wait_for_pubkey_credential_route(
    inst: &Instance,
    target_peer_id: u32,
    timeout: Duration,
    label: &str,
) {
    wait_for_condition_named(
        || async {
            inst.get_core_instance()
                .route_snapshots()
                .await
                .iter()
                .any(|route| route.peer_id == target_peer_id)
        },
        timeout,
        label,
    )
    .await;
}

async fn wait_for_pubkey_credential_mesh(
    network: &TestNetwork,
    manager: &Instance,
    peer: &Instance,
    client: &Instance,
) {
    wait_direct_peer(
        client,
        manager.peer_id(),
        Duration::from_secs(10),
        "credential client -> manager",
    )
    .await;
    let client_peer_id = client.peer_id();
    let peer_peer_id = peer.peer_id();
    wait_for_pubkey_credential_route(
        client,
        peer_peer_id,
        Duration::from_secs(10),
        "client route to peer",
    )
    .await;
    wait_for_pubkey_credential_route(
        peer,
        client_peer_id,
        Duration::from_secs(10),
        "peer route to client",
    )
    .await;
    wait_for_pubkey_credential_route(
        manager,
        client_peer_id,
        Duration::from_secs(10),
        "manager route to client",
    )
    .await;
    // The client -> peer ping proves both route directions are usable; on the
    // ACL topology it also proves the client's initial group membership is
    // effective because the peer's inbound chain defaults to Drop.
    wait_ping_reachability(
        network.namespace("ns_c2"),
        PUBKEY_TEST_PEER_IPV4,
        true,
        Duration::from_secs(10),
    )
    .await;
}

fn spawn_tcp_echo_server(
    namespace: String,
    port: u16,
    echoed_packets: Arc<AtomicU64>,
    ready: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let net_ns = NetNS::new(Some(namespace));
        let listener = net_ns
            .run_async(|| async {
                tokio::net::TcpListener::bind(("0.0.0.0", port))
                    .await
                    .expect("peer tcp echo listener should bind inside its namespace")
            })
            .await;
        ready.store(true, Ordering::SeqCst);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let echoed_packets = echoed_packets.clone();
            tokio::spawn(async move {
                let mut payload = [0u8; ECHO_PAYLOAD_LEN];
                loop {
                    if stream.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if stream.write_all(&payload).await.is_err() {
                        break;
                    }
                    echoed_packets.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    })
}

async fn wait_for_echo_listener_ready(ready: &AtomicBool, timeout: Duration) {
    wait_for_condition_named(
        || async { ready.load(Ordering::SeqCst) },
        timeout,
        "peer tcp echo listener ready",
    )
    .await;
}

async fn connect_echo_stream_from_client_ns(network: &TestNetwork) -> tokio::net::TcpStream {
    let client_net_ns = NetNS::new(Some(network.namespace("ns_c2").to_string()));
    client_net_ns
        .run_async(|| async {
            tokio::net::TcpStream::connect(ECHO_SERVER_ADDRESS)
                .await
                .expect("credential client should connect to peer echo server")
        })
        .await
}

#[derive(Debug)]
enum EchoProbeError {
    Timeout,
    Other(#[allow(dead_code)] String),
}

async fn tcp_echo_roundtrip(
    stream: &mut tokio::net::TcpStream,
    seq: u64,
    read_timeout: Duration,
) -> Result<(), EchoProbeError> {
    let mut payload = [0u8; ECHO_PAYLOAD_LEN];
    payload[..8].copy_from_slice(&seq.to_be_bytes());
    payload[8..].copy_from_slice(b"ws1test\0");
    if let Err(error) = stream.write_all(&payload).await {
        return Err(EchoProbeError::Other(format!(
            "echo write failed for seq {seq}: {error}"
        )));
    }
    let mut echoed = [0u8; ECHO_PAYLOAD_LEN];
    match tokio::time::timeout(read_timeout, stream.read_exact(&mut echoed)).await {
        Err(_) => Err(EchoProbeError::Timeout),
        Ok(Err(error)) => Err(EchoProbeError::Other(format!(
            "echo read failed for seq {seq}: {error}"
        ))),
        Ok(Ok(_)) => {
            if echoed == payload {
                Ok(())
            } else {
                Err(EchoProbeError::Other(format!(
                    "echo payload mismatch for seq {seq}: got {echoed:?}"
                )))
            }
        }
    }
}

fn stateful_group_a_inbound_acl() -> Acl {
    Acl {
        acl_v1: Some(AclV1 {
            chains: vec![Chain {
                name: "allow_group_a_stateful".to_string(),
                chain_type: ChainType::Inbound as i32,
                enabled: true,
                default_action: Action::Drop as i32,
                rules: vec![Rule {
                    name: "allow_group_a_stateful".to_string(),
                    priority: 100,
                    enabled: true,
                    action: Action::Allow as i32,
                    protocol: Protocol::Any as i32,
                    source_groups: vec!["group-a".to_string()],
                    stateful: true,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }),
    }
}

async fn direct_peer_conn_fingerprint(inst: &Instance, peer_id: u32) -> String {
    inst.get_core_instance()
        .peer_snapshots()
        .await
        .into_iter()
        .find(|peer| peer.peer_id == peer_id)
        .map(|peer| {
            let mut conn_ids = peer
                .directly_connected_conns
                .iter()
                .map(|conn_id| format!("{conn_id:?}"))
                .collect::<Vec<_>>();
            conn_ids.sort();
            conn_ids.join(",")
        })
        .unwrap_or_default()
}

fn group_trust_map_section(dump: &str) -> &str {
    let Some(key_index) = dump.find("group_trust_map:") else {
        return "";
    };
    let rest = &dump[key_index..];
    let Some(open_index) = rest.find('{') else {
        return "";
    };
    let from_open = &rest[open_index..];
    let mut depth = 0i32;
    for (index, ch) in from_open.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &from_open[..=index];
                }
            }
            _ => {}
        }
    }
    from_open
}

fn group_trust_map_has_group(dump: &str, group: &str) -> bool {
    group_trust_map_section(dump).contains(&format!("\"{group}\""))
}

async fn wait_for_group_trust_state(
    peer: &Instance,
    group: &str,
    expected_present: bool,
    timeout: Duration,
    label: &str,
) {
    wait_for_condition_named(
        || async {
            let dump = peer.get_core_instance().dump_route().await;
            group_trust_map_has_group(&dump, group) == expected_present
        },
        timeout,
        label,
    )
    .await;
}

#[derive(Default)]
struct ProbeServerCounters {
    accepted_conns: AtomicU64,
    received_frames: AtomicU64,
    echo_replies_sent: AtomicU64,
    pushes_sent: AtomicU64,
}

#[derive(Default)]
struct ProbeClientCounters {
    echo_replies_received: AtomicU64,
    server_pushes_received: AtomicU64,
    other_frames_received: AtomicU64,
}

fn build_client_probe_frame(seq: u64) -> [u8; ECHO_PAYLOAD_LEN] {
    let mut frame = [0u8; ECHO_PAYLOAD_LEN];
    frame[..4].copy_from_slice(CLIENT_PROBE_FRAME_PREFIX);
    frame[4..12].copy_from_slice(&seq.to_be_bytes());
    frame[12..].copy_from_slice(b"ws1t");
    frame
}

fn build_server_push_frame(seq: u64) -> [u8; ECHO_PAYLOAD_LEN] {
    let mut frame = [0u8; ECHO_PAYLOAD_LEN];
    frame[..4].copy_from_slice(SERVER_PUSH_FRAME_PREFIX);
    frame[4..12].copy_from_slice(&seq.to_be_bytes());
    frame[12..].copy_from_slice(b"push");
    frame
}

fn spawn_bidirectional_probe_server(
    namespace: String,
    port: u16,
    counters: Arc<ProbeServerCounters>,
    ready: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let net_ns = NetNS::new(Some(namespace));
        let listener = net_ns
            .run_async(|| async {
                tokio::net::TcpListener::bind(("0.0.0.0", port))
                    .await
                    .expect("probe tcp listener should bind inside its namespace")
            })
            .await;
        ready.store(true, Ordering::SeqCst);
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            counters.accepted_conns.fetch_add(1, Ordering::SeqCst);
            let counters = counters.clone();
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let (echo_tx, mut echo_rx) =
                    tokio::sync::mpsc::channel::<[u8; ECHO_PAYLOAD_LEN]>(64);
                let writer_counters = counters.clone();
                let writer_task = tokio::spawn(async move {
                    let mut push_seq = 1u64;
                    let mut ticker = tokio::time::interval(Duration::from_millis(200));
                    loop {
                        tokio::select! {
                            echoed = echo_rx.recv() => {
                                let Some(frame) = echoed else {
                                    break;
                                };
                                if writer.write_all(&frame).await.is_err() {
                                    break;
                                }
                                writer_counters
                                    .echo_replies_sent
                                    .fetch_add(1, Ordering::SeqCst);
                            }
                            _ = ticker.tick() => {
                                let frame = build_server_push_frame(push_seq);
                                if writer.write_all(&frame).await.is_err() {
                                    break;
                                }
                                writer_counters.pushes_sent.fetch_add(1, Ordering::SeqCst);
                                push_seq += 1;
                            }
                        }
                    }
                });
                let mut frame = [0u8; ECHO_PAYLOAD_LEN];
                loop {
                    if reader.read_exact(&mut frame).await.is_err() {
                        break;
                    }
                    counters.received_frames.fetch_add(1, Ordering::SeqCst);
                    if echo_tx.send(frame).await.is_err() {
                        break;
                    }
                }
                drop(echo_tx);
                let _ = writer_task.await;
            });
        }
    })
}

fn spawn_client_probe_reader(
    mut read_half: tokio::net::tcp::OwnedReadHalf,
    counters: Arc<ProbeClientCounters>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut frame = [0u8; ECHO_PAYLOAD_LEN];
        loop {
            if read_half.read_exact(&mut frame).await.is_err() {
                break;
            }
            if &frame[..4] == CLIENT_PROBE_FRAME_PREFIX {
                counters
                    .echo_replies_received
                    .fetch_add(1, Ordering::SeqCst);
            } else if &frame[..4] == SERVER_PUSH_FRAME_PREFIX {
                counters
                    .server_pushes_received
                    .fetch_add(1, Ordering::SeqCst);
            } else {
                counters
                    .other_frames_received
                    .fetch_add(1, Ordering::SeqCst);
            }
        }
    })
}

async fn try_connect_echo_stream_from_client_ns(
    network: &TestNetwork,
    timeout: Duration,
) -> Result<tokio::net::TcpStream, String> {
    let client_net_ns = NetNS::new(Some(network.namespace("ns_c2").to_string()));
    let connect_result = client_net_ns
        .run_async(|| async move {
            tokio::time::timeout(timeout, tokio::net::TcpStream::connect(ECHO_SERVER_ADDRESS)).await
        })
        .await;
    match connect_result {
        Err(_) => Err("TCP handshake timed out (SYN was not delivered)".to_string()),
        Ok(Err(error)) => Err(format!("TCP connect failed: {error}")),
        Ok(Ok(stream)) => Ok(stream),
    }
}

#[tokio::test]
async fn dynamic_pubkey_lease_smooth_renewal_keeps_tcp_stream_alive_past_expiry() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let (manager, peer) = start_admin_pair(&network, process_runtime.clone(), None).await;
    let manager_peer_id = manager.peer_id();
    let peer_peer_id = peer.peer_id();

    let client_private = random_x25519_secret();
    let client_public_key = x25519_public_key_bytes(&client_private);
    let lease_id = "smooth-renewal-lease";
    let lease_groups = vec!["group-a".to_string(), "group-b".to_string()];
    let original_expiry_unix = unix_now_secs() + SMOOTH_RENEWAL_INITIAL_TTL_SECS;
    assert!(
        register_dynamic_pubkey_lease(
            &manager,
            lease_id,
            client_public_key,
            lease_groups.clone(),
            original_expiry_unix,
        )
        .expect("initial dynamic pubkey lease registration must succeed"),
        "registering a new dynamic pubkey lease must report a change"
    );
    let initial_snapshot =
        credential_snapshot(&manager, lease_id).expect("registered lease must be listed");
    assert_eq!(
        initial_snapshot.source,
        CredentialSource::DynamicPubkeyLease
    );
    assert_eq!(initial_snapshot.expiry_unix, original_expiry_unix);
    assert_eq!(initial_snapshot.groups, lease_groups);

    let client =
        start_pubkey_credential_client(&manager, &network, process_runtime, &client_private).await;
    wait_for_pubkey_credential_mesh(&network, &manager, &peer, &client).await;

    let echoed_packets = Arc::new(AtomicU64::new(0));
    let echo_ready = Arc::new(AtomicBool::new(false));
    let echo_server = spawn_tcp_echo_server(
        network.namespace("ns_c1").to_string(),
        ECHO_LISTEN_PORT,
        echoed_packets.clone(),
        echo_ready.clone(),
    );
    wait_for_echo_listener_ready(&echo_ready, Duration::from_secs(5)).await;

    let mut stream = connect_echo_stream_from_client_ns(&network).await;
    let mut seq = 1u64;
    tcp_echo_roundtrip(&mut stream, seq, Duration::from_secs(2))
        .await
        .expect("initial tcp echo roundtrip over the credential tunnel must succeed");
    seq += 1;

    // Keep the established TCP stream active until the renewal window opens.
    // Renew at least 3 seconds before the original expiry so the lease never
    // lapses while traffic is flowing.
    let renew_at_unix = original_expiry_unix - 3;
    while unix_now_secs() < renew_at_unix {
        tcp_echo_roundtrip(&mut stream, seq, Duration::from_secs(2))
            .await
            .expect("tcp echo roundtrip before the renewal window must succeed");
        seq += 1;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let renewed_expiry_unix = unix_now_secs() + SMOOTH_RENEWAL_RENEWED_TTL_SECS;
    assert!(
        renewed_expiry_unix > original_expiry_unix,
        "renewed expiry {renewed_expiry_unix} must extend past original expiry {original_expiry_unix}"
    );
    let conn_fingerprint_before_renewal =
        direct_peer_conn_fingerprint(&client, manager_peer_id).await;
    assert!(
        !conn_fingerprint_before_renewal.is_empty(),
        "credential client must have an established direct PeerConn to the admin"
    );
    let renewal_started = std::time::Instant::now();
    assert!(
        renew_dynamic_pubkey_lease(
            &manager,
            lease_id,
            client_public_key,
            lease_groups.clone(),
            renewed_expiry_unix,
        )
        .expect("in-place dynamic pubkey lease renewal must succeed"),
        "renewing expiry_unix in place must report a change"
    );

    // Continuously exchange packets on the existing stream across the renewal,
    // the OSPF propagation, and past the original expiry. The marker is the
    // renewed expiry observed in the peer's synced route info for the admin.
    let renewed_expiry_marker = format!("expiry_unix: {renewed_expiry_unix}");
    let marker = renewed_expiry_marker.as_str();
    let mut ospf_convergence_ms: Option<u128> = None;
    let mut packets_after_expiry = 0u64;
    loop {
        let before_exchange_unix = unix_now_secs();
        tcp_echo_roundtrip(&mut stream, seq, Duration::from_secs(2))
            .await
            .unwrap_or_else(|error| {
                panic!("tcp stream on seq {seq} broke across credential renewal/expiry: {error:?}")
            });
        seq += 1;
        if before_exchange_unix >= original_expiry_unix {
            packets_after_expiry += 1;
        }

        if ospf_convergence_ms.is_none() {
            let dump = peer.get_core_instance().dump_route().await;
            if dump.contains(marker) {
                let convergence_ms = renewal_started.elapsed().as_millis();
                println!(
                    "[ws1-tests] smooth renewal OSPF convergence latency: {convergence_ms} ms"
                );
                ospf_convergence_ms = Some(convergence_ms);
            }
        }

        // No PeerConn drop and no route loss while traffic keeps flowing.
        assert!(
            client
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&manager_peer_id),
            "credential client lost its direct PeerConn to the admin"
        );
        assert!(
            peer.get_core_instance()
                .connected_peers()
                .await
                .contains(&manager_peer_id),
            "peer lost its direct PeerConn to the admin"
        );
        assert!(
            client
                .get_core_instance()
                .route_snapshots()
                .await
                .iter()
                .any(|route| route.peer_id == peer_peer_id),
            "credential client lost its route to the peer"
        );

        let now_unix = unix_now_secs();
        if ospf_convergence_ms.is_some()
            && now_unix >= original_expiry_unix + SMOOTH_RENEWAL_POST_EXPIRY_SECS
            && packets_after_expiry >= 2
        {
            break;
        }
        assert!(
            renewal_started.elapsed() < Duration::from_secs(15),
            "renewal traffic loop exceeded 15s (ospf_converged={}, packets_after_expiry={packets_after_expiry})",
            ospf_convergence_ms.is_some(),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let ospf_convergence_ms = ospf_convergence_ms.unwrap_or_else(|| {
        panic!("peer never observed the renewed credential expiry in its OSPF route info")
    });
    println!(
        "[ws1-tests] smooth renewal converged in {ospf_convergence_ms} ms; packets after original expiry: {packets_after_expiry}; echoed total: {}",
        echoed_packets.load(Ordering::SeqCst)
    );
    assert!(
        ospf_convergence_ms <= 10_000,
        "OSPF convergence for the renewed credential took {ospf_convergence_ms} ms (limit 10000 ms)"
    );
    assert!(
        packets_after_expiry >= 2,
        "expected at least 2 echoed packets after the original expiry_unix, got {packets_after_expiry}"
    );

    let renewed_snapshot =
        credential_snapshot(&manager, lease_id).expect("renewed lease must still be listed");
    assert_eq!(
        renewed_snapshot.source,
        CredentialSource::DynamicPubkeyLease
    );
    assert_eq!(renewed_snapshot.expiry_unix, renewed_expiry_unix);
    assert_eq!(renewed_snapshot.groups, lease_groups);

    // Re-submitting identical lease fields through renewal must be a no-op.
    assert!(
        !renew_dynamic_pubkey_lease(
            &manager,
            lease_id,
            client_public_key,
            lease_groups,
            renewed_expiry_unix,
        )
        .expect("identical dynamic pubkey lease renewal must succeed"),
        "identical lease renewal must report no change"
    );
    let conn_fingerprint_after_renewal =
        direct_peer_conn_fingerprint(&client, manager_peer_id).await;
    assert_eq!(
        conn_fingerprint_before_renewal, conn_fingerprint_after_renewal,
        "smooth renewal must not drop or recreate the client's PeerConn to the admin"
    );
    println!(
        "[ws1-tests] smooth renewal PeerConn preserved: {}",
        conn_fingerprint_after_renewal
    );

    drop(stream);
    echo_server.abort();
    drop_insts(vec![manager, peer, client]).await;
}

#[tokio::test]
async fn override2_empirical_stateful_acl_group_shrinkage_measurement() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();

    let (manager, peer) = start_admin_pair(
        &network,
        process_runtime.clone(),
        Some(stateful_group_a_inbound_acl()),
    )
    .await;

    let lease_id = "override2-group-shrinkage-lease";
    let client_private = random_x25519_secret();
    let client_public_key = x25519_public_key_bytes(&client_private);
    let expiry_unix = unix_now_secs() + 3600;
    assert!(
        register_dynamic_pubkey_lease(
            &manager,
            lease_id,
            client_public_key,
            vec!["group-a".to_string(), "group-b".to_string()],
            expiry_unix,
        )
        .expect("Override 2 dynamic pubkey lease registration must succeed"),
        "registering the Override 2 lease must report a change"
    );
    let initial_snapshot =
        credential_snapshot(&manager, lease_id).expect("Override 2 lease must be listed");
    assert_eq!(
        initial_snapshot.source,
        CredentialSource::DynamicPubkeyLease
    );
    assert_eq!(
        initial_snapshot.groups,
        vec!["group-a".to_string(), "group-b".to_string()]
    );

    // The credential client is built by `build_credential_config`, which sets
    // no group_secret and no static peer group memberships. `group-a` therefore
    // comes exclusively from the dynamic pubkey lease grant.
    let client =
        start_pubkey_credential_client(&manager, &network, process_runtime, &client_private).await;
    wait_for_pubkey_credential_mesh(&network, &manager, &peer, &client).await;

    wait_for_group_trust_state(
        &peer,
        "group-a",
        true,
        Duration::from_secs(10),
        "peer OSPF group trust includes lease-granted group-a",
    )
    .await;
    wait_for_group_trust_state(
        &peer,
        "group-b",
        true,
        Duration::from_secs(10),
        "peer OSPF group trust includes lease-granted group-b",
    )
    .await;

    let server_counters = Arc::new(ProbeServerCounters::default());
    let probe_ready = Arc::new(AtomicBool::new(false));
    let probe_server = spawn_bidirectional_probe_server(
        network.namespace("ns_c1").to_string(),
        ECHO_LISTEN_PORT,
        server_counters.clone(),
        probe_ready.clone(),
    );
    wait_for_echo_listener_ready(&probe_ready, Duration::from_secs(5)).await;

    let stream = connect_echo_stream_from_client_ns(&network).await;
    let (reader_half, mut writer_half) = stream.into_split();
    let client_counters = Arc::new(ProbeClientCounters::default());
    let client_reader = spawn_client_probe_reader(reader_half, client_counters.clone());

    writer_half
        .write_all(&build_client_probe_frame(1))
        .await
        .expect("initial client probe frame should be written to the established stream");
    wait_for_condition_named(
        || async {
            server_counters.received_frames.load(Ordering::SeqCst) >= 1
                && client_counters.echo_replies_received.load(Ordering::SeqCst) >= 1
                && client_counters
                    .server_pushes_received
                    .load(Ordering::SeqCst)
                    >= 1
        },
        Duration::from_secs(5),
        "bidirectional probe traffic before group removal",
    )
    .await;
    assert_eq!(
        server_counters.accepted_conns.load(Ordering::SeqCst),
        1,
        "exactly one established probe connection should exist before group removal"
    );

    let removal_started = std::time::Instant::now();
    assert!(
        renew_dynamic_pubkey_lease(
            &manager,
            lease_id,
            client_public_key,
            vec!["group-b".to_string()],
            expiry_unix,
        )
        .expect("Override 2 renewal removing group-a must succeed"),
        "removing group-a from the active dynamic pubkey lease must report a change"
    );

    wait_for_group_trust_state(
        &peer,
        "group-a",
        false,
        Duration::from_secs(15),
        "peer OSPF group trust drops group-a after renewal",
    )
    .await;
    let ospf_group_update_convergence_ms = removal_started.elapsed().as_millis();
    wait_for_group_trust_state(
        &peer,
        "group-b",
        true,
        Duration::from_secs(2),
        "peer OSPF group trust retains group-b after renewal",
    )
    .await;

    let renewed_snapshot =
        credential_snapshot(&manager, lease_id).expect("renewed lease must still be listed");
    assert_eq!(renewed_snapshot.groups, vec!["group-b".to_string()]);
    assert_eq!(renewed_snapshot.expiry_unix, expiry_unix);

    // (b) A newly initiated connection after group-a removal must be blocked.
    let accepted_before_new_attempt = server_counters.accepted_conns.load(Ordering::SeqCst);
    let mut new_connection_usable = false;
    let new_connection_detail =
        match try_connect_echo_stream_from_client_ns(&network, Duration::from_secs(3)).await {
            Err(reason) => reason,
            Ok(mut new_stream) => {
                let frame = build_client_probe_frame(0xfeed);
                let mut reply = [0u8; ECHO_PAYLOAD_LEN];
                let echo_result = tokio::time::timeout(Duration::from_secs(1), async {
                    new_stream.write_all(&frame).await?;
                    new_stream.read_exact(&mut reply).await?;
                    Ok::<(), std::io::Error>(())
                })
                .await;
                new_connection_usable = matches!(echo_result, Ok(Ok(()))) && reply == frame;
                format!("TCP connect established; probe usable={new_connection_usable}")
            }
        };
    let accepted_after_new_attempt = server_counters.accepted_conns.load(Ordering::SeqCst);
    let new_attempt_accept_delta =
        accepted_after_new_attempt.saturating_sub(accepted_before_new_attempt);
    assert!(
        !new_connection_usable && new_attempt_accept_delta == 0,
        "newly initiated connection after group-a removal must be blocked: detail={new_connection_detail}, accepted_delta={new_attempt_accept_delta}"
    );
    let new_connection_blocked = !new_connection_usable && new_attempt_accept_delta == 0;

    // (c-forward) Existing established TCP stream, client -> server direction.
    let forward_before = server_counters.received_frames.load(Ordering::SeqCst);
    for seq in 100u64..105u64 {
        writer_half
            .write_all(&build_client_probe_frame(seq))
            .await
            .expect("local write on existing established stream must still succeed");
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let forward_after = server_counters.received_frames.load(Ordering::SeqCst);
    let forward_delivered_delta = forward_after.saturating_sub(forward_before);
    let forward_observation = if forward_delivered_delta > 0 {
        "DELIVERED"
    } else {
        "BLOCKED"
    };

    // (c-reverse) Existing established TCP stream, server -> client direction.
    let pushes_sent_before = server_counters.pushes_sent.load(Ordering::SeqCst);
    let pushes_received_before = client_counters
        .server_pushes_received
        .load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let pushes_sent_after = server_counters.pushes_sent.load(Ordering::SeqCst);
    let pushes_received_after = client_counters
        .server_pushes_received
        .load(Ordering::SeqCst);
    let pushes_sent_delta = pushes_sent_after.saturating_sub(pushes_sent_before);
    let pushes_received_delta = pushes_received_after.saturating_sub(pushes_received_before);
    let reverse_observation = if pushes_received_delta > 0 {
        "DELIVERED"
    } else {
        "BLOCKED"
    };

    assert!(
        ospf_group_update_convergence_ms <= 15_000,
        "OSPF group update convergence took {ospf_group_update_convergence_ms} ms"
    );
    println!(
        "==================== WS1 OVERRIDE 2 EMPIRICAL GROUP-SHRINKAGE REPORT ===================="
    );
    println!("lease_id: {lease_id}");
    println!("test_node_static_group_secret: NONE (group-a granted ONLY via dynamic pubkey lease)");
    println!("groups_before_renewal: [group-a, group-b]");
    println!("groups_after_renewal: [group-b]");
    println!("(a) ospf_group_update_convergence_latency_ms: {ospf_group_update_convergence_ms}");
    println!(
        "(b) newly_initiated_connection_after_removal: blocked={new_connection_blocked} accepted_delta={new_attempt_accept_delta} detail={new_connection_detail}"
    );
    println!(
        "(c-forward) existing_established_tcp_client_to_server: observed={forward_observation} frames_delivered_delta={forward_delivered_delta}"
    );
    println!(
        "(c-reverse) existing_established_tcp_server_to_client: observed={reverse_observation} pushes_received_delta={pushes_received_delta} pushes_sent_delta={pushes_sent_delta}"
    );
    println!(
        "note: PR1 leaves easytier-core/src/peers/acl/ untouched per Override 1.4; existing-stream forward/reverse outcomes are recorded empirically and only newly initiated connection blocking is asserted per Override 2."
    );
    println!("==================== END WS1 OVERRIDE 2 EMPIRICAL REPORT ====================");

    drop(writer_half);
    client_reader.abort();
    probe_server.abort();
    drop_insts(vec![manager, peer, client]).await;
}

#[tokio::test]
async fn late_renew_after_revoke_or_expiry_is_rejected_and_never_resurrects() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();
    let now = unix_now_secs();

    let temp_dir = tempfile::tempdir().unwrap();
    let credential_file = temp_dir.path().join("late-renew.json");
    let admin_config = create_admin_config(
        "late-renew-admin",
        Some(network.namespace("ns_adm")),
        PUBKEY_TEST_MANAGER_IPV4,
        "fd00::1/64",
    );
    admin_config.set_credential_file(Some(credential_file.clone()));
    let mut admin = Instance::new_with_process_runtime(admin_config, process_runtime);
    admin.run().await.unwrap();
    let core = admin.get_core_instance();

    // --- Revoked lease: late renew must error and stay out of memory + disk. ---
    let revoked_private = random_x25519_secret();
    let revoked_public = x25519_public_key_bytes(&revoked_private);
    let revoked_expiry = now + 3600;
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "late-revoke-lease",
            revoked_public,
            vec!["group-a".to_string()],
            revoked_expiry,
        )
        .expect("registering the lease to be revoked must succeed"),
        "registering late-revoke-lease must report a change"
    );
    assert!(
        credential_snapshot(&admin, "late-revoke-lease").is_some(),
        "late-revoke-lease must be active before revocation"
    );
    let persisted_before_revoke: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    assert!(
        persisted_before_revoke.get("late-revoke-lease").is_some(),
        "late-revoke-lease must be persisted before revocation"
    );

    assert!(
        core.revoke_credential("late-revoke-lease")
            .expect("revoking late-revoke-lease must succeed"),
        "revoking an active lease must report a change"
    );
    assert!(
        credential_snapshot(&admin, "late-revoke-lease").is_none(),
        "late-revoke-lease must disappear from active snapshots after revocation"
    );
    let persisted_after_revoke: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    assert!(
        persisted_after_revoke.get("late-revoke-lease").is_none(),
        "revocation must remove late-revoke-lease from the persisted credential file"
    );

    let late_revoked_expiry = unix_now_secs() + 3600;
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "late-revoke-lease",
        revoked_public,
        vec!["group-b".to_string()],
        late_revoked_expiry,
    )
    .expect_err("late renewal of a revoked lease must fail");
    assert_eq!(
        err.to_string(),
        "credential_id late-revoke-lease does not exist or has been revoked and cannot be renewed"
    );
    assert!(
        credential_snapshot(&admin, "late-revoke-lease").is_none(),
        "late renew must NEVER resurrect a revoked lease in memory"
    );
    let persisted_after_late_revoke_renew: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    assert!(
        persisted_after_late_revoke_renew
            .get("late-revoke-lease")
            .is_none(),
        "late renew must NEVER resurrect a revoked lease on disk"
    );

    // --- Expired lease: late renew must error and leave the stale entry untouched. ---
    let expired_private = random_x25519_secret();
    let expired_public = x25519_public_key_bytes(&expired_private);
    let expired_expiry = unix_now_secs() + 2;
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "late-expired-lease",
            expired_public,
            vec!["group-a".to_string()],
            expired_expiry,
        )
        .expect("registering the short-lived lease must succeed while expiry is in the future"),
        "registering late-expired-lease must report a change"
    );
    let persisted_before_expiry: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    assert!(
        persisted_before_expiry.get("late-expired-lease").is_some(),
        "late-expired-lease must be persisted before expiry"
    );

    while unix_now_secs() <= expired_expiry + 1 {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        credential_snapshot(&admin, "late-expired-lease").is_none(),
        "expired lease must not be listed in active snapshots"
    );

    let late_expired_expiry = unix_now_secs() + 3600;
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "late-expired-lease",
        expired_public,
        vec!["group-b".to_string()],
        late_expired_expiry,
    )
    .expect_err("late renewal of an expired lease must fail");
    let message = err.to_string();
    assert!(
        message == "credential_id late-expired-lease has expired and cannot be renewed"
            || message
                == "credential_id late-expired-lease does not exist or has been revoked and cannot be renewed",
        "late renewal of an expired lease must return an explicit rejection, got: {message}"
    );
    assert!(
        credential_snapshot(&admin, "late-expired-lease").is_none(),
        "late renew must NEVER resurrect an expired lease in memory"
    );
    let persisted_after_late_expired_renew: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    if let Some(stale_entry) = persisted_after_late_expired_renew.get("late-expired-lease") {
        // If the background expiry sweep has not pruned the entry yet, the
        // rejected renew must have left the stale entry completely untouched.
        assert_eq!(
            stale_entry
                .get("expiry_unix")
                .and_then(|value| value.as_i64()),
            Some(expired_expiry),
            "rejected late renew must not update the persisted expiry_unix"
        );
        assert_eq!(
            stale_entry
                .get("groups")
                .and_then(|value| value.as_array())
                .map(|groups| groups
                    .iter()
                    .filter_map(|group| group.as_str())
                    .collect::<Vec<_>>()),
            Some(vec!["group-a"]),
            "rejected late renew must not update the persisted groups"
        );
    }

    // A subsequent valid registration prunes expired base entries and persists
    // the pruned state; the expired lease must remain gone.
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "prune-trigger-lease",
            random_public_key(),
            vec!["group-c".to_string()],
            unix_now_secs() + 3600,
        )
        .expect("registering a fresh lease after expiry must succeed"),
        "registering prune-trigger-lease must report a change"
    );
    assert!(
        credential_snapshot(&admin, "late-expired-lease").is_none(),
        "expired lease must stay absent after storage pruning"
    );
    let persisted_after_prune: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    assert!(
        persisted_after_prune.get("late-expired-lease").is_none(),
        "pruning must remove the expired lease from disk"
    );
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "late-expired-lease",
        expired_public,
        vec!["group-b".to_string()],
        unix_now_secs() + 3600,
    )
    .expect_err("late renewal after expiry pruning must still fail");
    assert_eq!(
        err.to_string(),
        "credential_id late-expired-lease does not exist or has been revoked and cannot be renewed"
    );

    drop_insts(vec![admin]).await;
}

#[tokio::test]
async fn pubkey_credential_register_renew_and_generate_contracts() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();
    let now = unix_now_secs();

    let admin_config = create_admin_config(
        "contract-admin",
        Some(network.namespace("ns_adm")),
        PUBKEY_TEST_MANAGER_IPV4,
        "fd00::1/64",
    );
    admin_config.set_managed_credentials(vec![managed_credential_entry(
        "managed-a",
        [1u8; 32],
        vec!["managed-group".to_string()],
        now + 3600,
    )]);
    let mut admin = Instance::new_with_process_runtime(admin_config, process_runtime);
    admin.run().await.unwrap();
    let core = admin.get_core_instance();

    // A ConfigManaged credential_id cannot be overwritten by a dynamic lease.
    let err = register_dynamic_pubkey_lease(
        &admin,
        "managed-a",
        random_public_key(),
        vec!["group-a".to_string()],
        now + 3600,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id managed-a is managed by configuration"
    );

    // A secret-backed LocalGenerated credential_id cannot become a lease.
    let generated = core
        .generate_credential(CredentialCreateOptions {
            groups: vec!["group-a".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(600),
            credential_id: Some("local-secret-id".to_string()),
            reusable: true,
        })
        .expect("generate_credential with an explicit id must succeed");
    assert_eq!(generated.credential_id, "local-secret-id");
    let err = register_dynamic_pubkey_lease(
        &admin,
        "local-secret-id",
        random_public_key(),
        vec!["group-a".to_string()],
        now + 3600,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id local-secret-id is owned by a secret-backed credential"
    );

    // Dynamic pubkey leases: create, unchanged no-op, and changed renewal.
    let lease_a_private = random_x25519_secret();
    let lease_a_public = x25519_public_key_bytes(&lease_a_private);
    let lease_expiry = now + 3600;
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "lease-a",
            lease_a_public,
            vec!["group-a".to_string()],
            lease_expiry,
        )
        .unwrap(),
        "new lease-a must report a change"
    );
    assert!(
        !register_dynamic_pubkey_lease(
            &admin,
            "lease-a",
            lease_a_public,
            vec!["group-a".to_string()],
            lease_expiry,
        )
        .unwrap(),
        "unchanged lease-a upsert must report no change"
    );
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "lease-a",
            lease_a_public,
            vec!["group-a".to_string()],
            lease_expiry + 60,
        )
        .unwrap(),
        "changed lease-a expiry must report a change"
    );

    // RenewPubkeyCredential is strict renew-only: managed, local-secret-backed,
    // nonexistent and pubkey-mismatched targets must all be rejected.
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "managed-a",
        [1u8; 32],
        vec!["managed-group".to_string()],
        lease_expiry,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id managed-a is managed by configuration and cannot be renewed"
    );
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "local-secret-id",
        random_public_key(),
        vec!["group-a".to_string()],
        lease_expiry,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id local-secret-id is owned by a secret-backed credential and cannot be renewed"
    );
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "missing-lease",
        random_public_key(),
        vec!["group-a".to_string()],
        lease_expiry,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id missing-lease does not exist or has been revoked and cannot be renewed"
    );
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "lease-a",
        random_public_key(),
        vec!["group-a".to_string()],
        lease_expiry + 120,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id lease-a public_key does not match the active lease"
    );

    // The same public key cannot be bound to another credential_id.
    let err = register_dynamic_pubkey_lease(
        &admin,
        "lease-b",
        lease_a_public,
        vec!["group-b".to_string()],
        lease_expiry,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential public key is already bound to another active credential_id"
    );

    // Empty credential_id is rejected.
    let err = register_dynamic_pubkey_lease(
        &admin,
        "",
        random_public_key(),
        vec!["group-a".to_string()],
        lease_expiry,
    )
    .unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("credential"),
        "empty credential_id rejection should mention the credential id: {err}"
    );

    // All-zero public key is rejected.
    let err = register_dynamic_pubkey_lease(
        &admin,
        "zero-pubkey-lease",
        [0u8; 32],
        vec!["group-a".to_string()],
        lease_expiry,
    )
    .unwrap_err();
    let message = err.to_string().to_lowercase();
    assert!(
        message.contains("pubkey")
            || message.contains("public_key")
            || message.contains("public key"),
        "all-zero public key rejection should mention the public key: {message}"
    );

    // expiry_unix must be in the future and must not be i64::MAX.
    for (index, (label, expiry)) in [
        ("expiry equal to now", now),
        ("expiry in the past", now - 60),
        ("expiry at i64::MAX", i64::MAX),
    ]
    .into_iter()
    .enumerate()
    {
        let err = register_dynamic_pubkey_lease(
            &admin,
            &format!("bad-expiry-{index}"),
            random_public_key(),
            vec!["group-a".to_string()],
            expiry,
        )
        .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("expiry"),
            "{label} rejection should mention expiry: {err}"
        );
    }

    // GenerateCredential must fail clearly on a pubkey-only credential_id.
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "pubkey-only-id",
            random_public_key(),
            vec!["group-b".to_string()],
            lease_expiry,
        )
        .unwrap(),
        "pubkey-only lease must report a change"
    );
    let err = core
        .generate_credential(CredentialCreateOptions {
            groups: vec!["group-b".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(600),
            credential_id: Some("pubkey-only-id".to_string()),
            reusable: true,
        })
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id pubkey-only-id is a pubkey-only credential and has no stored secret"
    );

    // The legacy secret upsert path refuses dynamic pubkey lease IDs.
    let err = core
        .upsert_credential(CredentialUpsertOptions {
            credential_id: "lease-a".to_string(),
            credential_secret: BASE64_STANDARD.encode([9u8; 32]),
            groups: vec!["group-a".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            expiry_unix: lease_expiry + 60,
            reusable: false,
        })
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "credential_id lease-a is owned by a dynamic pubkey lease"
    );

    // Snapshot sources reflect the three credential origins.
    let snapshots = core.credential_snapshots();
    let managed_info = snapshots
        .iter()
        .find(|info| info.credential_id == "managed-a")
        .expect("managed-a must be listed");
    assert_eq!(managed_info.source, CredentialSource::ConfigManaged);
    let local_info = snapshots
        .iter()
        .find(|info| info.credential_id == "local-secret-id")
        .expect("local-secret-id must be listed");
    assert_eq!(local_info.source, CredentialSource::LocalGenerated);
    let lease_info = snapshots
        .iter()
        .find(|info| info.credential_id == "lease-a")
        .expect("lease-a must be listed");
    assert_eq!(lease_info.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(lease_info.expiry_unix, lease_expiry + 60);
    let pubkey_only_info = snapshots
        .iter()
        .find(|info| info.credential_id == "pubkey-only-id")
        .expect("pubkey-only-id must be listed");
    assert_eq!(
        pubkey_only_info.source,
        CredentialSource::DynamicPubkeyLease
    );

    drop_insts(vec![admin]).await;
}

#[tokio::test]
async fn managed_credentials_hot_reload_preserves_dynamic_pubkey_leases() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();
    let now = unix_now_secs();

    let admin_config = create_admin_config(
        "reload-admin",
        Some(network.namespace("ns_adm")),
        PUBKEY_TEST_MANAGER_IPV4,
        "fd00::1/64",
    );
    admin_config.set_managed_credentials(vec![managed_credential_entry(
        "managed-a",
        [1u8; 32],
        vec!["managed-group-a".to_string()],
        now + 3600,
    )]);
    let mut admin = Instance::new_with_process_runtime(admin_config, process_runtime);
    admin.run().await.unwrap();
    let core = admin.get_core_instance();

    let lease_private = random_x25519_secret();
    let lease_public = x25519_public_key_bytes(&lease_private);
    let lease_expiry = now + 3600;
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "lease-1",
            lease_public,
            vec!["group-a".to_string()],
            lease_expiry,
        )
        .unwrap(),
        "registering lease-1 must report a change"
    );

    let initial_lease = credential_snapshot(&admin, "lease-1").expect("lease-1 snapshot");
    assert_eq!(initial_lease.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(initial_lease.groups, vec!["group-a".to_string()]);
    assert_eq!(initial_lease.expiry_unix, lease_expiry);
    let initial_managed = credential_snapshot(&admin, "managed-a").expect("managed-a snapshot");
    assert_eq!(initial_managed.source, CredentialSource::ConfigManaged);

    // Hot-reload replaces managed-a with managed-b; the dynamic lease must stay
    // untouched in its own origin domain.
    let managed_b = managed_credential_patch_entry(
        "managed-b",
        BASE64_STANDARD.encode([2u8; 32]),
        vec!["managed-group-b".to_string()],
        now + 3600,
    );
    admin
        .get_config_patcher()
        .apply_patch(managed_credentials_patch(vec![managed_b]))
        .await
        .expect("managed credential hot reload must succeed");

    assert!(
        credential_snapshot(&admin, "managed-a").is_none(),
        "managed-a must be removed by the hot reload"
    );
    let reloaded_managed = credential_snapshot(&admin, "managed-b").expect("managed-b snapshot");
    assert_eq!(reloaded_managed.source, CredentialSource::ConfigManaged);
    assert_eq!(reloaded_managed.groups, vec!["managed-group-b".to_string()]);
    let preserved_lease =
        credential_snapshot(&admin, "lease-1").expect("lease-1 must survive the hot reload");
    assert_eq!(preserved_lease.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(preserved_lease.expiry_unix, lease_expiry);
    assert_eq!(preserved_lease.groups, vec!["group-a".to_string()]);

    // A managed reload must not claim a credential_id owned by the file/leases.
    let conflicting_id = managed_credentials_patch(vec![managed_credential_patch_entry(
        "lease-1",
        BASE64_STANDARD.encode([3u8; 32]),
        vec!["managed-group-c".to_string()],
        now + 3600,
    )]);
    let err = admin
        .get_config_patcher()
        .apply_patch(conflicting_id)
        .await
        .expect_err("managed reload colliding with a lease credential_id must be rejected");
    assert_eq!(
        err.to_string(),
        "credential_id lease-1 is already owned by the credential file"
    );

    // A managed reload must not reuse a public key already bound to a lease.
    let conflicting_pubkey = managed_credentials_patch(vec![managed_credential_patch_entry(
        "managed-conflict",
        BASE64_STANDARD.encode(*lease_private.as_bytes()),
        vec!["managed-group-c".to_string()],
        now + 3600,
    )]);
    let err = admin
        .get_config_patcher()
        .apply_patch(conflicting_pubkey)
        .await
        .expect_err("managed reload colliding with a lease public key must be rejected");
    assert_eq!(
        err.to_string(),
        "credential public key is already registered"
    );

    // Rejected reloads must leave the previous runtime credential state intact.
    let after_conflicts_lease =
        credential_snapshot(&admin, "lease-1").expect("lease-1 must remain after rejected reloads");
    assert_eq!(
        after_conflicts_lease.source,
        CredentialSource::DynamicPubkeyLease
    );
    assert!(
        credential_snapshot(&admin, "managed-b").is_some(),
        "managed-b must remain after rejected reloads"
    );
    assert!(
        credential_snapshot(&admin, "managed-conflict").is_none(),
        "rejected managed reload must not install its entries"
    );
    assert!(
        credential_snapshot(&admin, "managed-a").is_none(),
        "managed-a must not be resurrected by rejected reloads"
    );
    let _ = core;

    drop_insts(vec![admin]).await;
}

#[tokio::test]
async fn far_future_safe_expiry_and_domain_isolation_persist_across_reload() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();
    let now = unix_now_secs();

    let temp_dir = tempfile::tempdir().unwrap();
    let credential_file = temp_dir.path().join("far-future-credentials.json");

    let far_private = random_x25519_secret();
    let far_public = x25519_public_key_bytes(&far_private);
    let far_groups = vec!["group-a".to_string(), "group-b".to_string()];

    let managed_secret_bytes = [7u8; 32];
    let managed_private = x25519_dalek::StaticSecret::from(managed_secret_bytes);
    let managed_public = x25519_public_key_bytes(&managed_private);

    let admin_config = create_admin_config(
        "far-future-admin",
        Some(network.namespace("ns_adm")),
        PUBKEY_TEST_MANAGER_IPV4,
        "fd00::1/64",
    );
    admin_config.set_managed_credentials(vec![managed_credential_entry(
        "managed-stay",
        managed_secret_bytes,
        vec!["managed-group".to_string()],
        now + 3600,
    )]);
    admin_config.set_credential_file(Some(credential_file.clone()));
    let mut admin = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin.run().await.unwrap();

    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "far-future-lease",
            far_public,
            far_groups.clone(),
            FAR_FUTURE_SAFE_EXPIRY_UNIX,
        )
        .expect("expiry_unix 253402300799 is below i64::MAX and must be accepted"),
        "registering far-future-lease must report a change"
    );
    let initial_lease =
        credential_snapshot(&admin, "far-future-lease").expect("far-future-lease snapshot");
    assert_eq!(initial_lease.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(initial_lease.expiry_unix, FAR_FUTURE_SAFE_EXPIRY_UNIX);
    assert_eq!(initial_lease.groups, far_groups);

    // Managed configuration domain isolation: the managed credential_id and its
    // public key cannot be claimed by a dynamic lease or renewed as one.
    let err = register_dynamic_pubkey_lease(
        &admin,
        "managed-stay",
        random_public_key(),
        vec!["group-a".to_string()],
        now + 3600,
    )
    .expect_err("dynamic lease must not overwrite a managed credential_id");
    assert_eq!(
        err.to_string(),
        "credential_id managed-stay is managed by configuration"
    );
    let err = renew_dynamic_pubkey_lease(
        &admin,
        "managed-stay",
        managed_public,
        vec!["managed-group".to_string()],
        now + 3600,
    )
    .expect_err("renew must not operate on a managed credential_id");
    assert_eq!(
        err.to_string(),
        "credential_id managed-stay is managed by configuration and cannot be renewed"
    );
    let err = register_dynamic_pubkey_lease(
        &admin,
        "far-future-other",
        managed_public,
        vec!["group-a".to_string()],
        FAR_FUTURE_SAFE_EXPIRY_UNIX,
    )
    .expect_err("dynamic lease must not reuse a managed credential public key");
    assert_eq!(
        err.to_string(),
        "credential public key is already bound to another active credential_id"
    );
    let managed_info =
        credential_snapshot(&admin, "managed-stay").expect("managed-stay must remain active");
    assert_eq!(managed_info.source, CredentialSource::ConfigManaged);

    let persisted_before_reload: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    let persisted_lease = persisted_before_reload
        .get("far-future-lease")
        .expect("far-future-lease must be persisted to disk");
    assert_eq!(
        persisted_lease
            .get("expiry_unix")
            .and_then(|value| value.as_i64()),
        Some(FAR_FUTURE_SAFE_EXPIRY_UNIX),
        "far-future expiry must round-trip through JSON persistence"
    );
    assert!(
        persisted_lease.get("secret").is_none(),
        "far-future pubkey lease must remain pubkey-only on disk"
    );
    assert_eq!(
        persisted_lease
            .get("source")
            .and_then(|value| value.as_str()),
        Some("dynamic_pubkey_lease")
    );

    drop_insts(vec![admin]).await;

    let reloaded_config = create_admin_config(
        "far-future-admin-reloaded",
        Some(network.namespace("ns_adm")),
        PUBKEY_TEST_MANAGER_IPV4,
        "fd00::1/64",
    );
    reloaded_config.set_managed_credentials(vec![managed_credential_entry(
        "managed-stay",
        managed_secret_bytes,
        vec!["managed-group".to_string()],
        now + 3600,
    )]);
    reloaded_config.set_credential_file(Some(credential_file.clone()));
    let mut reloaded = Instance::new_with_process_runtime(reloaded_config, process_runtime);
    reloaded.run().await.unwrap();

    let reloaded_lease = credential_snapshot(&reloaded, "far-future-lease")
        .expect("far-future-lease must survive a credential-file reload");
    assert_eq!(reloaded_lease.source, CredentialSource::DynamicPubkeyLease);
    assert_eq!(reloaded_lease.expiry_unix, FAR_FUTURE_SAFE_EXPIRY_UNIX);
    assert_eq!(reloaded_lease.groups, far_groups);
    let reloaded_managed = credential_snapshot(&reloaded, "managed-stay")
        .expect("managed-stay must remain installed after reload");
    assert_eq!(reloaded_managed.source, CredentialSource::ConfigManaged);

    // Far-future expiry is also safe on the renew path: identical renewal is a
    // no-op, while i64::MAX remains rejected.
    assert!(
        !renew_dynamic_pubkey_lease(
            &reloaded,
            "far-future-lease",
            far_public,
            far_groups,
            FAR_FUTURE_SAFE_EXPIRY_UNIX,
        )
        .expect("renewing a far-future lease with identical fields must succeed"),
        "identical far-future renewal must report no change"
    );
    let err = register_dynamic_pubkey_lease(
        &reloaded,
        "max-expiry-lease",
        random_public_key(),
        vec!["group-a".to_string()],
        i64::MAX,
    )
    .expect_err("expiry_unix i64::MAX must be rejected");
    assert_eq!(err.to_string(), "expiry_unix must be finite (< i64::MAX)");

    drop_insts(vec![reloaded]).await;
}

#[tokio::test]
async fn credential_file_legacy_json_backward_compat_and_lease_persistence() {
    let network = prepare_credential_network();
    let process_runtime = CoreProcessRuntime::new();
    let now = unix_now_secs();

    let legacy_private = random_x25519_secret();
    let legacy_secret = BASE64_STANDARD.encode(legacy_private.as_bytes());
    let legacy_pubkey = BASE64_STANDARD.encode(x25519_public_key_bytes(&legacy_private));
    let file_lease_private = random_x25519_secret();
    let file_lease_pubkey = BASE64_STANDARD.encode(x25519_public_key_bytes(&file_lease_private));
    let legacy_expiry = now + 3600;
    let file_lease_expiry = now + 1800;

    // Backward-compatible credential file: a legacy secret entry without a
    // `source` field, and a pubkey-only entry that omits `secret`.
    let legacy_file = serde_json::json!({
        "legacy-secret": {
            "pubkey": legacy_pubkey,
            "secret": legacy_secret,
            "groups": ["legacy-group"],
            "allow_relay": false,
            "allowed_proxy_cidrs": [],
            "reusable": true,
            "expiry_unix": legacy_expiry,
            "created_at_unix": now - 120
        },
        "legacy-pubkey-lease": {
            "pubkey": file_lease_pubkey,
            "groups": ["group-a", "group-b"],
            "allow_relay": false,
            "allowed_proxy_cidrs": [],
            "reusable": false,
            "expiry_unix": file_lease_expiry,
            "created_at_unix": now - 60
        }
    });
    let temp_dir = tempfile::tempdir().unwrap();
    let credential_file = temp_dir.path().join("credentials.json");
    std::fs::write(
        &credential_file,
        serde_json::to_string_pretty(&legacy_file).unwrap(),
    )
    .unwrap();

    let admin_config = create_admin_config(
        "file-admin",
        Some(network.namespace("ns_adm")),
        PUBKEY_TEST_MANAGER_IPV4,
        "fd00::1/64",
    );
    admin_config.set_credential_file(Some(credential_file.clone()));
    let mut admin = Instance::new_with_process_runtime(admin_config, process_runtime.clone());
    admin.run().await.unwrap();

    // Legacy entries load with effective sources derived from their shape.
    let legacy_secret_info =
        credential_snapshot(&admin, "legacy-secret").expect("legacy-secret must load");
    assert_eq!(legacy_secret_info.source, CredentialSource::LocalGenerated);
    assert_eq!(legacy_secret_info.groups, vec!["legacy-group".to_string()]);
    assert_eq!(legacy_secret_info.expiry_unix, legacy_expiry);
    assert_eq!(legacy_secret_info.reusable, Some(true));
    let legacy_lease_info =
        credential_snapshot(&admin, "legacy-pubkey-lease").expect("legacy-pubkey-lease must load");
    assert_eq!(
        legacy_lease_info.source,
        CredentialSource::DynamicPubkeyLease
    );
    assert_eq!(
        legacy_lease_info.groups,
        vec!["group-a".to_string(), "group-b".to_string()]
    );
    assert_eq!(legacy_lease_info.expiry_unix, file_lease_expiry);
    assert_eq!(legacy_lease_info.reusable, Some(false));

    // The loaded legacy secret credential must still authenticate.
    let network_name = admin
        .get_global_ctx()
        .get_network_identity()
        .network_name
        .clone();
    let client_config = build_credential_config(
        network_name,
        &legacy_private,
        "file-client",
        Some(network.namespace("ns_c2")),
        PUBKEY_TEST_CLIENT_IPV4,
        "fd00::3/64",
    );
    let mut client = Instance::new_with_process_runtime(client_config, process_runtime);
    client.run().await.unwrap();
    client.add_connector_url("tcp://10.1.1.1:11010".parse().unwrap());
    wait_direct_peer(
        &client,
        admin.peer_id(),
        Duration::from_secs(10),
        "file-client -> file-admin",
    )
    .await;
    wait_ping_reachability(
        network.namespace("ns_adm"),
        PUBKEY_TEST_CLIENT_IPV4,
        true,
        Duration::from_secs(10),
    )
    .await;

    // New dynamic leases persist as pubkey-only entries (no stored secret).
    let api_lease_private = random_x25519_secret();
    let api_lease_public = x25519_public_key_bytes(&api_lease_private);
    let api_lease_pubkey = BASE64_STANDARD.encode(api_lease_public);
    let api_lease_expiry = now + 1200;
    assert!(
        register_dynamic_pubkey_lease(
            &admin,
            "api-dynamic-lease",
            api_lease_public,
            vec!["group-a".to_string()],
            api_lease_expiry,
        )
        .expect("api lease upsert on a credential-file admin must succeed"),
        "registering api-dynamic-lease must report a change"
    );
    let persisted_snapshot =
        credential_snapshot(&admin, "api-dynamic-lease").expect("api-dynamic-lease must be listed");
    assert_eq!(
        persisted_snapshot.source,
        CredentialSource::DynamicPubkeyLease
    );
    assert_eq!(persisted_snapshot.expiry_unix, api_lease_expiry);

    let persisted: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credential_file).unwrap()).unwrap();
    let api_entry = persisted
        .get("api-dynamic-lease")
        .expect("api-dynamic-lease must be persisted to the credential file");
    assert!(
        api_entry.get("secret").is_none(),
        "pubkey-only lease must not persist a secret field: {api_entry}"
    );
    assert_eq!(
        api_entry.get("pubkey").and_then(|v| v.as_str()),
        Some(api_lease_pubkey.as_str())
    );
    assert_eq!(
        api_entry.get("source").and_then(|v| v.as_str()),
        Some("dynamic_pubkey_lease")
    );
    assert_eq!(
        api_entry.get("expiry_unix").and_then(|v| v.as_i64()),
        Some(api_lease_expiry)
    );
    assert_eq!(
        api_entry
            .get("groups")
            .and_then(|v| v.as_array())
            .map(|groups| groups.iter().filter_map(|g| g.as_str()).collect::<Vec<_>>()),
        Some(vec!["group-a"])
    );

    // Legacy entries survive the rewrite unchanged in their essential fields.
    let legacy_secret_entry = persisted
        .get("legacy-secret")
        .expect("legacy-secret must remain in the credential file");
    assert_eq!(
        legacy_secret_entry.get("secret").and_then(|v| v.as_str()),
        Some(legacy_secret.as_str())
    );
    assert_eq!(
        legacy_secret_entry.get("pubkey").and_then(|v| v.as_str()),
        Some(legacy_pubkey.as_str())
    );
    assert_eq!(
        legacy_secret_entry
            .get("expiry_unix")
            .and_then(|v| v.as_i64()),
        Some(legacy_expiry)
    );
    let legacy_lease_entry = persisted
        .get("legacy-pubkey-lease")
        .expect("legacy-pubkey-lease must remain in the credential file");
    assert!(
        legacy_lease_entry.get("secret").is_none(),
        "legacy pubkey-only entry must stay without a secret field: {legacy_lease_entry}"
    );
    assert_eq!(
        legacy_lease_entry.get("pubkey").and_then(|v| v.as_str()),
        Some(file_lease_pubkey.as_str())
    );
    assert_eq!(
        legacy_lease_entry
            .get("expiry_unix")
            .and_then(|v| v.as_i64()),
        Some(file_lease_expiry)
    );

    drop_insts(vec![admin, client]).await;
}
