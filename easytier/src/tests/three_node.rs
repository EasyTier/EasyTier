#![allow(clippy::too_many_arguments)]

use core::panic;
use std::{
    future::Future,
    sync::{Arc, atomic::AtomicU32},
    time::Duration,
};

#[cfg(feature = "wireguard")]
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use easytier_core::{
    connectivity::protocol::raw::TunnelDialer,
    foundation::stats::{LabelSet, LabelType, MetricName, MetricSnapshot},
    process_runtime::CoreProcessRuntime,
    socket::SocketListener,
    tunnel::Tunnel,
};
use rand::{Rng, rngs::OsRng};
use tokio::{net::UdpSocket, task::JoinSet};
use x25519_dalek::StaticSecret;

use super::network::TestNetwork;
use super::*;

// TODO: 需要加一个单测，确保 socks5 + exit node == self || proxy_cidr == 0.0.0.0/0 时，可以实现出口节点的能力。

use crate::{
    common::{
        config::{ConfigLoader, NetworkIdentity, PortForwardRule, TomlConfigLoader},
        netns::{NetNS, ROOT_NETNS_NAME},
    },
    instance::config::test_runtime_instance_config,
    instance::test_instance::TestInstance as Instance,
    proto::{
        api::instance::TcpProxyEntryTransportType,
        common::{CompressionAlgoPb, SecureModeConfig},
        rpc::standalone::{
            RuntimeRpcDialer, RuntimeRpcListener, runtime_rpc_dialer, runtime_rpc_listener,
            runtime_udp_tunnel_dialer, runtime_udp_tunnel_listener,
        },
    },
    tunnel::common::tests::{
        _tunnel_bench_netns, _tunnel_pingpong_netns_with_timeout, wait_for_condition,
        wait_for_condition_named,
    },
};

fn metric_value(metrics: &[MetricSnapshot], name: MetricName, labels: &LabelSet) -> Option<u64> {
    metrics
        .iter()
        .find(|metric| metric.name == name && metric.labels == *labels)
        .map(|metric| metric.value)
}

fn core_tcp_listener(url: url::Url) -> RuntimeRpcListener {
    let addr = url
        .socket_addrs(|| Some(11010))
        .expect("test TCP listener URL should resolve")
        .into_iter()
        .next()
        .expect("test TCP listener URL should have an address");
    runtime_rpc_listener(addr)
}

fn core_tcp_dialer(url: url::Url) -> RuntimeRpcDialer {
    runtime_rpc_dialer(url)
}

fn core_udp_listener(url: url::Url) -> impl SocketListener<Accepted = Box<dyn Tunnel>> + Sync {
    let addr = url
        .socket_addrs(|| Some(11010))
        .expect("test UDP listener URL should resolve")
        .into_iter()
        .next()
        .expect("test UDP listener URL should have an address");
    runtime_udp_tunnel_listener(url, addr)
}

fn core_udp_dialer(url: url::Url) -> impl TunnelDialer {
    runtime_udp_tunnel_dialer(url)
}

async fn reload_instance_acl(inst: &Instance, acl: Option<&crate::proto::acl::Acl>) {
    let mut config = test_runtime_instance_config(&inst.get_global_ctx());
    config.services.acl = easytier_core::config::peers::AclRuleConfig {
        acl: acl.cloned(),
        ..Default::default()
    };
    inst.get_core_instance()
        .update_runtime_config(config)
        .await
        .unwrap();
}

async fn set_foreign_network_refresh_interval(inst: &Instance, seconds: u64) {
    let mut config = test_runtime_instance_config(&inst.get_global_ctx());
    Arc::make_mut(&mut config.peer).ospf_update_my_foreign_network_interval_sec = seconds;
    inst.get_core_instance()
        .update_runtime_config(config)
        .await
        .unwrap();
}

#[cfg(feature = "wireguard")]
use crate::{
    common::config::{VpnPortalClientConfig, VpnPortalConfig},
    vpn_portal::wireguard::test_wireguard_keys,
};

#[cfg(feature = "wireguard")]
use easytier_core::gateway::vpn_portal::PortalClientState;
#[cfg(feature = "wireguard")]
use easytier_proto::api::{
    config::{ConfigPatchAction, InstanceConfigPatch, VpnPortalClientPatch},
    manage::VpnPortalClientConfig as VpnPortalClientConfigPb,
};

fn prepare_linux_namespaces() -> TestNetwork {
    let mut network = TestNetwork::new();

    network.create_namespace("net_a", "10.1.1.1/24", "fd11::1/64");
    network.create_namespace("net_b", "10.1.1.2/24", "fd11::2/64");
    network.create_namespace("net_c", "10.1.2.3/24", "fd12::3/64");
    network.create_namespace("net_d", "10.1.2.4/24", "fd12::4/64");
    network.create_namespace("net_e", "10.1.1.3/24", "fd11::3/64");
    network.create_namespace("net_f", "10.1.2.5/24", "fd12::5/64");

    network.create_bridge("br_a");
    network.create_bridge("br_b");

    network.add_to_bridge("br_a", "net_a");
    network.add_to_bridge("br_a", "net_b");
    network.add_to_bridge("br_a", "net_e");
    network.add_to_bridge("br_b", "net_c");
    network.add_to_bridge("br_b", "net_d");
    network.add_to_bridge("br_b", "net_f");
    network
}

pub fn get_inst_config(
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
        "wg://0.0.0.0:11011".parse().unwrap(),
        "ws://0.0.0.0:11011".parse().unwrap(),
        "wss://0.0.0.0:11012".parse().unwrap(),
    ]);
    config.set_socks5_portal(Some("socks5://0.0.0.0:12345".parse().unwrap()));
    config
}

pub async fn init_three_node(network: &TestNetwork, proto: &str) -> Vec<Instance> {
    init_three_node_with_process_runtime(network, proto, CoreProcessRuntime::new()).await
}

async fn init_three_node_with_process_runtime(
    network: &TestNetwork,
    proto: &str,
    process_runtime: Arc<CoreProcessRuntime>,
) -> Vec<Instance> {
    init_three_node_ex_with_inst3(
        network,
        proto,
        |cfg| cfg,
        false,
        network.namespace("net_c"),
        "10.144.144.3",
        "fd00::3/64",
        process_runtime,
    )
    .await
}

async fn init_three_node_ex_with_inst3<F: Fn(TomlConfigLoader) -> TomlConfigLoader>(
    network: &TestNetwork,
    proto: &str,
    cfg_cb: F,
    use_public_server: bool,
    inst3_ns: &str,
    inst3_ipv4: &str,
    inst3_ipv6: &str,
    process_runtime: Arc<CoreProcessRuntime>,
) -> Vec<Instance> {
    let mut inst1 = Instance::new_with_process_runtime(
        cfg_cb(get_inst_config(
            "inst1",
            Some(network.namespace("net_a")),
            "10.144.144.1",
            "fd00::1/64",
        )),
        process_runtime.clone(),
    );
    let mut inst2 = Instance::new_with_process_runtime(
        cfg_cb(get_inst_config(
            "inst2",
            Some(network.namespace("net_b")),
            "10.144.144.2",
            "fd00::2/64",
        )),
        process_runtime.clone(),
    );
    let mut inst3 = Instance::new_with_process_runtime(
        cfg_cb(get_inst_config(
            "inst3",
            Some(inst3_ns),
            inst3_ipv4,
            inst3_ipv6,
        )),
        process_runtime.clone(),
    );

    inst1.run().await.unwrap();
    inst2.run().await.unwrap();
    inst3.run().await.unwrap();

    if proto == "tcp" {
        inst1.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());
    } else if proto == "udp" {
        inst1.add_connector_url("udp://10.1.1.2:11010".parse().unwrap());
    } else if proto == "wg" {
        #[cfg(feature = "wireguard")]
        inst1.add_connector_url("wg://10.1.1.2:11011".parse().unwrap());
    } else if proto == "ws" {
        #[cfg(feature = "websocket")]
        inst1.add_connector_url("ws://10.1.1.2:11011".parse().unwrap());
    } else if proto == "wss" {
        #[cfg(feature = "websocket")]
        inst1.add_connector_url("wss://10.1.1.2:11012".parse().unwrap());
    }

    inst3.add_connector_url(inst2.ring_listener_url());

    // wait inst2 have two route.
    wait_for_condition(
        || async {
            if !use_public_server {
                inst2.get_core_instance().route_snapshots().await.len() == 2
            } else {
                inst2
                    .get_core_instance()
                    .foreign_network_snapshots(false)
                    .await
                    .len()
                    == 1
            }
        },
        Duration::from_secs(5),
    )
    .await;

    wait_for_condition(
        || async {
            let routes = inst1.get_core_instance().route_snapshots().await;
            println!("routes: {:?}", routes);
            routes.len() == 2
        },
        Duration::from_secs(5),
    )
    .await;

    wait_for_condition(
        || async {
            let routes = inst3.get_core_instance().route_snapshots().await;
            println!("routes: {:?}", routes);
            routes.len() == 2
        },
        Duration::from_secs(5),
    )
    .await;

    vec![inst1, inst2, inst3]
}

pub async fn init_three_node_ex<F: Fn(TomlConfigLoader) -> TomlConfigLoader>(
    network: &TestNetwork,
    proto: &str,
    cfg_cb: F,
    use_public_server: bool,
) -> Vec<Instance> {
    init_three_node_ex_with_inst3(
        network,
        proto,
        cfg_cb,
        use_public_server,
        network.namespace("net_c"),
        "10.144.144.3",
        "fd00::3/64",
        CoreProcessRuntime::new(),
    )
    .await
}

async fn init_lazy_p2p_three_node_ex<F: Fn(TomlConfigLoader) -> TomlConfigLoader>(
    network: &TestNetwork,
    proto: &str,
    cfg_cb: F,
) -> Vec<Instance> {
    init_three_node_ex_with_inst3(
        network,
        proto,
        cfg_cb,
        false,
        network.namespace("net_e"),
        "10.144.144.3",
        "fd00::3/64",
        CoreProcessRuntime::new(),
    )
    .await
}

pub async fn drop_insts(insts: Vec<Instance>) {
    let mut set = JoinSet::new();
    for mut inst in insts {
        set.spawn(async move {
            inst.clear_resources().await;
            let core = Arc::downgrade(&inst.get_core_instance());
            drop(inst);
            let now = std::time::Instant::now();
            while now.elapsed().as_secs() < 5 && core.strong_count() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }

            debug_assert_eq!(core.strong_count(), 0, "CoreInstance should be dropped");
        });
    }
    while set.join_next().await.is_some() {}
}

async fn ping_test(from_netns: &str, target_ip: &str, payload_size: Option<usize>) -> bool {
    let _g = NetNS::new(Some(ROOT_NETNS_NAME.to_owned())).guard();
    let code = tokio::process::Command::new("ip")
        .args([
            "netns",
            "exec",
            from_netns,
            "ping",
            "-c",
            "1",
            "-s",
            payload_size.unwrap_or(56).to_string().as_str(),
            "-W",
            "1",
            target_ip.to_string().as_str(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .unwrap();
    code.code().unwrap() == 0
}

async fn ping6_test(from_netns: &str, target_ip: &str, payload_size: Option<usize>) -> bool {
    let _g = NetNS::new(Some(ROOT_NETNS_NAME.to_owned())).guard();
    let code = tokio::process::Command::new("ip")
        .args([
            "netns",
            "exec",
            from_netns,
            "ping6",
            "-c",
            "1",
            "-s",
            payload_size.unwrap_or(56).to_string().as_str(),
            "-W",
            "1",
            target_ip.to_string().as_str(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .unwrap();
    code.code().unwrap() == 0
}

fn run_cmd(program: &str, args: &[&str]) {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {:?} failed: stdout={}, stderr={}",
        program,
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_cmd_output(program: &str, args: &[&str]) -> String {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {:?} failed: stdout={}, stderr={}",
        program,
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn run_ip(args: &[&str]) {
    run_cmd("ip", args);
}

fn run_ip_in_ns(ns: &str, args: &[&str]) {
    let mut cmd = vec!["netns", "exec", ns, "ip"];
    cmd.extend_from_slice(args);
    run_cmd("ip", &cmd);
}

fn run_ip_in_ns_output(ns: &str, args: &[&str]) -> String {
    let mut cmd = vec!["netns", "exec", ns, "ip"];
    cmd.extend_from_slice(args);
    run_cmd_output("ip", &cmd)
}

fn run_sysctl_in_ns(ns: &str, assignment: &str) {
    run_cmd("ip", &["netns", "exec", ns, "sysctl", "-qw", assignment]);
}

fn connect_ns_to_bridge(ns: &str, guest_if: &str, host_if: &str, bridge: &str) {
    let temporary_guest = format!("{}g", host_if);
    run_ip(&[
        "link",
        "add",
        host_if,
        "type",
        "veth",
        "peer",
        "name",
        &temporary_guest,
    ]);
    run_ip(&["link", "set", &temporary_guest, "netns", ns]);
    run_ip_in_ns(ns, &["link", "set", &temporary_guest, "name", guest_if]);
    run_ip(&["link", "set", host_if, "up"]);
    run_cmd("brctl", &["addif", bridge, host_if]);
    run_ip(&["netns", "exec", ns, "ip", "link", "set", guest_if, "up"]);
}

struct PublicIpv6Lab {
    network: TestNetwork,
    #[cfg(feature = "tun")]
    shared_virtual_nic_registry: crate::instance::shared_virtual_nic::ArcSharedVirtualNicRegistry,
}

#[derive(Clone, Copy)]
enum PublicIpv6LabTopology {
    DelegatedPrefix,
    OnLinkPrefix,
}

impl PublicIpv6Lab {
    const PROVIDER_NS: &'static str = "net_a";
    const CLIENT_NS: &'static str = "net_b";
    const UPSTREAM_NS: &'static str = "net_pubgw";
    const SERVER_NS: &'static str = "net_pubsrv";
    const WAN_BRIDGE: &'static str = "br_pubwan";
    const SERVER_BRIDGE: &'static str = "br_pubsrv";
    const PROVIDER_TUN: &'static str = "etpubv6p";
    const CLIENT_TUN: &'static str = "etpubv6c";
    const PROVIDER_PREFIX: &'static str = "2001:db8:100::/64";
    const PROVIDER_DEFAULT_FROM: &'static str = "2001:db8:100::/64";
    const PROVIDER_WAN_ADDR: &'static str = "2001:db8:ffff:1::2/64";
    const UPSTREAM_WAN_ADDR: &'static str = "2001:db8:ffff:1::1/64";
    const ON_LINK_PROVIDER_WAN_ADDR: &'static str = "2001:db8:100::2/64";
    const ON_LINK_UPSTREAM_WAN_ADDR: &'static str = "2001:db8:100::1/64";
    const UPSTREAM_SERVER_ADDR: &'static str = "2001:db8:ffff:2::1/64";
    const SERVER_ADDR: &'static str = "2001:db8:ffff:2::100/64";
    const SERVER_IP: &'static str = "2001:db8:ffff:2::100";

    fn setup_with_topology(topology: PublicIpv6LabTopology) -> Self {
        let mut network = prepare_linux_namespaces();
        network.create_empty_namespace(Self::UPSTREAM_NS);
        network.create_empty_namespace(Self::SERVER_NS);
        network.create_bridge(Self::WAN_BRIDGE);
        network.create_bridge(Self::SERVER_BRIDGE);
        for link in [
            "veth_pubwan_p",
            "veth_pubwan_u",
            "veth_pubsrv_u",
            "veth_pubsrv_s",
        ] {
            network.add_link(link);
        }

        connect_ns_to_bridge(
            network.namespace(Self::PROVIDER_NS),
            "pubwan0",
            network.link("veth_pubwan_p"),
            network.link(Self::WAN_BRIDGE),
        );
        connect_ns_to_bridge(
            network.namespace(Self::UPSTREAM_NS),
            "upwan0",
            network.link("veth_pubwan_u"),
            network.link(Self::WAN_BRIDGE),
        );
        connect_ns_to_bridge(
            network.namespace(Self::UPSTREAM_NS),
            "upsrv0",
            network.link("veth_pubsrv_u"),
            network.link(Self::SERVER_BRIDGE),
        );
        connect_ns_to_bridge(
            network.namespace(Self::SERVER_NS),
            "srv0",
            network.link("veth_pubsrv_s"),
            network.link(Self::SERVER_BRIDGE),
        );

        let (provider_wan_addr, upstream_wan_addr) = match topology {
            PublicIpv6LabTopology::DelegatedPrefix => {
                (Self::PROVIDER_WAN_ADDR, Self::UPSTREAM_WAN_ADDR)
            }
            PublicIpv6LabTopology::OnLinkPrefix => (
                Self::ON_LINK_PROVIDER_WAN_ADDR,
                Self::ON_LINK_UPSTREAM_WAN_ADDR,
            ),
        };

        run_ip_in_ns(
            network.namespace(Self::PROVIDER_NS),
            &["addr", "add", provider_wan_addr, "dev", "pubwan0"],
        );
        run_ip_in_ns(
            network.namespace(Self::UPSTREAM_NS),
            &["addr", "add", upstream_wan_addr, "dev", "upwan0"],
        );
        run_ip_in_ns(
            network.namespace(Self::UPSTREAM_NS),
            &["addr", "add", Self::UPSTREAM_SERVER_ADDR, "dev", "upsrv0"],
        );
        run_ip_in_ns(
            network.namespace(Self::SERVER_NS),
            &["addr", "add", Self::SERVER_ADDR, "dev", "srv0"],
        );

        match topology {
            PublicIpv6LabTopology::DelegatedPrefix => {
                run_ip_in_ns(
                    network.namespace(Self::PROVIDER_NS),
                    &["link", "add", "pubprefix0", "type", "dummy"],
                );
                run_ip_in_ns(
                    network.namespace(Self::PROVIDER_NS),
                    &["link", "set", "pubprefix0", "up"],
                );
                run_ip_in_ns(
                    network.namespace(Self::PROVIDER_NS),
                    &[
                        "-6",
                        "route",
                        "add",
                        Self::PROVIDER_PREFIX,
                        "dev",
                        "pubprefix0",
                    ],
                );
                run_ip_in_ns(
                    network.namespace(Self::PROVIDER_NS),
                    &[
                        "-6",
                        "route",
                        "add",
                        "default",
                        "from",
                        Self::PROVIDER_DEFAULT_FROM,
                        "via",
                        "2001:db8:ffff:1::1",
                        "dev",
                        "pubwan0",
                    ],
                );
            }
            PublicIpv6LabTopology::OnLinkPrefix => {
                run_ip_in_ns(
                    network.namespace(Self::PROVIDER_NS),
                    &[
                        "-6",
                        "route",
                        "add",
                        "default",
                        "via",
                        "2001:db8:100::1",
                        "dev",
                        "pubwan0",
                    ],
                );
            }
        }

        run_ip_in_ns(
            network.namespace(Self::SERVER_NS),
            &[
                "-6",
                "route",
                "add",
                "default",
                "via",
                "2001:db8:ffff:2::1",
                "dev",
                "srv0",
            ],
        );
        if matches!(topology, PublicIpv6LabTopology::DelegatedPrefix) {
            run_ip_in_ns(
                network.namespace(Self::UPSTREAM_NS),
                &[
                    "-6",
                    "route",
                    "add",
                    Self::PROVIDER_PREFIX,
                    "via",
                    "2001:db8:ffff:1::2",
                    "dev",
                    "upwan0",
                ],
            );
        }

        run_sysctl_in_ns(
            network.namespace(Self::PROVIDER_NS),
            "net.ipv6.conf.all.forwarding=1",
        );
        run_sysctl_in_ns(
            network.namespace(Self::UPSTREAM_NS),
            "net.ipv6.conf.all.forwarding=1",
        );

        Self {
            network,
            #[cfg(feature = "tun")]
            shared_virtual_nic_registry: Instance::new_shared_virtual_nic_registry(),
        }
    }

    fn new_instance(
        &self,
        config: TomlConfigLoader,
        process_runtime: Arc<CoreProcessRuntime>,
    ) -> Instance {
        // Reconnect through the same registry, as NativeInstanceFactory does,
        // so old member cleanup and new registration share the TUN owner.
        #[cfg(feature = "tun")]
        {
            Instance::new_with_process_runtime_and_shared_virtual_nic_registry(
                config,
                process_runtime,
                self.shared_virtual_nic_registry.clone(),
            )
        }
        #[cfg(not(feature = "tun"))]
        Instance::new_with_process_runtime(config, process_runtime)
    }
}

fn get_public_ipv6_config(
    inst_name: &str,
    netns: &str,
    ipv4: &str,
    dev_name: &str,
    inst_id: uuid::Uuid,
) -> TomlConfigLoader {
    let config = get_inst_config(inst_name, Some(netns), ipv4, "fd00::1/64");
    config.set_id(inst_id);
    config.set_ipv6(None);
    config.set_socks5_portal(None);
    config.set_network_identity(NetworkIdentity {
        network_name: "public_ipv6_auto_addr_test".to_string(),
        network_secret: Some("public_ipv6_auto_addr_secret".to_string()),
        network_secret_digest: None,
    });
    config.set_listeners(vec!["tcp://0.0.0.0:11010".parse().unwrap()]);
    let mut flags = config.get_flags();
    flags.dev_name = dev_name.to_string();
    config.set_flags(flags);
    config
}

async fn init_public_ipv6_two_node(
    client_inst_id: uuid::Uuid,
) -> (PublicIpv6Lab, Arc<CoreProcessRuntime>, Instance, Instance) {
    init_public_ipv6_two_node_with_topology(client_inst_id, PublicIpv6LabTopology::DelegatedPrefix)
        .await
}

async fn init_public_ipv6_two_node_with_topology(
    client_inst_id: uuid::Uuid,
    topology: PublicIpv6LabTopology,
) -> (PublicIpv6Lab, Arc<CoreProcessRuntime>, Instance, Instance) {
    let lab = PublicIpv6Lab::setup_with_topology(topology);
    let process_runtime = CoreProcessRuntime::new();

    let provider_cfg = get_public_ipv6_config(
        "provider_public_ipv6",
        lab.network.namespace(PublicIpv6Lab::PROVIDER_NS),
        "10.144.144.1",
        PublicIpv6Lab::PROVIDER_TUN,
        uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
    );
    provider_cfg.set_ipv6_public_addr_provider(true);

    let client_cfg = get_public_ipv6_config(
        "client_public_ipv6",
        lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
        "10.144.144.2",
        PublicIpv6Lab::CLIENT_TUN,
        client_inst_id,
    );
    client_cfg.set_ipv6_public_addr_auto(true);

    let mut provider = lab.new_instance(provider_cfg, process_runtime.clone());
    let mut client = lab.new_instance(client_cfg, process_runtime.clone());

    provider.run().await.unwrap();
    client.run().await.unwrap();

    provider.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

    wait_for_condition(
        || async {
            provider.get_core_instance().route_snapshots().await.len() == 1
                && client.get_core_instance().route_snapshots().await.len() == 1
        },
        Duration::from_secs(8),
    )
    .await;

    (lab, process_runtime, provider, client)
}

async fn wait_for_public_ipv6_addr(inst: &Instance) -> cidr::Ipv6Inet {
    wait_for_condition(
        || async {
            inst.get_core_instance()
                .packet_plane()
                .public_ipv6_addr()
                .await
                .is_some()
        },
        Duration::from_secs(10),
    )
    .await;
    inst.get_core_instance()
        .packet_plane()
        .public_ipv6_addr()
        .await
        .unwrap()
}

async fn wait_for_public_ipv6_route(inst: &Instance, target: cidr::Ipv6Inet) {
    wait_for_condition(
        || async {
            inst.get_core_instance()
                .packet_plane()
                .public_ipv6_routes()
                .await
                .contains(&target)
        },
        Duration::from_secs(10),
    )
    .await;
}

fn route_exists_in_ns(ns: &str, needle: &str) -> bool {
    run_ip_in_ns_output(ns, &["-6", "route", "show"])
        .lines()
        .any(|line| line.contains(needle))
}

fn addr_exists_in_ns(ns: &str, dev: &str, needle: &str) -> bool {
    run_ip_in_ns_output(ns, &["-6", "addr", "show", "dev", dev]).contains(needle)
}

fn ndp_proxy_exists_in_ns(ns: &str, dev: &str, addr: std::net::Ipv6Addr) -> bool {
    let addr = addr.to_string();
    run_ip_in_ns_output(ns, &["-6", "neigh", "show", "proxy", "dev", dev])
        .lines()
        .any(|line| line.split_whitespace().next() == Some(addr.as_str()))
}

#[tokio::test]
#[serial_test::serial]
pub async fn public_ipv6_auto_addr_end_to_end() {
    let client_id = uuid::Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
    let (lab, _process_runtime, provider, client) = init_public_ipv6_two_node(client_id).await;

    wait_for_condition(
        || async {
            provider
                .get_core_instance()
                .node_snapshot()
                .await
                .ipv6_public_addr_prefix
                == Some(PublicIpv6Lab::PROVIDER_PREFIX.parse().unwrap())
        },
        Duration::from_secs(10),
    )
    .await;

    let leased = wait_for_public_ipv6_addr(&client).await;
    wait_for_public_ipv6_route(&provider, leased).await;

    assert_eq!(
        provider
            .get_global_ctx()
            .config
            .get_ipv6_public_addr_prefix(),
        None
    );
    assert_eq!(
        provider
            .get_core_instance()
            .node_snapshot()
            .await
            .ipv6_public_addr_prefix,
        Some(PublicIpv6Lab::PROVIDER_PREFIX.parse().unwrap())
    );
    let provider_prefix = PublicIpv6Lab::PROVIDER_PREFIX
        .parse::<cidr::Ipv6Cidr>()
        .unwrap();
    assert_eq!(
        provider
            .get_core_instance()
            .node_snapshot()
            .await
            .ipv6_public_addr_prefix,
        Some(
            cidr::Ipv6Inet::new(
                provider_prefix.first_address(),
                provider_prefix.network_length()
            )
            .unwrap()
        )
    );
    let provider_info = provider.get_core_instance().local_public_ipv6_info().await;
    let client_peer_id = client.get_core_instance().node_snapshot().await.peer_id;
    assert_eq!(
        provider_info.provider_prefix,
        Some(
            cidr::Ipv6Inet::new(
                provider_prefix.first_address(),
                provider_prefix.network_length()
            )
            .unwrap()
            .into()
        )
    );
    assert_eq!(provider_info.provider_leases.len(), 1);
    assert_eq!(provider_info.provider_leases[0].peer_id, client_peer_id);
    assert_eq!(
        provider_info.provider_leases[0].inst_id,
        client_id.to_string()
    );
    assert_eq!(
        provider_info.provider_leases[0].leased_addr,
        Some(leased.into())
    );
    assert!(
        leased.address().segments()[0] & 0xfe00 != 0xfc00,
        "leased address should not be unique-local: {leased}"
    );

    wait_for_condition(
        || async {
            addr_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                PublicIpv6Lab::CLIENT_TUN,
                &leased.to_string(),
            ) && route_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                &format!("default dev {}", PublicIpv6Lab::CLIENT_TUN),
            ) && route_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::PROVIDER_NS),
                &format!("{} dev {}", leased.address(), PublicIpv6Lab::PROVIDER_TUN),
            )
        },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async {
            ping6_test(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                PublicIpv6Lab::SERVER_IP,
                None,
            )
            .await
        },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async {
            ping6_test(
                lab.network.namespace(PublicIpv6Lab::SERVER_NS),
                leased.address().to_string().as_str(),
                None,
            )
            .await
        },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(vec![provider, client]).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn public_ipv6_auto_addr_on_link_ndp_proxy_end_to_end() {
    let client_id = uuid::Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap();
    let (lab, _process_runtime, provider, client) =
        init_public_ipv6_two_node_with_topology(client_id, PublicIpv6LabTopology::OnLinkPrefix)
            .await;

    wait_for_condition(
        || async {
            provider
                .get_core_instance()
                .node_snapshot()
                .await
                .ipv6_public_addr_prefix
                == Some(PublicIpv6Lab::PROVIDER_PREFIX.parse().unwrap())
        },
        Duration::from_secs(10),
    )
    .await;

    let leased = wait_for_public_ipv6_addr(&client).await;
    wait_for_public_ipv6_route(&provider, leased).await;

    wait_for_condition(
        || async {
            addr_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                PublicIpv6Lab::CLIENT_TUN,
                &leased.to_string(),
            ) && route_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::PROVIDER_NS),
                &format!("{} dev {}", leased.address(), PublicIpv6Lab::PROVIDER_TUN),
            )
        },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async {
            ndp_proxy_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::PROVIDER_NS),
                "pubwan0",
                leased.address(),
            )
        },
        Duration::from_secs(20),
    )
    .await;

    wait_for_condition(
        || async {
            ping6_test(
                lab.network.namespace(PublicIpv6Lab::SERVER_NS),
                leased.address().to_string().as_str(),
                None,
            )
            .await
        },
        Duration::from_secs(20),
    )
    .await;

    drop_insts(vec![provider, client]).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn public_ipv6_auto_addr_reconnect_reuses_same_address() {
    let client_id = uuid::Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
    let (lab, process_runtime, provider, client) = init_public_ipv6_two_node(client_id).await;
    let first = wait_for_public_ipv6_addr(&client).await;

    drop_insts(vec![client]).await;

    let client_cfg = get_public_ipv6_config(
        "client_public_ipv6_reconnect",
        lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
        "10.144.144.2",
        PublicIpv6Lab::CLIENT_TUN,
        client_id,
    );
    client_cfg.set_ipv6_public_addr_auto(true);
    let mut client = lab.new_instance(client_cfg, process_runtime.clone());
    client.run().await.unwrap();
    provider.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

    wait_for_condition(
        || async {
            provider.get_core_instance().route_snapshots().await.len() == 1
                && client.get_core_instance().route_snapshots().await.len() == 1
        },
        Duration::from_secs(8),
    )
    .await;

    let second = wait_for_public_ipv6_addr(&client).await;
    assert_eq!(first, second);

    wait_for_condition(
        || async {
            ping6_test(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                PublicIpv6Lab::SERVER_IP,
                None,
            )
            .await
        },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(vec![provider, client]).await;
}

#[cfg(feature = "tun")]
#[tokio::test]
#[serial_test::serial]
pub async fn shared_tun_public_ipv6_auto_addr_end_to_end() {
    let lab = PublicIpv6Lab::setup_with_topology(PublicIpv6LabTopology::DelegatedPrefix);
    let provider_dev = format!("st{:08x}", rand::random::<u32>());
    let client_dev = format!("st{:08x}", rand::random::<u32>());
    let process_runtime = CoreProcessRuntime::new();
    let shared_virtual_nic_registry = Instance::new_shared_virtual_nic_registry();

    let provider_cfg = get_public_ipv6_config(
        "provider_shared_public_ipv6",
        lab.network.namespace(PublicIpv6Lab::PROVIDER_NS),
        "10.144.144.1",
        &provider_dev,
        uuid::Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap(),
    );
    provider_cfg.set_ipv6_public_addr_provider(true);

    let client_cfg = get_public_ipv6_config(
        "client_shared_public_ipv6",
        lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
        "10.144.144.2",
        &client_dev,
        uuid::Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap(),
    );
    client_cfg.set_ipv6_public_addr_auto(true);

    let client_peer_cfg = get_public_ipv6_config(
        "client_shared_public_ipv6_peer",
        lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
        "10.144.145.3",
        &client_dev,
        uuid::Uuid::parse_str("66666666-6666-6666-6666-666666666666").unwrap(),
    );
    client_peer_cfg.set_listeners(vec![]);

    let mut provider = Instance::new_with_process_runtime_and_shared_virtual_nic_registry(
        provider_cfg,
        process_runtime.clone(),
        shared_virtual_nic_registry.clone(),
    );
    let mut client = Instance::new_with_process_runtime_and_shared_virtual_nic_registry(
        client_cfg,
        process_runtime.clone(),
        shared_virtual_nic_registry.clone(),
    );
    let mut client_peer = Instance::new_with_process_runtime_and_shared_virtual_nic_registry(
        client_peer_cfg,
        process_runtime,
        shared_virtual_nic_registry,
    );
    let mut client_events = client.get_global_ctx().subscribe();
    let mut client_peer_events = client_peer.get_global_ctx().subscribe();

    provider.run().await.unwrap();
    client.run().await.unwrap();
    client_peer.run().await.unwrap();

    let shared_ifname = wait_for_tun_ready(&mut client_events).await;
    assert_eq!(
        shared_ifname,
        wait_for_tun_ready(&mut client_peer_events).await
    );
    assert_eq!(shared_ifname, client_dev);

    provider.add_connector_url("tcp://10.1.1.2:11010".parse().unwrap());

    wait_for_condition(
        || async {
            provider.get_core_instance().route_snapshots().await.len() == 1
                && client.get_core_instance().route_snapshots().await.len() == 1
        },
        Duration::from_secs(8),
    )
    .await;

    wait_for_condition(
        || async {
            provider
                .get_core_instance()
                .node_snapshot()
                .await
                .ipv6_public_addr_prefix
                == Some(PublicIpv6Lab::PROVIDER_PREFIX.parse().unwrap())
        },
        Duration::from_secs(10),
    )
    .await;

    let leased = wait_for_public_ipv6_addr(&client).await;
    wait_for_public_ipv6_route(&provider, leased).await;

    wait_for_condition(
        || async {
            addr_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                &client_dev,
                &leased.to_string(),
            ) && route_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                &format!("default dev {client_dev}"),
            ) && route_exists_in_ns(
                lab.network.namespace(PublicIpv6Lab::PROVIDER_NS),
                &format!("{} dev {provider_dev}", leased.address()),
            )
        },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async {
            ping6_test(
                lab.network.namespace(PublicIpv6Lab::CLIENT_NS),
                PublicIpv6Lab::SERVER_IP,
                None,
            )
            .await
        },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async {
            ping6_test(
                lab.network.namespace(PublicIpv6Lab::SERVER_NS),
                leased.address().to_string().as_str(),
                None,
            )
            .await
        },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(vec![provider, client, client_peer]).await;
    drop(lab);
}

#[cfg(feature = "tun")]
async fn wait_for_tun_ready(
    receiver: &mut tokio::sync::broadcast::Receiver<crate::common::global_ctx::GlobalCtxEvent>,
) -> String {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match receiver.recv().await.unwrap() {
                crate::common::global_ctx::GlobalCtxEvent::TunDeviceReady(ifname) => return ifname,
                crate::common::global_ctx::GlobalCtxEvent::TunDeviceError(error) => {
                    panic!("tun device error: {error}")
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for tun ready")
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn basic_three_node_test(
    #[values("tcp", "udp", "wg", "ws", "wss")] proto: &str,
    #[values(
        ["aes-gcm", "aes-gcm"],
        ["aes-256-gcm", "aes-256-gcm"],
        ["chacha20", "chacha20"],
        ["xor", "xor"],
        ["openssl-chacha20", "openssl-chacha20"],
        ["openssl-aes-gcm", "openssl-aes-gcm"],
        ["openssl-aes-256-gcm", "openssl-aes-256-gcm"],
        ["aes-gcm", "openssl-aes-gcm"],
        ["openssl-aes-gcm", "aes-gcm"],
        ["aes-256-gcm", "openssl-aes-256-gcm"],
        ["openssl-aes-256-gcm", "aes-256-gcm"],
        ["chacha20", "openssl-chacha20"],
        ["openssl-chacha20", "chacha20"],
    )]
    encrypt_algorithm_pair: [&str; 2],
) {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        proto,
        |cfg| {
            let mut flags = cfg.get_flags();
            if cfg.get_inst_name() == "inst0" {
                flags.encryption_algorithm = encrypt_algorithm_pair[0].to_string();
            } else {
                flags.encryption_algorithm = encrypt_algorithm_pair[1].to_string();
            }
            cfg.set_flags(flags);
            cfg
        },
        false,
    )
    .await;

    check_route(
        "10.144.144.2/24",
        insts[1].peer_id(),
        insts[0].get_core_instance().route_snapshots().await,
    );

    check_route(
        "10.144.144.3/24",
        insts[2].peer_id(),
        insts[0].get_core_instance().route_snapshots().await,
    );

    // Test IPv4 connectivity
    wait_for_condition(
        || async { ping_test(network.namespace("net_c"), "10.144.144.1", None).await },
        Duration::from_secs(5000),
    )
    .await;

    // Test IPv6 connectivity
    wait_for_condition(
        || async { ping6_test(network.namespace("net_c"), "fd00::1", None).await },
        Duration::from_secs(5),
    )
    .await;

    wait_for_condition(
        || async { ping6_test(network.namespace("net_a"), "fd00::3", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn ping_own_virtual_ip_should_work() {
    let network = prepare_linux_namespaces();
    let insts = init_three_node(&network, "udp").await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.1", None).await },
        Duration::from_secs(5),
    )
    .await;

    wait_for_condition(
        || async { ping6_test(network.namespace("net_a"), "fd00::1", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn subnet_proxy_loop_prevention_test() {
    let network = prepare_linux_namespaces();
    // 测试场景：inst1 和 inst2 都代理了 10.1.2.0/24 网段，
    // inst1 发起对 10.1.2.5 的 ping，不应该出现环路
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst1" {
                // inst1 代理 10.1.2.0/24 网段
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
            } else if cfg.get_inst_name() == "inst2" {
                // inst2 也代理相同的 10.1.2.0/24 网段
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
            }
            cfg
        },
        false,
    )
    .await;

    // 等待代理路由出现 - inst1 应该看到 inst2 的代理路由
    wait_proxy_route_appear(
        &insts[0].get_core_instance(),
        "10.144.144.2/24",
        insts[1].peer_id(),
        "10.1.2.0/24",
    )
    .await;

    // 等待代理路由出现 - inst2 应该看到 inst1 的代理路由
    wait_proxy_route_appear(
        &insts[1].get_core_instance(),
        "10.144.144.1/24",
        insts[0].peer_id(),
        "10.1.2.0/24",
    )
    .await;

    // 从 inst1 (net_a) 发起对 10.1.2.5 的 ping 测试
    // 这应该失败，并且不会产生环路
    let now = std::time::Instant::now();
    while now.elapsed().as_secs() < 10 {
        ping_test(network.namespace("net_a"), "10.1.2.5", None).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    println!(
        "inst0 metrics: {:?}",
        insts[0].get_core_instance().prometheus_metrics()
    );

    let all_metrics = insts[0].get_core_instance().metric_snapshots();
    for metric in all_metrics {
        if metric.name == MetricName::TrafficPacketsSelfTx {
            assert!(metric.value < 40);
        }
    }

    drop_insts(insts).await;
}

async fn subnet_proxy_test_udp(
    network: &TestNetwork,
    listen_ip: &str,
    target_ip: &str,
    timeout: Duration,
) {
    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;
    use rand::Rng;

    let udp_listener = core_udp_listener(format!("udp://{}:22233", listen_ip).parse().unwrap());
    let udp_connector = core_udp_dialer(format!("udp://{}:22233", target_ip).parse().unwrap());

    // NOTE: this should not excced udp tunnel max buffer size
    let mut buf = vec![0; 7 * 1024];
    rand::thread_rng().fill(&mut buf[..]);

    let ns_name = if target_ip == "10.144.144.3" {
        network.namespace("net_c")
    } else {
        network.namespace("net_d")
    };

    let result = _tunnel_pingpong_netns_with_timeout(
        udp_listener,
        udp_connector,
        NetNS::new(Some(ns_name.into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        timeout,
    )
    .await;
    assert!(result.is_ok(), "{}", result.unwrap_err());

    // no fragment
    let udp_listener = core_udp_listener(format!("udp://{}:22233", listen_ip).parse().unwrap());
    let udp_connector = core_udp_dialer(format!("udp://{}:22233", target_ip).parse().unwrap());

    let mut buf = vec![0; 1024];
    rand::thread_rng().fill(&mut buf[..]);

    let result = _tunnel_pingpong_netns_with_timeout(
        udp_listener,
        udp_connector,
        NetNS::new(Some(ns_name.into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        timeout,
    )
    .await;
    assert!(result.is_ok(), "{}", result.unwrap_err());
}

async fn subnet_proxy_test_tcp(
    network: &TestNetwork,
    listen_ip: &str,
    connect_ip: &str,
    timeout: Duration,
) {
    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;
    use rand::Rng;

    let tcp_listener = core_tcp_listener(format!("tcp://{listen_ip}:22223").parse().unwrap());
    let tcp_connector = core_tcp_dialer(format!("tcp://{}:22223", connect_ip).parse().unwrap());

    let mut buf = vec![0; 32];
    rand::thread_rng().fill(&mut buf[..]);

    let ns_name = if connect_ip == "10.144.144.3" {
        network.namespace("net_c")
    } else {
        network.namespace("net_d")
    };

    let result = _tunnel_pingpong_netns_with_timeout(
        tcp_listener,
        tcp_connector,
        NetNS::new(Some(ns_name.into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        timeout,
    )
    .await;
    assert!(result.is_ok(), "{}", result.unwrap_err());
}

async fn subnet_proxy_test_icmp(network: &TestNetwork, target_ip: &str, timeout: Duration) {
    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), target_ip, None).await },
        timeout,
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), target_ip, Some(5 * 1024)).await },
        timeout,
    )
    .await;
}

#[tokio::test]
pub async fn quic_proxy() {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst3" {
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
            } else if cfg.get_inst_name() == "inst1" {
                let mut flags = cfg.get_flags();
                flags.enable_quic_proxy = true;
                cfg.set_flags(flags);
            }
            cfg
        },
        false,
    )
    .await;

    assert_eq!(insts[2].get_global_ctx().config.get_proxy_cidrs().len(), 1);

    wait_proxy_route_appear(
        &insts[0].get_core_instance(),
        "10.144.144.3/24",
        insts[2].peer_id(),
        "10.1.2.0/24",
    )
    .await;

    let target_ip = "10.1.2.4";

    subnet_proxy_test_icmp(&network, target_ip, Duration::from_secs(5)).await;
    subnet_proxy_test_icmp(&network, "10.144.144.3", Duration::from_secs(5)).await;
    subnet_proxy_test_tcp(&network, target_ip, target_ip, Duration::from_secs(5)).await;
    subnet_proxy_test_tcp(&network, "0.0.0.0", "10.144.144.3", Duration::from_secs(5)).await;

    let metrics = insts[0]
        .get_core_instance()
        .metric_snapshots()
        .into_iter()
        .filter(|metric| metric.name == MetricName::TcpProxyConnect)
        .collect::<Vec<_>>();
    assert_eq!(metrics.len(), 2);
    assert_eq!(1, metrics[0].value);
    assert_eq!(1, metrics[1].value);

    drop_insts(insts).await;
}

fn subnet_queue_time() -> tokio::time::Instant {
    use nix::time::{ClockId, clock_gettime};
    use std::sync::OnceLock;

    static EPOCH: OnceLock<tokio::time::Instant> = OnceLock::new();
    let cpu_time = clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID).unwrap();
    *EPOCH.get_or_init(tokio::time::Instant::now) + Duration::from(cpu_time)
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test(flavor = "current_thread")]
pub async fn subnet_proxy_three_node_test(
    #[values(true, false)] no_tun: bool,
    #[values(true, false)] relay_by_public_server: bool,
    #[values(true, false)] enable_kcp_proxy: bool,
    #[values(true, false)] enable_quic_proxy: bool,
    #[values(true, false)] disable_kcp_input: bool,
    #[values(true, false)] disable_quic_input: bool,
    #[values(true, false)] dst_enable_kcp_proxy: bool,
    #[values(true, false)] dst_enable_quic_proxy: bool,
) {
    // All three peers run on this thread. A preemption longer than the 50 ms
    // queue age floor can drop the only UDP request or reply before it is sent.
    // Measure queue age in thread CPU time. All I/O deadlines still use wall
    // time and both payloads must round-trip in a single attempt.
    let _queue_clock = easytier_core::tunnel::mpsc::use_queue_clock_for_test(subnet_queue_time);
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst3" {
                let mut flags = cfg.get_flags();
                flags.no_tun = no_tun;
                flags.disable_kcp_input = disable_kcp_input;
                flags.enable_kcp_proxy = dst_enable_kcp_proxy;
                flags.disable_quic_input = disable_quic_input;
                flags.enable_quic_proxy = dst_enable_quic_proxy;
                cfg.set_flags(flags);
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
                cfg.add_proxy_cidr(
                    "10.1.2.0/24".parse().unwrap(),
                    Some("10.1.3.0/24".parse().unwrap()),
                )
                .unwrap();
            }

            if cfg.get_inst_name() == "inst2" && relay_by_public_server {
                cfg.set_network_identity(NetworkIdentity::new(
                    "public".to_string(),
                    "public".to_string(),
                ));
            }

            if cfg.get_inst_name() == "inst1" {
                let mut flags = cfg.get_flags();
                if enable_kcp_proxy {
                    flags.enable_kcp_proxy = true;
                }
                if enable_quic_proxy {
                    flags.enable_quic_proxy = true;
                }
                cfg.set_flags(flags);
            }

            cfg
        },
        relay_by_public_server,
    )
    .await;

    assert_eq!(insts[2].get_global_ctx().config.get_proxy_cidrs().len(), 2);

    wait_proxy_route_appear(
        &insts[0].get_core_instance(),
        "10.144.144.3/24",
        insts[2].peer_id(),
        "10.1.2.0/24",
    )
    .await;
    wait_proxy_route_appear(
        &insts[0].get_core_instance(),
        "10.144.144.3/24",
        insts[2].peer_id(),
        "10.1.3.0/24",
    )
    .await;

    for target_ip in ["10.1.3.4", "10.1.2.4", "10.144.144.3"] {
        subnet_proxy_test_icmp(&network, target_ip, Duration::from_secs(5)).await;
        let listen_ip = if target_ip == "10.144.144.3" {
            "0.0.0.0"
        } else {
            "10.1.2.4"
        };
        subnet_proxy_test_tcp(&network, listen_ip, target_ip, Duration::from_secs(5)).await;
        subnet_proxy_test_udp(&network, listen_ip, target_ip, Duration::from_secs(5)).await;
    }
    if enable_quic_proxy && !disable_quic_input {
        let metrics = insts[0]
            .get_core_instance()
            .metric_snapshots()
            .into_iter()
            .filter(|metric| metric.name == MetricName::TcpProxyConnect)
            .collect::<Vec<_>>();
        assert_eq!(metrics.len(), 3);
        for metric in metrics {
            assert_eq!(1, metric.value);
            assert!(metric.labels.labels().iter().any(|l| {
                let t =
                    LabelType::Protocol(TcpProxyEntryTransportType::Quic.as_str_name().to_string());
                t.key() == l.key && t.value() == l.value
            }));
        }
    } else if enable_kcp_proxy && !disable_kcp_input {
        let metrics = insts[0]
            .get_core_instance()
            .metric_snapshots()
            .into_iter()
            .filter(|metric| metric.name == MetricName::TcpProxyConnect)
            .collect::<Vec<_>>();
        assert_eq!(metrics.len(), 3);
        for metric in metrics {
            assert_eq!(1, metric.value);
            assert!(metric.labels.labels().iter().any(|l| {
                let t =
                    LabelType::Protocol(TcpProxyEntryTransportType::Kcp.as_str_name().to_string());
                t.key() == l.key && t.value() == l.value
            }));
        }
    } else {
        // tcp subnet proxy
        let metrics = insts[2]
            .get_core_instance()
            .metric_snapshots()
            .into_iter()
            .filter(|metric| metric.name == MetricName::TcpProxyConnect)
            .collect::<Vec<_>>();
        if no_tun {
            assert_eq!(metrics.len(), 3);
        } else {
            assert_eq!(metrics.len(), 2);
        }
        for metric in metrics {
            assert_eq!(1, metric.value);
            assert!(metric.labels.labels().iter().any(|l| {
                let t =
                    LabelType::Protocol(TcpProxyEntryTransportType::Tcp.as_str_name().to_string());
                t.key() == l.key && t.value() == l.value
            }));
        }
    }

    drop_insts(insts).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn subnet_proxy_half_close_test(
    #[values("tcp", "kcp", "quic")] transport: &str,
    #[values(false, true)] use_smoltcp: bool,
) {
    let network = prepare_linux_namespaces();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            let mut flags = cfg.get_flags();
            flags.use_smoltcp = use_smoltcp;
            if cfg.get_inst_name() == "inst1" {
                flags.enable_kcp_proxy = transport == "kcp";
                flags.enable_quic_proxy = transport == "quic";
            }
            cfg.set_flags(flags);
            if cfg.get_inst_name() == "inst3" {
                cfg.add_proxy_cidr(
                    "10.1.2.0/24".parse().unwrap(),
                    Some("10.1.3.0/24".parse().unwrap()),
                )
                .unwrap();
            }
            cfg
        },
        false,
    )
    .await;
    wait_proxy_route_appear(
        &insts[0].get_core_instance(),
        "10.144.144.3/24",
        insts[2].peer_id(),
        "10.1.3.0/24",
    )
    .await;

    // The advertised route can precede installation of the host TUN route.
    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.1.3.4", None).await },
        Duration::from_secs(5),
    )
    .await;

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let listener = NetNS::new(Some(network.namespace("net_d").into())).run(|| {
            let listener = std::net::TcpListener::bind("10.1.2.4:22224").unwrap();
            listener.set_nonblocking(true).unwrap();
            tokio::net::TcpListener::from_std(listener).unwrap()
        });
        for (source_closes_first, request_size) in
            [(true, 0), (false, 0), (true, 64 * 1024), (false, 64 * 1024)]
        {
            let socket = NetNS::new(Some(network.namespace("net_a").into()))
                .run(|| tokio::net::TcpSocket::new_v4().unwrap());
            let (client, (server, _)) = tokio::try_join!(
                socket.connect("10.1.3.4:22224".parse().unwrap()),
                listener.accept(),
            )
            .expect("failed to establish the proxied connection");
            let (mut requester, mut responder) = if source_closes_first {
                (client, server)
            } else {
                (server, client)
            };
            let request = vec![0x35; request_size];
            let response = vec![0xa7; 128 * 1024];
            tokio::join!(
                async {
                    requester.write_all(&request).await.unwrap();
                    requester.shutdown().await.unwrap();
                    let mut received = Vec::new();
                    requester.read_to_end(&mut received).await.unwrap();
                    assert_eq!(received, response);
                },
                async {
                    let mut received = Vec::new();
                    responder.read_to_end(&mut received).await.unwrap();
                    assert_eq!(received, request);
                    responder.write_all(&response).await.unwrap();
                    responder.shutdown().await.unwrap();
                },
            );
        }
    })
    .await;
    drop_insts(insts).await;
    result.expect("proxy did not forward the response after half-close");
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn data_compress(
    #[values(true, false)] inst1_compress: bool,
    #[values(true, false)] inst2_compress: bool,
) {
    let network = prepare_linux_namespaces();
    let _insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst1" && inst1_compress {
                let mut flags = cfg.get_flags();
                flags.data_compress_algo = CompressionAlgoPb::Zstd.into();
                cfg.set_flags(flags);
            }

            if cfg.get_inst_name() == "inst3" && inst2_compress {
                let mut flags = cfg.get_flags();
                flags.data_compress_algo = CompressionAlgoPb::Zstd.into();
                cfg.set_flags(flags);
            }

            cfg
        },
        false,
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.3", None).await },
        Duration::from_secs(5),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.3", Some(5 * 1024)).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(_insts).await;
}

#[cfg(feature = "wireguard")]
#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn proxy_three_node_disconnect_test(#[values("tcp", "wg")] proto: &str) {
    let network = Arc::new(prepare_linux_namespaces());
    use tokio_util::task::AbortOnDropHandle;

    let process_runtime = CoreProcessRuntime::new();
    let insts =
        init_three_node_with_process_runtime(&network, proto, process_runtime.clone()).await;
    let mut inst4 = Instance::new_with_process_runtime(
        get_inst_config(
            "inst4",
            Some(network.namespace("net_d")),
            "10.144.144.4",
            "fd00::4/64",
        ),
        process_runtime.clone(),
    );
    if proto == "tcp" {
        inst4.add_connector_url("tcp://10.1.2.3:11010".parse().unwrap());
    } else if proto == "wg" {
        inst4.add_connector_url("wg://10.1.2.3:11011".parse().unwrap());
    } else {
        unreachable!("not support");
    }
    inst4.run().await.unwrap();

    tracing::info!("inst1 peer id: {:?}", insts[0].peer_id());
    tracing::info!("inst2 peer id: {:?}", insts[1].peer_id());
    tracing::info!("inst3 peer id: {:?}", insts[2].peer_id());
    tracing::info!("inst4 peer id: {:?}", inst4.peer_id());

    let task_network = network.clone();
    let task = tokio::spawn(async move {
        let network = task_network;
        // During the 15s disconnect and 7s route-withdrawal waits, inst4 can reach
        // a 16s retry delay. Allow that delay plus route propagation after link-up.
        for route_timeout in [Duration::from_secs(8), Duration::from_secs(30)] {
            wait_for_condition_named(
                || async {
                    insts[0]
                        .get_core_instance()
                        .route_snapshots()
                        .await
                        .iter()
                        .any(|r| r.peer_id == inst4.peer_id())
                },
                route_timeout,
                "inst1 to learn the route to inst4",
            )
            .await;

            set_link_status(network.namespace("net_d"), false);
            let ping_network = network.clone();
            let _t = AbortOnDropHandle::new(tokio::spawn(async move {
                let network = ping_network;
                // do some ping in net_a to trigger net_c pingpong
                loop {
                    ping_test(network.namespace("net_a"), "10.144.144.4", Some(1)).await;
                }
            }));
            wait_for_condition(
                || async {
                    !insts[2]
                        .get_core_instance()
                        .connected_peers()
                        .await
                        .iter()
                        .any(|r| *r == inst4.peer_id())
                },
                // 0 down, assume last packet is recv in -0.01
                // one ping outstanding at a time, each waits up to 2s:
                // 5 consecutive failures close the connection at ~[4, 11)
                Duration::from_secs(15),
            )
            .await;

            wait_for_condition(
                || async {
                    !insts[0]
                        .get_core_instance()
                        .route_snapshots()
                        .await
                        .iter()
                        .any(|r| r.peer_id == inst4.peer_id())
                },
                Duration::from_secs(7),
            )
            .await;

            set_link_status(network.namespace("net_d"), true);
        }

        drop_insts(insts).await;
        drop_insts(vec![inst4]).await;
    });

    let (ret,) = tokio::join!(task);
    assert!(ret.is_ok());
}

#[tokio::test]
#[serial_test::serial]
pub async fn udp_broadcast_test() {
    let network = prepare_linux_namespaces();
    let _insts = init_three_node(&network, "tcp").await;

    let udp_broadcast_responder = |net_ns: NetNS, counter: Arc<AtomicU32>| async move {
        let _g = net_ns.guard();
        let socket: UdpSocket = UdpSocket::bind("0.0.0.0:22111").await.unwrap();
        socket.set_broadcast(true).unwrap();

        println!("Awaiting responses..."); // self.recv_buff is a [u8; 8092]
        let mut recv_buff = [0; 8092];
        while let Ok((n, addr)) = socket.recv_from(&mut recv_buff).await {
            println!("{} bytes response from {:?}", n, addr);
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Remaining code not directly relevant to the question
        }
    };

    let mut tasks = JoinSet::new();
    let counter = Arc::new(AtomicU32::new(0));
    tasks.spawn(udp_broadcast_responder(
        NetNS::new(Some(network.namespace("net_b").into())),
        counter.clone(),
    ));
    tasks.spawn(udp_broadcast_responder(
        NetNS::new(Some(network.namespace("net_c").into())),
        counter.clone(),
    ));

    tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;

    // send broadcast
    let net_ns = NetNS::new(Some(network.namespace("net_a").into()));
    let _g = net_ns.guard();
    let socket: UdpSocket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    socket.set_broadcast(true).unwrap();
    // socket.connect(("10.144.144.255", 22111)).await.unwrap();
    let call: Vec<u8> = vec![1; 1024];
    println!("Sending call, {} bytes", call.len());
    if let Err(e) = socket.send_to(&call, "10.144.144.255:22111").await {
        panic!("Error sending call: {:?}", e)
    }

    tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
    assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 2);

    drop_insts(_insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn foreign_network_forward_nic_data() {
    let network = prepare_linux_namespaces();
    let process_runtime = CoreProcessRuntime::new();

    let center_node_config = get_inst_config(
        "inst1",
        Some(network.namespace("net_a")),
        "10.144.144.1",
        "fd00::1/64",
    );
    center_node_config
        .set_network_identity(NetworkIdentity::new("center".to_string(), "".to_string()));
    let mut center_inst =
        Instance::new_with_process_runtime(center_node_config, process_runtime.clone());

    let mut inst1 = Instance::new_with_process_runtime(
        get_inst_config(
            "inst1",
            Some(network.namespace("net_b")),
            "10.144.145.1",
            "fd00:1::1/64",
        ),
        process_runtime.clone(),
    );
    let mut inst2 = Instance::new_with_process_runtime(
        get_inst_config(
            "inst2",
            Some(network.namespace("net_c")),
            "10.144.145.2",
            "fd00:1::2/64",
        ),
        process_runtime,
    );

    center_inst.run().await.unwrap();
    inst1.run().await.unwrap();
    inst2.run().await.unwrap();

    assert_ne!(inst1.ring_listener_url(), center_inst.ring_listener_url());
    assert_ne!(inst2.ring_listener_url(), center_inst.ring_listener_url());

    inst1.add_connector_url(center_inst.ring_listener_url());

    inst2.add_connector_url(center_inst.ring_listener_url());

    wait_for_condition(
        || async {
            inst1.get_core_instance().route_snapshots().await.len() == 2
                && inst2.get_core_instance().route_snapshots().await.len() == 2
        },
        Duration::from_secs(5),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_b"), "10.144.145.2", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(vec![center_inst, inst1, inst2]).await;
}

use std::{net::SocketAddr, str::FromStr};

use defguard_wireguard_rs::{
    InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi, key::Key, net::IpAddrMask,
    peer::Peer,
};

pub(super) fn wireguard_ifname(base: &str) -> String {
    if cfg!(target_os = "linux") || cfg!(target_os = "freebsd") {
        base.to_owned()
    } else {
        "utun3".into()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_wireguard_client(
    ifname: &str,
    endpoint: SocketAddr,
    peer_public_key: Key,
    client_private_key: Key,
    allowed_ips: Vec<String>,
    client_ip: String,
) -> Result<(), Box<dyn std::error::Error>> {
    // Create new API object for interface
    let mut wgapi = WGApi::<Kernel>::new(ifname.to_owned())?;

    // create interface
    wgapi.create_interface()?;

    // Peer secret key
    let mut peer = Peer::new(peer_public_key.clone());

    tracing::info!("endpoint");
    // Peer endpoint and interval
    peer.endpoint = Some(endpoint);
    peer.persistent_keepalive_interval = Some(1);
    for ip in allowed_ips {
        peer.allowed_ips.push(IpAddrMask::from_str(ip.as_str())?);
    }

    // interface configuration
    let interface_config = InterfaceConfiguration {
        name: ifname.to_owned(),
        prvkey: client_private_key.to_string(),
        addresses: vec![IpAddrMask::from_str(client_ip.as_str())?],
        port: 12345,
        peers: vec![peer],
        mtu: None,
        fwmark: None,
    };

    #[cfg(not(windows))]
    wgapi.configure_interface(&interface_config)?;
    #[cfg(windows)]
    wgapi.configure_interface(&interface_config, &[])?;
    // These split-tunnel clients reach the endpoint through an existing route.
    // defguard 0.12 also rewrites endpoint routes (or blackholes them without a
    // default gateway), so pass only the allowed IPs to its routing helper.
    // The actual WireGuard peer above retains its endpoint.
    let mut routing_peers = interface_config.peers.clone();
    for peer in &mut routing_peers {
        peer.endpoint = None;
    }
    wgapi.configure_peer_routing(&routing_peers)?;
    Ok(())
}

#[cfg(feature = "wireguard")]
#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn wireguard_vpn_portal(#[values(true, false)] test_v6: bool) {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "tcp",
        |config| {
            let identity = config.get_network_identity();
            config.set_network_identity(NetworkIdentity::new(
                identity.network_name,
                "wireguard-portal-test".to_owned(),
            ));
            if config.get_inst_name() == "inst1" {
                config
                    .add_proxy_cidr("198.51.100.0/24".parse().unwrap(), None)
                    .unwrap();
                let mut flags = config.get_flags();
                flags.enable_exit_node = true;
                flags.use_smoltcp = true;
                config.set_flags(flags);
            }
            if config.get_inst_name() == "inst3" {
                config.set_exit_nodes(vec!["10.144.144.1".parse().unwrap()]);
                config.set_vpn_portal_config(VpnPortalConfig {
                    enabled: None,
                    wireguard_listen: "0.0.0.0:22121".parse().unwrap(),
                    wireguard_private_key: Some(BASE64_STANDARD.encode([42u8; 32])),
                    clients: vec![VpnPortalClientConfig {
                        name: "test-client".to_owned(),
                        virtual_ip: "10.144.144.4/24".parse().unwrap(),
                        groups: Vec::new(),
                    }],
                });
            }
            config
        },
        false,
    )
    .await;

    if test_v6 {
        ping6_test(network.namespace("net_d"), "fd12::3", None).await;
    } else {
        ping_test(network.namespace("net_d"), "10.1.2.3", None).await;
    }

    let dst_socket_addr = if test_v6 {
        "[fd12::3]:22121".parse().unwrap()
    } else {
        "10.1.2.3:22121".parse().unwrap()
    };

    let net_ns = NetNS::new(Some(network.namespace("net_d").into()));
    let _g = net_ns.guard();
    let portal_config = insts[2]
        .get_global_ctx()
        .config
        .get_vpn_portal_config()
        .unwrap();
    let portal_info = insts[2].get_core_instance().vpn_portal_info().await;
    assert_eq!(portal_info.clients.len(), 1);
    let client_info = portal_info
        .clients
        .iter()
        .find(|client| client.name == "test-client")
        .expect("configured client must be reported");
    assert!(
        client_info.client_config.contains("198.51.100.0/24"),
        "client config must include remote proxy CIDRs"
    );
    assert!(
        client_info
            .client_config
            .contains("Address = 10.144.144.4/32"),
        "client config must assign the attached peer virtual IP"
    );
    let (server_public, client_private) =
        test_wireguard_keys(&portal_config, "test-client").unwrap();
    run_wireguard_client(
        &wireguard_ifname("wg0"),
        dst_socket_addr,
        Key::try_from(server_public.as_slice()).unwrap(),
        Key::try_from(client_private.as_slice()).unwrap(),
        vec!["10.144.144.0/24".to_string(), "10.1.1.1/32".to_string()],
        "10.144.144.4".to_owned(),
    )
    .unwrap();

    // ping other node in network
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.1", None).await },
        Duration::from_secs(5),
    )
    .await;
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.2", None).await },
        Duration::from_secs(5),
    )
    .await;

    // ping portal node
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.3", None).await },
        Duration::from_secs(5),
    )
    .await;

    // This address is outside the mesh and advertised proxy CIDRs, on a
    // separate bridge reachable only through the configured exit node.
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.1.1.1", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(insts).await;
}

#[cfg(feature = "wireguard")]
#[tokio::test]
#[serial_test::serial]
pub async fn wireguard_vpn_portal_multi_client() {
    let network = Arc::new(prepare_linux_namespaces());
    use rand::Rng as _;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    let insts = init_three_node_ex(
        &network,
        "tcp",
        |config| {
            let identity = config.get_network_identity();
            config.set_network_identity(NetworkIdentity::new(
                identity.network_name,
                "wireguard-portal-multi-client-test".to_owned(),
            ));
            if config.get_inst_name() == "inst3" {
                config.set_vpn_portal_config(VpnPortalConfig {
                    enabled: None,
                    wireguard_listen: "0.0.0.0:22121".parse().unwrap(),
                    wireguard_private_key: Some(BASE64_STANDARD.encode([42u8; 32])),
                    clients: vec![
                        VpnPortalClientConfig {
                            name: "client-a".to_owned(),
                            virtual_ip: "10.144.144.4/24".parse().unwrap(),
                            groups: Vec::new(),
                        },
                        VpnPortalClientConfig {
                            name: "client-b".to_owned(),
                            virtual_ip: "10.144.144.5/24".parse().unwrap(),
                            groups: Vec::new(),
                        },
                    ],
                });
            }
            config
        },
        false,
    )
    .await;

    let portal_config = insts[2]
        .get_global_ctx()
        .config
        .get_vpn_portal_config()
        .unwrap();

    for (ns, client_name, virtual_ip) in [
        (network.namespace("net_d"), "client-a", "10.144.144.4"),
        (network.namespace("net_f"), "client-b", "10.144.144.5"),
    ] {
        let net_ns = NetNS::new(Some(ns.into()));
        let _g = net_ns.guard();
        let (server_public, client_private) =
            test_wireguard_keys(&portal_config, client_name).unwrap();
        run_wireguard_client(
            &wireguard_ifname("wg0"),
            "10.1.2.3:22121".parse().unwrap(),
            Key::try_from(server_public.as_slice()).unwrap(),
            Key::try_from(client_private.as_slice()).unwrap(),
            vec!["10.144.144.0/24".to_string()],
            virtual_ip.to_owned(),
        )
        .unwrap();
    }

    // 两个客户端各自 ping mesh 内节点
    for ns in [network.namespace("net_d"), network.namespace("net_f")] {
        wait_for_condition(
            || async { ping_test(ns, "10.144.144.1", None).await },
            Duration::from_secs(10),
        )
        .await;
        wait_for_condition(
            || async { ping_test(ns, "10.144.144.2", None).await },
            Duration::from_secs(10),
        )
        .await;
    }

    // 跨客户端互 ping 对方的虚拟 IP，验证 WireGuard 地址与 attached
    // peer 地址相同且双向数据包无需地址改写。
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.5", None).await },
        Duration::from_secs(10),
    )
    .await;
    wait_for_condition(
        || async { ping_test(network.namespace("net_f"), "10.144.144.4", None).await },
        Duration::from_secs(10),
    )
    .await;

    // TCP 数据面：node1 侧看到的连接源地址必须是 client-a 的虚拟 IP，
    // 并做一段随机数据回环，验证传输层校验和保持不变。
    let mut buf = vec![0u8; 1024];
    rand::thread_rng().fill(&mut buf[..]);
    let expected = buf.clone();
    let task_network = network.clone();
    let echo_task = tokio::spawn(async move {
        let network = task_network;
        let net_ns = NetNS::new(Some(network.namespace("net_a").into()));
        let _g = net_ns.guard();
        let socket = TcpListener::bind("0.0.0.0:22222").await.unwrap();
        let (mut st, addr) = socket.accept().await.unwrap();
        assert_eq!(addr.ip().to_string(), "10.144.144.4".to_string());
        let mut rbuf = vec![0u8; 1024];
        st.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(rbuf, expected);
        st.write_all(&rbuf).await.unwrap();
    });
    {
        let net_ns = NetNS::new(Some(network.namespace("net_d").into()));
        let _g = net_ns.guard();
        let mut stream = TcpStream::connect("10.144.144.1:22222").await.unwrap();
        stream.write_all(&buf).await.unwrap();
        let mut rbuf = vec![0u8; 1024];
        stream.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(rbuf, buf);
    }
    echo_task.await.unwrap();

    // portal 状态：两个客户端均在线，隧道地址等于各自的 attached peer
    // 虚拟 IP，peer_id 互不相同。
    let portal_info = insts[2].get_core_instance().vpn_portal_info().await;
    assert_eq!(portal_info.clients.len(), 2);
    let client_a = portal_info
        .clients
        .iter()
        .find(|client| client.name == "client-a")
        .expect("client-a must be reported");
    let client_b = portal_info
        .clients
        .iter()
        .find(|client| client.name == "client-b")
        .expect("client-b must be reported");
    for client in [client_a, client_b] {
        assert_eq!(client.state, PortalClientState::Online);
        assert!(client.peer_id.is_some());
    }
    assert_ne!(client_a.peer_id, client_b.peer_id);
    assert_eq!(client_a.tunnel_ip, Some("10.144.144.4".parse().unwrap()));
    assert_eq!(client_b.tunnel_ip, Some("10.144.144.5".parse().unwrap()));

    drop_insts(insts).await;
}

#[cfg(feature = "wireguard")]
#[tokio::test]
#[serial_test::serial]
pub async fn wireguard_vpn_portal_client_roaming() {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "tcp",
        |config| {
            let identity = config.get_network_identity();
            config.set_network_identity(NetworkIdentity::new(
                identity.network_name,
                "wireguard-portal-roaming-test".to_owned(),
            ));
            if config.get_inst_name() == "inst3" {
                config.set_vpn_portal_config(VpnPortalConfig {
                    enabled: None,
                    wireguard_listen: "0.0.0.0:22121".parse().unwrap(),
                    wireguard_private_key: Some(BASE64_STANDARD.encode([42u8; 32])),
                    clients: vec![VpnPortalClientConfig {
                        name: "roaming-client".to_owned(),
                        virtual_ip: "10.144.144.4/24".parse().unwrap(),
                        groups: Vec::new(),
                    }],
                });
            }
            config
        },
        false,
    )
    .await;

    let portal_config = insts[2]
        .get_global_ctx()
        .config
        .get_vpn_portal_config()
        .unwrap();
    {
        let net_ns = NetNS::new(Some(network.namespace("net_d").into()));
        let _g = net_ns.guard();
        let (server_public, client_private) =
            test_wireguard_keys(&portal_config, "roaming-client").unwrap();
        run_wireguard_client(
            &wireguard_ifname("wg0"),
            "10.1.2.3:22121".parse().unwrap(),
            Key::try_from(server_public.as_slice()).unwrap(),
            Key::try_from(client_private.as_slice()).unwrap(),
            vec!["10.144.144.0/24".to_string()],
            "10.144.144.4".to_owned(),
        )
        .unwrap();
    }

    // 客户端在 net_d（源地址 10.1.2.4）上线
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;
    let peer_id = {
        let info = insts[2].get_core_instance().vpn_portal_info().await;
        let client = info
            .clients
            .iter()
            .find(|client| client.name == "roaming-client")
            .expect("roaming client must be reported");
        assert_eq!(client.state, PortalClientState::Online);
        assert!(
            client
                .endpoint
                .as_deref()
                .is_some_and(|endpoint| endpoint.starts_with("10.1.2.4:")),
            "unexpected endpoint before roaming: {:?}",
            client.endpoint
        );
        client.peer_id
    };
    assert!(peer_id.is_some());

    // 模拟客户端换网络：net_d 把地址从 10.1.2.4 换成 10.1.2.9。内核
    // WireGuard 为 peer endpoint 缓存的源地址随旧地址一起失效，客户端
    // 不重建 peer、不重新握手，直接用原 session 从新源继续发数据包，
    // portal 应在数据路径上更新 endpoint
    for args in [
        vec![
            "netns".to_owned(),
            "exec".to_owned(),
            network.namespace("net_d").to_owned(),
            "ip".to_owned(),
            "addr".to_owned(),
            "del".to_owned(),
            "10.1.2.4/24".to_owned(),
            "dev".to_owned(),
            get_guest_veth_name(network.namespace("net_d")).to_owned(),
        ],
        vec![
            "netns".to_owned(),
            "exec".to_owned(),
            network.namespace("net_d").to_owned(),
            "ip".to_owned(),
            "addr".to_owned(),
            "add".to_owned(),
            "10.1.2.9/24".to_owned(),
            "dev".to_owned(),
            get_guest_veth_name(network.namespace("net_d")).to_owned(),
        ],
    ] {
        let ret = std::process::Command::new("ip")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            ret.status.success(),
            "ip {args:?} failed: {}",
            String::from_utf8_lossy(&ret.stderr)
        );
    }

    // 驱动流量（ping 经内核 WireGuard 加密后从新源发出），portal 应在
    // 同一个 peer 上更新 endpoint：peer_id 不变说明是同代漫游，客户端没有掉线重连
    wait_for_condition(
        || async {
            ping_test(network.namespace("net_d"), "10.144.144.1", None).await;
            let info = insts[2].get_core_instance().vpn_portal_info().await;
            info.clients.iter().any(|client| {
                client.name == "roaming-client"
                    && client.state == PortalClientState::Online
                    && client.peer_id == peer_id
                    && client
                        .endpoint
                        .as_deref()
                        .is_some_and(|endpoint| endpoint.starts_with("10.1.2.9:"))
            })
        },
        Duration::from_secs(20),
    )
    .await;

    // 漫游后连通性保持
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.3", None).await },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(insts).await;
}

#[cfg(feature = "wireguard")]
#[tokio::test]
#[serial_test::serial]
pub async fn wireguard_vpn_portal_dynamic_clients() {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "tcp",
        |config| {
            let identity = config.get_network_identity();
            config.set_network_identity(NetworkIdentity::new(
                identity.network_name,
                "wireguard-portal-dynamic-clients-test".to_owned(),
            ));
            if config.get_inst_name() == "inst3" {
                config.set_vpn_portal_config(VpnPortalConfig {
                    enabled: None,
                    wireguard_listen: "0.0.0.0:22121".parse().unwrap(),
                    wireguard_private_key: Some(BASE64_STANDARD.encode([42u8; 32])),
                    clients: vec![VpnPortalClientConfig {
                        name: "client-a".to_owned(),
                        virtual_ip: "10.144.144.4/24".parse().unwrap(),
                        groups: Vec::new(),
                    }],
                });
            }
            config
        },
        false,
    )
    .await;

    let core = insts[2].get_core_instance();
    let portal_config = insts[2]
        .get_global_ctx()
        .config
        .get_vpn_portal_config()
        .unwrap();

    // 初始客户端上线
    {
        let net_ns = NetNS::new(Some(network.namespace("net_d").into()));
        let _g = net_ns.guard();
        let (server_public, client_private) =
            test_wireguard_keys(&portal_config, "client-a").unwrap();
        run_wireguard_client(
            &wireguard_ifname("wg0"),
            "10.1.2.3:22121".parse().unwrap(),
            Key::try_from(server_public.as_slice()).unwrap(),
            Key::try_from(client_private.as_slice()).unwrap(),
            vec!["10.144.144.0/24".to_string()],
            "10.144.144.4".to_owned(),
        )
        .unwrap();
    }
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;

    // 不重启实例，通过配置补丁动态添加第二个客户端
    easytier_core::management::apply_config_patch(
        &core,
        InstanceConfigPatch {
            vpn_portal_clients: vec![VpnPortalClientPatch {
                action: ConfigPatchAction::Add as i32,
                client: Some(VpnPortalClientConfigPb {
                    name: "client-b".to_owned(),
                    virtual_ip: "10.144.144.5/24".to_owned(),
                    groups: Vec::new(),
                }),
            }],
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        insts[2]
            .get_global_ctx()
            .config
            .get_vpn_portal_config()
            .unwrap()
            .clients
            .len(),
        2,
        "shared TOML model must reflect the runtime update"
    );

    // 拒绝的补丁不能污染共享 TOML 模型：重复添加 client-b 必须整体失败
    let error = easytier_core::management::apply_config_patch(
        &core,
        InstanceConfigPatch {
            vpn_portal_clients: vec![VpnPortalClientPatch {
                action: ConfigPatchAction::Add as i32,
                client: Some(VpnPortalClientConfigPb {
                    name: "client-b".to_owned(),
                    virtual_ip: "10.144.144.9/24".to_owned(),
                    groups: Vec::new(),
                }),
            }],
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("duplicate VPN portal client name"),
        "unexpected rejection reason: {error:#}"
    );
    assert_eq!(
        insts[2]
            .get_global_ctx()
            .config
            .get_vpn_portal_config()
            .unwrap()
            .clients
            .len(),
        2,
        "rejected patch must leave the shared TOML model unchanged"
    );

    // 新客户端立即可以握手上线，原客户端不受影响
    {
        let net_ns = NetNS::new(Some(network.namespace("net_f").into()));
        let _g = net_ns.guard();
        let (server_public, client_private) =
            test_wireguard_keys(&portal_config, "client-b").unwrap();
        run_wireguard_client(
            &wireguard_ifname("wg0"),
            "10.1.2.3:22121".parse().unwrap(),
            Key::try_from(server_public.as_slice()).unwrap(),
            Key::try_from(client_private.as_slice()).unwrap(),
            vec!["10.144.144.0/24".to_string()],
            "10.144.144.5".to_owned(),
        )
        .unwrap();
    }
    wait_for_condition(
        || async { ping_test(network.namespace("net_f"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;
    wait_for_condition(
        || async { ping_test(network.namespace("net_d"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;

    // 动态移除 client-a：其会话被拆除，client-b 保持在线
    easytier_core::management::apply_config_patch(
        &core,
        InstanceConfigPatch {
            vpn_portal_clients: vec![VpnPortalClientPatch {
                action: ConfigPatchAction::Remove as i32,
                client: Some(VpnPortalClientConfigPb {
                    name: "client-a".to_owned(),
                    virtual_ip: String::new(),
                    groups: Vec::new(),
                }),
            }],
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();

    wait_for_condition(
        || async { !ping_test(network.namespace("net_d"), "10.144.144.1", None).await },
        Duration::from_secs(20),
    )
    .await;
    wait_for_condition(
        || async { ping_test(network.namespace("net_f"), "10.144.144.1", None).await },
        Duration::from_secs(10),
    )
    .await;

    let info = core.vpn_portal_info().await;
    assert_eq!(info.clients.len(), 1);
    assert_eq!(info.clients[0].name, "client-b");
    assert_eq!(info.clients[0].state, PortalClientState::Online);
    assert_eq!(
        info.clients[0].tunnel_ip,
        Some("10.144.144.5".parse().unwrap())
    );

    // Release the held CoreInstance Arc so drop_insts can observe a clean
    // drop instead of swallowing its debug assertion.
    drop(core);
    drop_insts(insts).await;
}

#[cfg(feature = "wireguard")]
#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn socks5_vpn_portal(
    #[values("10.144.144.1", "10.144.144.3", "10.1.2.4")] dst_addr: &str,
) {
    let network = Arc::new(prepare_linux_namespaces());
    use rand::Rng as _;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use tokio_socks::tcp::socks5::Socks5Stream;

    let _insts = init_three_node_ex(
        &network,
        "tcp",
        |cfg| {
            if cfg.get_inst_name() == "inst3" {
                // 添加子网代理配置
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
            }
            cfg
        },
        false,
    )
    .await;

    let mut buf = vec![0u8; 1024];
    rand::thread_rng().fill(&mut buf[..]);

    let buf_clone = buf.clone();
    let dst_addr_clone = dst_addr.to_owned();
    let task_network = network.clone();
    let task = tokio::spawn(async move {
        let network = task_network;
        let net_ns = if dst_addr_clone == "10.144.144.1" {
            NetNS::new(Some(network.namespace("net_a").into()))
        } else if dst_addr_clone == "10.144.144.3" {
            NetNS::new(Some(network.namespace("net_c").into()))
        } else {
            NetNS::new(Some(network.namespace("net_d").into()))
        };

        let _g = net_ns.guard();

        let socket = TcpListener::bind("0.0.0.0:22222").await.unwrap();
        let (mut st, addr) = socket.accept().await.unwrap();

        if dst_addr_clone == "10.144.144.1" {
            assert_eq!(addr.ip().to_string(), "127.0.0.1".to_string());
        } else if dst_addr_clone == "10.144.144.3" {
            assert_eq!(addr.ip().to_string(), "10.144.144.1".to_string());
        } else {
            assert_eq!(addr.ip().to_string(), "10.1.2.3".to_string());
        }

        let rbuf = &mut [0u8; 1024];
        st.read_exact(rbuf).await.unwrap();
        assert_eq!(rbuf, buf_clone.as_slice());
    });

    let net_ns = if dst_addr == "10.1.2.4" {
        NetNS::new(Some(network.namespace("net_c").into()))
    } else {
        NetNS::new(Some(network.namespace("net_a").into()))
    };
    let _g = net_ns.guard();

    println!("connect to socks5 portal");
    let stream = TcpStream::connect("127.0.0.1:12345").await.unwrap();
    println!("connect to socks5 portal done");

    stream.set_nodelay(true).unwrap();
    let mut conn = Socks5Stream::connect_with_socket(stream, format!("{}:22222", dst_addr))
        .await
        .unwrap();

    conn.write_all(&buf).await.unwrap();
    drop(conn);

    tokio::join!(task).0.unwrap();

    drop_insts(_insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn foreign_network_functional_cluster() {
    let network = prepare_linux_namespaces();
    let process_runtime = CoreProcessRuntime::new();

    let center_node_config1 = get_inst_config(
        "inst1",
        Some(network.namespace("net_a")),
        "10.144.144.1",
        "fd00::1/64",
    );
    center_node_config1
        .set_network_identity(NetworkIdentity::new("center".to_string(), "".to_string()));
    let mut center_inst1 =
        Instance::new_with_process_runtime(center_node_config1, process_runtime.clone());

    let center_node_config2 = get_inst_config(
        "inst2",
        Some(network.namespace("net_b")),
        "10.144.144.2",
        "fd00::2/64",
    );
    center_node_config2
        .set_network_identity(NetworkIdentity::new("center".to_string(), "".to_string()));
    let mut center_inst2 =
        Instance::new_with_process_runtime(center_node_config2, process_runtime.clone());

    let inst1_config = get_inst_config(
        "inst1",
        Some(network.namespace("net_c")),
        "10.144.145.1",
        "fd00:2::1/64",
    );
    inst1_config.set_listeners(vec![]);
    let mut inst1 = Instance::new_with_process_runtime(inst1_config, process_runtime.clone());

    let mut inst2 = Instance::new_with_process_runtime(
        get_inst_config(
            "inst2",
            Some(network.namespace("net_d")),
            "10.144.145.2",
            "fd00:2::2/64",
        ),
        process_runtime,
    );

    center_inst1.run().await.unwrap();
    center_inst2.run().await.unwrap();
    inst1.run().await.unwrap();
    inst2.run().await.unwrap();

    for instance in [&center_inst1, &center_inst2, &inst1, &inst2] {
        set_foreign_network_refresh_interval(instance, 1).await;
    }

    center_inst1.add_connector_url(center_inst2.ring_listener_url());

    inst1.add_connector_url(center_inst1.ring_listener_url());

    inst2.add_connector_url(center_inst2.ring_listener_url());

    println!(
        "inst1 peer map: {:?}",
        inst1.get_core_instance().route_snapshots().await
    );

    wait_for_condition(
        || async { ping_test(network.namespace("net_c"), "10.144.145.2", None).await },
        Duration::from_secs(5),
    )
    .await;

    // connect to two centers, ping should work
    inst1.add_connector_url(center_inst2.ring_listener_url());
    tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
    wait_for_condition(
        || async { ping_test(network.namespace("net_c"), "10.144.145.2", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(vec![center_inst1, center_inst2, inst1, inst2]).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
async fn foreign_network_advertises_listeners_for_direct_connect(
    #[values("tcp", "udp")] protocol: &str,
) {
    use easytier_proto::{
        peer_rpc::{DirectConnectorRpc, DirectConnectorRpcClientFactory, GetIpListRequest},
        rpc_types::controller::BaseController,
    };

    let mut network = TestNetwork::new();
    network.create_bridge("br");
    let process_runtime = CoreProcessRuntime::new();
    let mut instances = Vec::new();
    for (index, name) in ["server_a", "server_b", "client_a", "client_b"]
        .into_iter()
        .enumerate()
    {
        network.create_namespace(
            name,
            &format!("10.81.0.{}/24", index + 1),
            &format!("fd81::{}/64", index + 1),
        );
        network.add_to_bridge("br", name);
        let config = TomlConfigLoader::default();
        config.set_inst_name(name.to_owned());
        config.set_netns(Some(network.namespace(name).to_owned()));
        config.set_network_identity(NetworkIdentity::new(
            if index < 2 {
                "public-net"
            } else {
                "client-net"
            }
            .to_owned(),
            String::new(),
        ));
        config.set_listeners(if index < 2 {
            // Keep listener discovery independent of interface collection in netns.
            vec![
                format!("{protocol}://10.81.0.{}:11010", index + 1)
                    .parse()
                    .unwrap(),
            ]
        } else {
            Vec::new()
        });
        let mut flags = config.get_flags();
        flags.no_tun = true;
        flags.enable_ipv6 = false;
        flags.disable_udp_hole_punching = true;
        flags.disable_tcp_hole_punching = true;
        flags.relay_all_peer_rpc = true;
        if index == 1 {
            // The second server only relays RPC, as in the reported topology.
            flags.relay_network_whitelist = String::new();
            flags.disable_relay_data = true;
        }
        config.set_flags(flags);
        assert!(config.get_mapped_listeners().is_empty());
        let mut instance = Instance::new_with_process_runtime(config, process_runtime.clone());
        instance.run().await.unwrap();
        set_foreign_network_refresh_interval(&instance, 1).await;
        instances.push(instance);
    }
    let [server_a, server_b, client_a, client_b] = instances.as_slice() else {
        unreachable!()
    };
    // Bootstrap only the cluster link and each client's local server.
    // Connections to the other server must use its advertised TCP/UDP listener.
    server_a.add_connector_url(server_b.ring_listener_url());
    client_a.add_connector_url(server_a.ring_listener_url());
    client_b.add_connector_url(server_b.ring_listener_url());

    for (client, remote_server) in [(client_a, server_b), (client_b, server_a)] {
        let client = client.get_core_instance();
        let remote_server = remote_server.get_core_instance();
        wait_for_condition_named(
            || async {
                remote_server
                    .foreign_network_snapshots(false)
                    .await
                    .contains_key("client-net")
            },
            Duration::from_secs(10),
            "client-net foreign network snapshot on remote server",
        )
        .await;
        let remote_peer_id = remote_server.foreign_network_snapshots(false).await["client-net"]
            .my_peer_id_for_this_network;
        wait_for_condition_named(
            || async {
                client
                    .route_snapshots()
                    .await
                    .iter()
                    .any(|route| route.peer_id == remote_peer_id)
            },
            Duration::from_secs(10),
            "route to remote peer on client",
        )
        .await;
        // The reply is routed back by the remote server, so wait until it has
        // learned the client peer in the client network as well.
        let client_peer_id = client.peer_id();
        wait_for_condition_named(
            || async {
                remote_server
                    .foreign_network_has_gateway_for_test("client-net", client_peer_id)
                    .await
                    .unwrap_or(false)
            },
            Duration::from_secs(10),
            "client peer learned by remote server in client-net",
        )
        .await;
        let rpc = client
            .peer_manager()
            .get_peer_rpc_mgr()
            .rpc_client()
            .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
            client.peer_id(),
            remote_peer_id,
            "client-net".to_owned(),
        );
        let listeners = rpc
            .get_ip_list(BaseController::default(), GetIpListRequest {})
            .await
            .unwrap()
            .listeners
            .into_iter()
            .map(url::Url::from)
            .collect::<Vec<_>>();
        assert_eq!(listeners, remote_server.running_listeners());
        wait_for_condition_named(
            || async {
                client.peer_snapshots().await.iter().any(|peer| {
                    peer.peer_id == remote_peer_id
                        && peer.conns.iter().any(|conn| {
                            conn.is_client
                                && conn
                                    .tunnel
                                    .as_ref()
                                    .is_some_and(|tunnel| tunnel.tunnel_type == protocol)
                        })
                })
            },
            Duration::from_secs(10),
            "direct connection over {protocol}",
        )
        .await;
    }
    drop_insts(instances).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn manual_reconnector(#[values(true, false)] is_foreign: bool) {
    let network = prepare_linux_namespaces();
    let process_runtime = CoreProcessRuntime::new();

    let center_node_config = get_inst_config(
        "inst1",
        Some(network.namespace("net_a")),
        "10.144.144.1",
        "fd00::1/64",
    );
    if is_foreign {
        center_node_config
            .set_network_identity(NetworkIdentity::new("center".to_string(), "".to_string()));
    }
    let mut center_inst =
        Instance::new_with_process_runtime(center_node_config, process_runtime.clone());

    let inst1_config = get_inst_config(
        "inst1",
        Some(network.namespace("net_b")),
        "10.144.145.1",
        "fd00:1::1/64",
    );
    inst1_config.set_listeners(vec![]);
    let mut inst1 = Instance::new_with_process_runtime(inst1_config, process_runtime.clone());

    let mut inst2 = Instance::new_with_process_runtime(
        get_inst_config(
            "inst2",
            Some(network.namespace("net_c")),
            "10.144.145.2",
            "fd00:1::2/64",
        ),
        process_runtime,
    );

    center_inst.run().await.unwrap();
    inst1.run().await.unwrap();
    inst2.run().await.unwrap();

    assert_ne!(inst1.ring_listener_url(), center_inst.ring_listener_url());
    assert_ne!(inst2.ring_listener_url(), center_inst.ring_listener_url());

    inst1.add_connector_url(center_inst.ring_listener_url());

    inst2.add_connector_url(center_inst.ring_listener_url());

    tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;

    let center_inst_peer_id = if !is_foreign {
        center_inst.peer_id()
    } else {
        let network_name = inst1.get_global_ctx().get_network_identity().network_name;
        center_inst
            .get_core_instance()
            .foreign_network_snapshots(false)
            .await
            .get(&network_name)
            .map(|network| network.my_peer_id_for_this_network)
            .unwrap()
    };

    let conns_len = inst1
        .get_core_instance()
        .peer_snapshots()
        .await
        .into_iter()
        .find(|peer| peer.peer_id == center_inst_peer_id)
        .map_or(0, |peer| peer.conns.len());

    assert!(conns_len > 0);

    wait_for_condition(
        || async { ping_test(network.namespace("net_b"), "10.144.145.2", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(vec![center_inst, inst1, inst2]).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn port_forward_test(
    #[values(true, false)] no_tun: bool,
    #[values(64, 1900)] buf_size: u64,
    #[values(true, false)] enable_kcp: bool,
    #[values(true, false)] dst_disable_kcp_input: bool,
    #[values(true, false)] disable_relay_kcp: bool,
) {
    let network = prepare_linux_namespaces();

    let _insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst1" {
                cfg.set_port_forwards(vec![
                    // test port forward to other virtual node
                    PortForwardRule {
                        bind_addr: "0.0.0.0:23456".parse().unwrap(),
                        dst_addr: "10.144.144.3:23456".parse().unwrap(),
                        proto: "tcp".to_string(),
                    }
                    .into(),
                    // test port forward to subnet proxy
                    PortForwardRule {
                        bind_addr: "0.0.0.0:23457".parse().unwrap(),
                        dst_addr: "10.1.2.4:23457".parse().unwrap(),
                        proto: "tcp".to_string(),
                    }
                    .into(),
                    // test udp port forward to other virtual node
                    PortForwardRule {
                        bind_addr: "0.0.0.0:23458".parse().unwrap(),
                        dst_addr: "10.144.144.3:23458".parse().unwrap(),
                        proto: "udp".to_string(),
                    }
                    .into(),
                    // test udp port forward to subnet proxy
                    PortForwardRule {
                        bind_addr: "0.0.0.0:23459".parse().unwrap(),
                        dst_addr: "10.1.2.4:23459".parse().unwrap(),
                        proto: "udp".to_string(),
                    }
                    .into(),
                ]);

                let mut flags = cfg.get_flags();
                flags.no_tun = no_tun;
                flags.enable_kcp_proxy = enable_kcp;
                cfg.set_flags(flags);
            } else if cfg.get_inst_name() == "inst3" {
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
                let mut flags = cfg.get_flags();
                flags.disable_kcp_input = dst_disable_kcp_input;
                cfg.set_flags(flags);
            } else if cfg.get_inst_name() == "inst2" {
                let mut flags = cfg.get_flags();
                flags.disable_relay_kcp = disable_relay_kcp;
                cfg.set_flags(flags);
            }

            cfg
        },
        false,
    )
    .await;

    let tcp_listener = core_tcp_listener("tcp://0.0.0.0:23456".parse().unwrap());
    let tcp_connector = core_tcp_dialer("tcp://127.0.0.1:23456".parse().unwrap());

    let mut buf = vec![0; buf_size as usize];
    rand::thread_rng().fill(&mut buf[..]);

    // Allow the UDP connector's three-second handshake deadline to complete.
    // Echo and shutdown retain their separate one-second deadlines.
    let connect_timeout = Duration::from_secs(5);
    _tunnel_pingpong_netns_with_timeout(
        tcp_listener,
        tcp_connector,
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        connect_timeout,
    )
    .await
    .unwrap();

    let tcp_listener = core_tcp_listener("tcp://0.0.0.0:23457".parse().unwrap());
    let tcp_connector = core_tcp_dialer("tcp://127.0.0.1:23457".parse().unwrap());

    let mut buf = vec![0; buf_size as usize];
    rand::thread_rng().fill(&mut buf[..]);

    _tunnel_pingpong_netns_with_timeout(
        tcp_listener,
        tcp_connector,
        NetNS::new(Some(network.namespace("net_d").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        connect_timeout,
    )
    .await
    .unwrap();

    let udp_listener = core_udp_listener("udp://0.0.0.0:23458".parse().unwrap());
    let udp_connector = core_udp_dialer("udp://127.0.0.1:23458".parse().unwrap());

    let mut buf = vec![0; buf_size as usize];
    rand::thread_rng().fill(&mut buf[..]);

    _tunnel_pingpong_netns_with_timeout(
        udp_listener,
        udp_connector,
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        connect_timeout,
    )
    .await
    .unwrap();

    let udp_listener = core_udp_listener("udp://0.0.0.0:23459".parse().unwrap());
    let udp_connector = core_udp_dialer("udp://127.0.0.1:23459".parse().unwrap());

    let mut buf = vec![0; buf_size as usize];
    rand::thread_rng().fill(&mut buf[..]);

    _tunnel_pingpong_netns_with_timeout(
        udp_listener,
        udp_connector,
        NetNS::new(Some(network.namespace("net_d").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        connect_timeout,
    )
    .await
    .unwrap();

    drop_insts(_insts).await;
}

#[rstest::rstest]
#[case(false, false)]
#[case(true, false)]
#[case(true, true)]
#[serial_test::serial]
#[tokio::test]
pub async fn port_forward_with_inbound_default_drop_acl_test(
    #[case] dhcp: bool,
    #[case] enable_quic_proxy: bool,
) {
    let network = prepare_linux_namespaces();
    use crate::proto::acl::*;

    let acl = Acl {
        acl_v1: Some(AclV1 {
            chains: vec![Chain {
                name: "drop_unsolicited_inbound".to_string(),
                chain_type: ChainType::Inbound as i32,
                enabled: true,
                default_action: Action::Drop as i32,
                ..Default::default()
            }],
            ..Default::default()
        }),
    };

    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst1" {
                if dhcp {
                    cfg.set_ipv4(None);
                    cfg.set_dhcp(true);
                }
                cfg.set_acl(Some(acl.clone()));
                cfg.set_port_forwards(vec![
                    PortForwardRule {
                        bind_addr: "0.0.0.0:23456".parse().unwrap(),
                        dst_addr: "10.144.144.3:23456".parse().unwrap(),
                        proto: "tcp".to_string(),
                    }
                    .into(),
                    PortForwardRule {
                        bind_addr: "0.0.0.0:23457".parse().unwrap(),
                        dst_addr: "10.1.2.4:23457".parse().unwrap(),
                        proto: "tcp".to_string(),
                    }
                    .into(),
                ]);

                let mut flags = cfg.get_flags();
                flags.no_tun = true;
                flags.enable_kcp_proxy = false;
                flags.enable_quic_proxy = enable_quic_proxy;
                cfg.set_flags(flags);
            } else if cfg.get_inst_name() == "inst3" {
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();

                let mut flags = cfg.get_flags();
                flags.disable_kcp_input = true;
                flags.disable_quic_input = !enable_quic_proxy;
                cfg.set_flags(flags);
            } else if cfg.get_inst_name() == "inst2" {
                let mut flags = cfg.get_flags();
                flags.disable_relay_kcp = true;
                cfg.set_flags(flags);
            }

            cfg
        },
        false,
    )
    .await;

    if dhcp {
        wait_for_condition(
            || async { insts[0].get_global_ctx().get_ipv4().is_some() },
            Duration::from_secs(5),
        )
        .await;
    }

    // The port forward resolves its destination through the outbound packet
    // router, which can lag behind the peer route snapshots that
    // `init_three_node_ex` waits for. Gate on the router itself so the first
    // forwarded connection is not reset by a transient lookup miss.
    for dst in ["10.144.144.3", "10.1.2.4"] {
        let dst: std::net::Ipv4Addr = dst.parse().unwrap();
        wait_for_condition_named(
            || async {
                !insts[0]
                    .get_core_instance()
                    .peer_manager()
                    .get_msg_dst_peer_ipv4(&dst)
                    .await
                    .0
                    .is_empty()
            },
            Duration::from_secs(10),
            "port forward destination route",
        )
        .await;
    }

    for (bind_port, server_ns) in [
        (23456, network.namespace("net_c")),
        (23457, network.namespace("net_d")),
    ] {
        let tcp_listener = core_tcp_listener(format!("tcp://0.0.0.0:{bind_port}").parse().unwrap());
        let tcp_connector =
            core_tcp_dialer(format!("tcp://127.0.0.1:{bind_port}").parse().unwrap());

        let mut buf = vec![0; 64];
        rand::thread_rng().fill(&mut buf[..]);

        let result = _tunnel_pingpong_netns_with_timeout(
            tcp_listener,
            tcp_connector,
            NetNS::new(Some(server_ns.into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf,
            Duration::from_secs(1),
        )
        .await;

        let stats = insts[0].get_core_instance().acl_stats();
        println!(
            "port forward source bind_port={} dhcp={} enable_quic_proxy={} ACL stats: {}",
            bind_port, dhcp, enable_quic_proxy, stats
        );

        assert!(
            result.is_ok(),
            "port-forward TCP should complete through outbound ACL state, bind_port={}, dhcp={}, enable_quic_proxy={}; stats: {}",
            bind_port,
            dhcp,
            enable_quic_proxy,
            stats,
        );
    }

    drop_insts(insts).await;
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test]
pub async fn relay_bps_limit_test(#[values(100, 200, 400, 800)] bps_limit: u64) {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst2" {
                cfg.set_network_identity(NetworkIdentity::new(
                    "public".to_string(),
                    "public".to_string(),
                ));
                let mut f = cfg.get_flags();
                f.foreign_relay_bps_limit = bps_limit * 1024;
                cfg.set_flags(f);
            }
            cfg
        },
        true,
    )
    .await;

    // connect to virtual ip (no tun mode)
    let tcp_listener = core_tcp_listener("tcp://0.0.0.0:22223".parse().unwrap());
    let tcp_connector = core_tcp_dialer("tcp://10.144.144.3:22223".parse().unwrap());

    // The relay keys its forward limiter by the peer network name, which is
    // the dialing instance's identity, not inst2's own "public" one.
    let relay_network = insts[0].get_core_instance().network_name_for_test();
    let meter = || relay_forward_metered_bytes(&insts[1], &relay_network);

    let (bps, metered) = _tunnel_bench_netns(
        tcp_listener,
        tcp_connector,
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        Some(&meter),
    )
    .await;
    let metered = metered.expect("metered window should be sampled");

    println!(
        "payload bps: {}, metered: {} over {:?}",
        bps, metered.0, metered.1
    );
    assert_limited_bps(metered, bps, bps_limit);

    drop_insts(insts).await;
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test]
pub async fn instance_recv_bps_limit_test(#[values(100, 800)] bps_limit: u64) {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "tcp",
        |cfg| {
            if cfg.get_inst_name() == "inst2" {
                let mut f = cfg.get_flags();
                f.instance_recv_bps_limit = bps_limit * 1024;
                cfg.set_flags(f);
            }
            cfg
        },
        false,
    )
    .await;

    let tcp_listener = core_tcp_listener("tcp://0.0.0.0:22223".parse().unwrap());
    let tcp_connector = core_tcp_dialer("tcp://10.144.144.3:22223".parse().unwrap());

    let meter = || instance_recv_metered_bytes(&insts[1]);

    let (bps, metered) = _tunnel_bench_netns(
        tcp_listener,
        tcp_connector,
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        Some(&meter),
    )
    .await;
    let metered = metered.expect("metered window should be sampled");

    println!(
        "payload bps: {}, metered: {} over {:?}",
        bps, metered.0, metered.1
    );
    assert_limited_bps(metered, bps, bps_limit);

    drop_insts(insts).await;
}

fn relay_forward_metered_bytes(inst: &Instance, network_name: &str) -> u64 {
    inst.get_core_instance()
        .foreign_forward_metered_bytes_for_test(network_name)
        .expect("relay forward limiter should be configured")
}

fn instance_recv_metered_bytes(inst: &Instance) -> u64 {
    inst.get_core_instance()
        .instance_recv_metered_bytes_for_test()
        .expect("instance receive limiter should be configured")
}

fn assert_limited_bps(metered: (u64, Duration), payload_bps: usize, bps_limit: u64) {
    // The limiter charges each packet with its EasyTier payload length, which
    // includes the inner IP and transport headers, so its counter is the rate
    // it actually enforced. The benchmark only sees TCP application payload,
    // so comparing the two directly made this assertion flaky. The window
    // starts once the initial bucket burst is drained.
    let (bytes, window) = metered;
    let expected = bps_limit as f64 * 1024.0 * window.as_secs_f64();
    let slack = expected * 0.05;
    assert!(
        (bytes as f64) >= expected - slack && (bytes as f64) <= expected + slack,
        "metered: {} over {:?}, expected: {:.0}..={:.0}",
        bytes,
        window,
        expected - slack,
        expected + slack
    );

    // Encapsulation only shrinks the payload the receiver sees, so a limiter
    // whose rejection the forwarding path ignores still shows up here. The
    // benchmark rounds its window down to whole seconds, which inflates the
    // payload rate by a few percent, hence the same 50 KiB/s headroom.
    let payload_bps = payload_bps as u64 / 1024;
    assert!(
        payload_bps <= bps_limit + 50,
        "payload bps: {}, expected: <= {}",
        payload_bps,
        bps_limit + 50
    );
}

// End-to-end tests of the shared node's relay traffic policy. inst1 and inst3
// form a foreign network that can only reach each other through the shared
// node inst2, so every byte between them is relayed and subject to the policy.

/// Builds the three nodes with inst2 as a shared node using `set_flags`, and
/// returns them with the name of the foreign network inst2 relays.
async fn init_relay_policy_nodes(
    network: &TestNetwork,
    set_flags: impl Fn(&mut crate::proto::common::Flags),
) -> (Vec<Instance>, String) {
    let insts = init_three_node_ex(
        network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst2" {
                cfg.set_network_identity(NetworkIdentity::new(
                    "public".to_string(),
                    "public".to_string(),
                ));
                let mut f = cfg.get_flags();
                set_flags(&mut f);
                cfg.set_flags(f);
            }
            cfg
        },
        true,
    )
    .await;
    let relay_network = insts[0].get_core_instance().network_name_for_test();
    (insts, relay_network)
}

fn relay_traffic(
    inst: &Instance,
    network_name: &str,
) -> easytier_core::peers::foreign_network::NetworkTrafficSnapshot {
    inst.get_core_instance()
        .foreign_network_traffic()
        .into_iter()
        .find(|n| n.network_name == network_name)
        .unwrap_or_else(|| panic!("no relay traffic recorded for {network_name}"))
}

/// Relay data of `network_name` the shared node let through. The policy
/// charges whole packets, so this is exactly the rate its limits enforce.
fn relayed_data_bytes(inst: &Instance, network_name: &str) -> u64 {
    inst.get_core_instance()
        .foreign_network_traffic()
        .into_iter()
        .find(|n| n.network_name == network_name)
        .map_or(0, |n| n.relayed_data_bytes)
}

/// Runs the 10 s relay benchmark from inst1 to inst3 and returns the payload
/// rate the receiver saw and the relay data metered after the initial burst.
async fn bench_relay(
    network: &TestNetwork,
    shared: &Instance,
    network_name: &str,
    port: u16,
) -> (usize, (u64, Duration)) {
    let meter = || relayed_data_bytes(shared, network_name);
    let (bps, metered) = _tunnel_bench_netns(
        core_tcp_listener(format!("tcp://0.0.0.0:{port}").parse().unwrap()),
        core_tcp_dialer(format!("tcp://10.144.144.3:{port}").parse().unwrap()),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        Some(&meter),
    )
    .await;
    (bps, metered.expect("metered window should be sampled"))
}

/// Pushes bulk data from inst1 to inst3 until `done` holds, for at most the
/// benchmark's 10 s. Returns whether `done` became true. The transfer may
/// fail once the policy disconnects the network, which is expected here.
async fn relay_load_until(
    network: &TestNetwork,
    port: u16,
    mut done: impl FnMut() -> bool,
) -> bool {
    use futures::FutureExt as _;
    let load = std::panic::AssertUnwindSafe(_tunnel_bench_netns(
        core_tcp_listener(format!("tcp://0.0.0.0:{port}").parse().unwrap()),
        core_tcp_dialer(format!("tcp://10.144.144.3:{port}").parse().unwrap()),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        None,
    ))
    .catch_unwind();
    tokio::pin!(load);
    loop {
        if done() {
            return true;
        }
        tokio::select! {
            _ = &mut load => return done(),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

async fn wait_until(mut done: impl FnMut() -> bool, timeout: Duration) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    done()
}

/// Whether a TCP connection from inst1 to inst3 (only reachable through the
/// shared node) can exchange data within a few seconds.
async fn relay_reachable(network: &TestNetwork, port: u16) -> bool {
    let mut buf = vec![0; 64];
    rand::thread_rng().fill(&mut buf[..]);
    _tunnel_pingpong_netns_with_timeout(
        core_tcp_listener(format!("tcp://0.0.0.0:{port}").parse().unwrap()),
        core_tcp_dialer(format!("tcp://10.144.144.3:{port}").parse().unwrap()),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf,
        Duration::from_secs(3),
    )
    .await
    .is_ok()
}

async fn foreign_network_connected(shared: &Instance, network_name: &str) -> bool {
    shared
        .get_core_instance()
        .foreign_network_snapshots(false)
        .await
        .contains_key(network_name)
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test]
pub async fn relay_traffic_manual_limit_test(#[values(100, 400)] bps_limit: u64) {
    let network = prepare_linux_namespaces();
    let (insts, net) = init_relay_policy_nodes(&network, |_| {}).await;
    insts[1]
        .get_core_instance()
        .set_foreign_network_rate_limit(&net, Some(bps_limit * 1024));

    let (bps, metered) = bench_relay(&network, &insts[1], &net, 22223).await;
    println!(
        "payload bps: {bps}, metered: {} over {:?}",
        metered.0, metered.1
    );
    assert_limited_bps(metered, bps, bps_limit);

    let traffic = relay_traffic(&insts[1], &net);
    println!("relay traffic: {traffic:?}");
    assert_eq!(traffic.manual_limit_bps, Some(bps_limit * 1024));
    assert!(traffic.online);
    assert_eq!(traffic.peer_count, 2);
    assert!(
        traffic.dropped_bytes > 0,
        "a saturated limit should drop traffic"
    );
    assert!(traffic.relayed_data_bytes >= metered.0);
    assert!(traffic.relayed_bytes >= traffic.relayed_data_bytes);

    drop_insts(insts).await;
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test]
pub async fn relay_traffic_total_limit_test() {
    const CONFIGURED_KIB: u64 = 400;
    const OVERRIDE_KIB: u64 = 100;
    let network = prepare_linux_namespaces();
    let (insts, net) = init_relay_policy_nodes(&network, |f| {
        f.foreign_relay_total_bps_limit = CONFIGURED_KIB * 1024;
    })
    .await;
    let core = insts[1].get_core_instance();

    // The limit from the flags applies from the first packet.
    let (bps, metered) = bench_relay(&network, &insts[1], &net, 22223).await;
    println!(
        "configured: payload bps: {bps}, metered: {} over {:?}",
        metered.0, metered.1
    );
    assert_limited_bps(metered, bps, CONFIGURED_KIB);
    let total = core.foreign_network_traffic_policy().total;
    println!("total after configured phase: {total:?}");
    assert_eq!(total.limit_bps, Some(CONFIGURED_KIB * 1024));
    assert!(!total.overridden);
    assert!(
        total.dropped_bytes > 0,
        "a saturated total limit should drop traffic"
    );

    // A runtime override replaces it without a restart.
    core.set_foreign_relay_total_limit(Some(Some(OVERRIDE_KIB * 1024)));
    let (bps, metered) = bench_relay(&network, &insts[1], &net, 22224).await;
    println!(
        "override: payload bps: {bps}, metered: {} over {:?}",
        metered.0, metered.1
    );
    assert_limited_bps(metered, bps, OVERRIDE_KIB);
    let total = core.foreign_network_traffic_policy().total;
    assert_eq!(total.limit_bps, Some(OVERRIDE_KIB * 1024));
    assert!(total.overridden);

    drop_insts(insts).await;
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test]
pub async fn relay_traffic_quota_throttle_test() {
    const QUOTA_MIB: u64 = 2;
    const EXCEEDED_KIB: u64 = 100;
    let network = prepare_linux_namespaces();
    let (insts, net) = init_relay_policy_nodes(&network, |f| {
        f.foreign_network_traffic_quota_mb = QUOTA_MIB;
        f.foreign_network_quota_exceeded_bps = EXCEEDED_KIB * 1024;
    })
    .await;

    // Use up the quota at full speed.
    let throttled = relay_load_until(&network, 22223, || {
        relay_traffic(&insts[1], &net).quota_limit_bps.is_some()
    })
    .await;
    let traffic = relay_traffic(&insts[1], &net);
    println!("relay traffic after quota: {traffic:?}");
    assert!(throttled, "the quota should throttle the network");
    assert_eq!(traffic.quota_limit_bps, Some(EXCEEDED_KIB * 1024));
    assert!(traffic.period_bytes >= QUOTA_MIB * 1024 * 1024);
    assert!(
        !traffic.banned,
        "a configured exceeded rate throttles instead of banning"
    );

    // From now on the network is held to the exceeded rate.
    let (bps, metered) = bench_relay(&network, &insts[1], &net, 22224).await;
    println!(
        "throttled: payload bps: {bps}, metered: {} over {:?}",
        metered.0, metered.1
    );
    assert_limited_bps(metered, bps, EXCEEDED_KIB);
    assert!(foreign_network_connected(&insts[1], &net).await);

    drop_insts(insts).await;
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test]
pub async fn relay_traffic_quota_ban_test() {
    const QUOTA_MIB: u64 = 2;
    let network = prepare_linux_namespaces();
    let (insts, net) = init_relay_policy_nodes(&network, |f| {
        f.foreign_network_traffic_quota_mb = QUOTA_MIB;
        f.foreign_network_quota_exceeded_bps = 0;
    })
    .await;
    let core = insts[1].get_core_instance();
    let banned_by_quota = || {
        let traffic = relay_traffic(&insts[1], &net);
        traffic.banned && traffic.ban_by_quota
    };

    // Exceeding the quota bans the network until its period ends.
    let banned = relay_load_until(&network, 22223, banned_by_quota).await;
    let traffic = relay_traffic(&insts[1], &net);
    println!("relay traffic after quota: {traffic:?}");
    assert!(banned, "the quota should ban the network");
    assert!(traffic.period_bytes >= QUOTA_MIB * 1024 * 1024);
    // The ban applies on the packet that reaches the quota; only packets
    // already being forwarded at that moment can still get through.
    assert!(
        traffic.period_bytes < (QUOTA_MIB * 1024 + 256) * 1024,
        "the network went too far over its quota: {} bytes",
        traffic.period_bytes
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let until = traffic
        .ban_until_unix
        .expect("a quota ban ends with its period");
    assert!(
        until > now + 3600,
        "the default period lasts a day, ban until {until}"
    );

    // Its peers are disconnected ...
    wait_for_condition_named(
        || async { !foreign_network_connected(&insts[1], &net).await },
        Duration::from_secs(5),
        "banned network to be disconnected",
    )
    .await;
    // ... and stay out: the peers keep reconnecting and are rejected.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        !foreign_network_connected(&insts[1], &net).await,
        "a banned network must not reconnect"
    );
    // Route entries outlive the disconnect for a while, so check that data
    // really can't get through rather than looking at the route table.
    assert!(
        !relay_reachable(&network, 22224).await,
        "inst1 must not reach inst3 while the network is banned"
    );

    // unban alone does not help: the period's traffic is still over quota.
    assert!(core.unban_foreign_network(&net));
    assert!(
        wait_until(banned_by_quota, Duration::from_secs(3)).await,
        "the quota should ban the network again after unban"
    );

    // reset clears the period, lifts the quota ban and lets the peers back in.
    assert_eq!(core.reset_foreign_network_traffic(Some(net.as_str())), 1);
    let traffic = relay_traffic(&insts[1], &net);
    assert!(!traffic.banned);
    assert!(traffic.period_bytes < QUOTA_MIB * 1024 * 1024);
    wait_for_condition_named(
        || async { foreign_network_connected(&insts[1], &net).await },
        Duration::from_secs(30),
        "network to reconnect after reset",
    )
    .await;
    let mut reachable = false;
    for port in 22225..22235 {
        if relay_reachable(&network, port).await {
            reachable = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(reachable, "inst1 should reach inst3 again after reset");

    drop_insts(insts).await;
}

async fn assert_peer_admission_blocked(inst: &Instance, url: url::Url) {
    let ip = url
        .host_str()
        .expect("test URL should have a host")
        .parse()
        .expect("test URL should have a literal IP");
    let target = std::net::SocketAddr::new(ip, url.port().expect("test URL should have a port"));
    let host = crate::instance::host::native_instance_host(inst.get_global_ctx());
    let protocol = crate::tunnel::protocol::runtime_client_protocol_upgrader(inst.get_global_ctx());
    let core = inst.get_core_instance();
    let connect = async {
        let connected = match url.scheme() {
            "tcp" => easytier_core::connectivity::transport::ConnectedTransport::Tcp(
                easytier_core::socket::tcp::VirtualTcpSocketFactory::connect_tcp(
                    host.as_ref(),
                    easytier_core::socket::tcp::TcpConnectOptions::direct_connect(target),
                )
                .await?,
            ),
            "udp" => easytier_core::connectivity::transport::ConnectedTransport::Udp(
                easytier_core::connectivity::transport::connect_udp(
                    host,
                    target,
                    Vec::new(),
                    easytier_core::socket::udp::UdpBindOptions::direct_connect(),
                    easytier_core::connectivity::transport::UdpSessionMode::EasyTierMux,
                )
                .await?,
            ),
            scheme => panic!("unsupported test scheme: {scheme}"),
        };
        let tunnel = easytier_core::connectivity::protocol::ClientProtocolUpgrader::upgrade_client(
            protocol.as_ref(),
            connected,
            url,
        )
        .await?;
        core.admit_client_tunnel_for_test(tunnel)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    };
    let result = tokio::time::timeout(Duration::from_millis(100), connect).await;
    assert!(matches!(result, Err(_) | Ok(Err(_))));
}

use std::fs;
use std::io;

fn print_all_fds() -> io::Result<()> {
    let fd_dir = "/proc/self/fd";

    // 读取 /proc/self/fd 目录中的所有条目
    for entry in fs::read_dir(fd_dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let fd_str = file_name.to_string_lossy();

        // 尝试解析为数字（跳过 . 和 ..）
        if let Ok(fd_num) = fd_str.parse::<i32>() {
            // 获取文件描述符指向的文件路径（如果可能）
            let target_path = format!("{}/{}", fd_dir, fd_num);
            match fs::read_link(&target_path) {
                Ok(target) => {
                    println!("FD {}: {}", fd_num, target.to_string_lossy());
                }
                Err(e) => {
                    println!("FD {}: (unreadable: {})", fd_num, e);
                }
            }
        }
    }
    Ok(())
}

#[rstest::rstest]
#[serial_test::serial]
#[tokio::test]
async fn avoid_tunnel_loop_back_to_virtual_network(
    #[values(true, false)] no_tun: bool,
    #[values(true, false)] enable_kcp_proxy: bool,
    #[values(true, false)] enable_quic_proxy: bool,
) {
    if enable_kcp_proxy && enable_quic_proxy {
        return;
    }

    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if matches!(cfg.get_inst_name().as_str(), "inst2" | "inst3") {
                let mut flags = cfg.get_flags();
                flags.no_tun = no_tun;
                cfg.set_flags(flags);
            }

            if cfg.get_inst_name().as_str() == "inst1" {
                let mut flags = cfg.get_flags();
                flags.enable_kcp_proxy = enable_kcp_proxy;
                flags.enable_quic_proxy = enable_quic_proxy;
                cfg.set_flags(flags);
            }

            if cfg.get_inst_name().as_str() == "inst3" {
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
            }

            cfg
        },
        false,
    )
    .await;

    assert_peer_admission_blocked(&insts[0], "tcp://10.144.144.2:11010".parse().unwrap()).await;

    assert_peer_admission_blocked(&insts[0], "udp://10.144.144.3:11010".parse().unwrap()).await;

    assert_peer_admission_blocked(&insts[0], "tcp://10.1.2.3:11010".parse().unwrap()).await;

    assert_peer_admission_blocked(&insts[0], "udp://10.1.2.3:11010".parse().unwrap()).await;

    drop_insts(insts).await;

    let _ = print_all_fds();
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn acl_rule_test_inbound(
    #[values(true, false)] enable_kcp_proxy: bool,
    #[values(true, false)] enable_quic_proxy: bool,
) {
    let network = prepare_linux_namespaces();
    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;
    use rand::Rng;
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst1" {
                let mut flags = cfg.get_flags();
                flags.enable_kcp_proxy = enable_kcp_proxy;
                flags.enable_quic_proxy = enable_quic_proxy;
                cfg.set_flags(flags);
            }
            cfg
        },
        false,
    )
    .await;

    // 构造 ACL 配置
    use crate::proto::acl::*;
    let mut acl = Acl::default();
    let mut acl_v1 = AclV1::default();

    let mut chain = Chain {
        name: "test_inbound".to_string(),
        chain_type: ChainType::Inbound as i32,
        enabled: true,
        ..Default::default()
    };

    // 禁止 8080
    let deny_rule = Rule {
        name: "deny_8080".to_string(),
        priority: 200,
        enabled: true,
        action: Action::Drop as i32,
        protocol: Protocol::Any as i32,
        ports: vec!["8080".to_string()],
        ..Default::default()
    };
    chain.rules.push(deny_rule);

    // 允许其他
    let allow_rule = Rule {
        name: "allow_all".to_string(),
        priority: 100,
        enabled: true,
        action: Action::Allow as i32,
        protocol: Protocol::Any as i32,
        stateful: true,
        ..Default::default()
    };
    chain.rules.push(allow_rule);

    // 禁止 src ip 为 10.144.144.2 的流量
    let deny_rule = Rule {
        name: "deny_10.144.144.2".to_string(),
        priority: 200,
        enabled: true,
        action: Action::Drop as i32,
        protocol: Protocol::Any as i32,
        source_ips: vec!["10.144.144.2/32".to_string()],
        ..Default::default()
    };
    chain.rules.push(deny_rule);

    acl_v1.chains.push(chain);
    acl.acl_v1 = Some(acl_v1);

    // convert acl to to toml
    let acl_toml = toml::to_string(&acl).unwrap();
    println!("ACL TOML: {}", acl_toml);

    reload_instance_acl(&insts[2], Some(&acl)).await;

    // TCP 测试部分
    {
        // 2. 在 inst2 上监听 8080 和 8081
        let listener_8080 = core_tcp_listener("tcp://0.0.0.0:8080".parse().unwrap());
        let listener_8081 = core_tcp_listener("tcp://0.0.0.0:8081".parse().unwrap());
        let listener_8082 = core_tcp_listener("tcp://0.0.0.0:8082".parse().unwrap());

        // 3. inst1 作为客户端，尝试连接 inst2 的 8080（应被拒绝）和 8081（应被允许）
        let connector_8080 =
            core_tcp_dialer(format!("tcp://{}:8080", "10.144.144.3").parse().unwrap());
        let connector_8081 =
            core_tcp_dialer(format!("tcp://{}:8081", "10.144.144.3").parse().unwrap());
        let connector_8082 =
            core_tcp_dialer(format!("tcp://{}:8082", "10.144.144.3").parse().unwrap());

        // 4. 构造测试数据
        let mut buf = vec![0; 32];
        rand::thread_rng().fill(&mut buf[..]);

        // 5. 8081 应该可以 pingpong 成功
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8081,
            connector_8081,
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_secs(5),
        )
        .await;
        assert!(result.is_ok(), "{}", result.unwrap_err());

        // 6. 8080 应该连接失败（被 ACL 拦截）
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8080,
            connector_8080,
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_millis(500),
        )
        .await;

        assert!(result.is_err(), "TCP 连接 8080 应被 ACL 拦截，不能成功");

        // 7. 从 10.144.144.2 连接 8082 应该连接失败（被 ACL 拦截）
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8082,
            connector_8082,
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_b").into())),
            buf.clone(),
            Duration::from_millis(500),
        )
        .await;

        assert!(result.is_err(), "TCP 连接 8082 应被 ACL 拦截，不能成功");

        let stats = insts[2].get_core_instance().acl_stats();
        println!("stats: {:?}", stats);
    }

    // UDP 测试部分
    {
        // 1. 在 inst2 上监听 UDP 8080 和 8081
        let listener_8080 = core_udp_listener("udp://0.0.0.0:8080".parse().unwrap());
        let listener_8081 = core_udp_listener("udp://0.0.0.0:8081".parse().unwrap());

        // 2. inst1 作为客户端，尝试连接 inst2 的 8080（应被拒绝）和 8081（应被允许）
        let connector_8080 =
            core_udp_dialer(format!("udp://{}:8080", "10.144.144.3").parse().unwrap());
        let connector_8081 =
            core_udp_dialer(format!("udp://{}:8081", "10.144.144.3").parse().unwrap());

        // 3. 构造测试数据
        let mut buf = vec![0; 32];
        rand::thread_rng().fill(&mut buf[..]);

        // 4. 8081 应该可以 pingpong 成功
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8081,
            connector_8081,
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_secs(5),
        )
        .await;
        assert!(result.is_ok(), "{}", result.unwrap_err());

        // 5. 8080 应该连接失败（被 ACL 拦截）
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8080,
            connector_8080,
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_millis(500),
        )
        .await;

        assert!(result.is_err(), "UDP 连接 8080 应被 ACL 拦截，不能成功");

        let stats = insts[2].get_core_instance().acl_stats();
        println!("stats: {}", stats);
    }

    // remove acl, 8080 should succ
    reload_instance_acl(&insts[2], None).await;

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn acl_inbound_default_drop_blocks_bidirectional_icmp() {
    let network = prepare_linux_namespaces();
    use crate::proto::acl::*;

    let insts = init_three_node(&network, "udp").await;
    let mut acl = Acl::default();
    let mut acl_v1 = AclV1::default();
    acl_v1.chains.push(Chain {
        name: "drop_inbound".to_string(),
        chain_type: ChainType::Inbound as i32,
        enabled: true,
        default_action: Action::Drop as i32,
        ..Default::default()
    });
    acl.acl_v1 = Some(acl_v1);

    reload_instance_acl(&insts[0], Some(&acl)).await;
    reload_instance_acl(&insts[1], Some(&acl)).await;

    for payload_size in [None, Some(5 * 1024)] {
        for _ in 0..2 {
            assert!(!ping_test(network.namespace("net_a"), "10.144.144.2", payload_size).await);
            assert!(!ping_test(network.namespace("net_b"), "10.144.144.1", payload_size).await);
        }
    }

    reload_instance_acl(&insts[1], None).await;
    for payload_size in [None, Some(5 * 1024)] {
        wait_for_condition(
            || async { ping_test(network.namespace("net_a"), "10.144.144.2", payload_size).await },
            Duration::from_secs(5),
        )
        .await;
        assert!(!ping_test(network.namespace("net_b"), "10.144.144.1", payload_size).await);
    }

    drop_insts(insts).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn acl_rule_test_subnet_proxy(
    #[values(true, false)] enable_kcp_proxy: bool,
    #[values(true, false)] enable_quic_proxy: bool,
) {
    let network = Arc::new(prepare_linux_namespaces());
    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;
    use rand::Rng;

    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst1" {
                let mut flags = cfg.get_flags();
                flags.enable_kcp_proxy = enable_kcp_proxy;
                flags.enable_quic_proxy = enable_quic_proxy;
                cfg.set_flags(flags);
            } else if cfg.get_inst_name() == "inst3" {
                // 添加子网代理配置
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
            }
            cfg
        },
        false,
    )
    .await;

    // 等待代理路由出现
    wait_proxy_route_appear(
        &insts[0].get_core_instance(),
        "10.144.144.3/24",
        insts[2].peer_id(),
        "10.1.2.0/24",
    )
    .await;

    // Test IPv4 connectivity
    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.1.2.4", None).await },
        Duration::from_secs(5),
    )
    .await;

    // 构造 ACL 配置 - 针对子网代理流量
    use crate::proto::acl::*;
    let mut acl = Acl::default();
    let mut acl_v1 = AclV1::default();

    let mut chain = Chain {
        name: "test_subnet_proxy_inbound".to_string(),
        chain_type: ChainType::Forward as i32,
        enabled: true,
        ..Default::default()
    };

    // 禁止访问子网代理中的 8080 端口
    let deny_rule = Rule {
        name: "deny_subnet_8080".to_string(),
        priority: 200,
        enabled: true,
        action: Action::Drop as i32,
        protocol: Protocol::Any as i32,
        ports: vec!["8080".to_string()],
        destination_ips: vec!["10.1.2.0/24".to_string()],
        ..Default::default()
    };
    chain.rules.push(deny_rule);

    // 禁止来自 inst1 (10.144.144.1) 访问子网代理中的 8081 端口
    let deny_src_rule = Rule {
        name: "deny_inst1_to_subnet_8081".to_string(),
        priority: 200,
        enabled: true,
        action: Action::Drop as i32,
        protocol: Protocol::Any as i32,
        ports: vec!["8081".to_string()],
        source_ips: vec!["10.144.144.1/32".to_string()],
        destination_ips: vec!["10.1.2.0/24".to_string()],
        ..Default::default()
    };
    chain.rules.push(deny_src_rule);

    // 允许其他流量
    let allow_rule = Rule {
        name: "allow_all".to_string(),
        priority: 100,
        enabled: true,
        action: Action::Allow as i32,
        protocol: Protocol::Any as i32,
        stateful: true,
        ..Default::default()
    };
    chain.rules.push(allow_rule);

    acl_v1.chains.push(chain);
    acl.acl_v1 = Some(acl_v1);

    // 在 inst3 上应用 ACL 规则
    reload_instance_acl(&insts[2], Some(&acl)).await;

    // TCP 测试部分 - 测试子网代理的 ACL 规则
    {
        // 在 net_d (10.1.2.4) 上监听多个端口
        let listener_8080 = core_tcp_listener("tcp://0.0.0.0:8080".parse().unwrap());
        let listener_8081 = core_tcp_listener("tcp://0.0.0.0:8081".parse().unwrap());
        let listener_8082 = core_tcp_listener("tcp://0.0.0.0:8082".parse().unwrap());

        // 从 inst1 (net_a) 连接到子网代理
        let connector_8080 = core_tcp_dialer("tcp://10.1.2.4:8080".parse().unwrap());
        let connector_8081 = core_tcp_dialer("tcp://10.1.2.4:8081".parse().unwrap());
        let connector_8082 = core_tcp_dialer("tcp://10.1.2.4:8082".parse().unwrap());

        let mut buf = vec![0; 32];
        rand::thread_rng().fill(&mut buf[..]);

        // 8082 应该可以连接成功（不被 ACL 拦截）
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8082,
            connector_8082,
            NetNS::new(Some(network.namespace("net_d").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_secs(5),
        )
        .await;
        assert!(result.is_ok(), "{}", result.unwrap_err());

        // 8080 应该连接失败（被 ACL 拦截 - 禁止访问子网代理的 8080）
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8080,
            connector_8080,
            NetNS::new(Some(network.namespace("net_d").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_millis(500),
        )
        .await;

        assert!(
            result.is_err(),
            "TCP 连接子网代理 8080 应被 ACL 拦截，不能成功"
        );

        // 8081 应该连接失败（被 ACL 拦截 - 禁止 inst1 访问子网代理的 8081）
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8081,
            connector_8081,
            NetNS::new(Some(network.namespace("net_d").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_millis(500),
        )
        .await;

        assert!(
            result.is_err(),
            "TCP 连接子网代理 8081 应被 ACL 拦截，不能成功"
        );

        let stats = insts[2].get_core_instance().acl_stats();
        println!("ACL stats after TCP tests: {:?}", stats);
    }

    // UDP 测试部分 - 测试子网代理的 ACL 规则
    {
        let listener_8080 = core_udp_listener("udp://0.0.0.0:8080".parse().unwrap());
        let listener_8082 = core_udp_listener("udp://0.0.0.0:8082".parse().unwrap());

        let connector_8080 = core_udp_dialer("udp://10.1.2.4:8080".parse().unwrap());
        let connector_8082 = core_udp_dialer("udp://10.1.2.4:8082".parse().unwrap());

        let mut buf = vec![0; 32];
        rand::thread_rng().fill(&mut buf[..]);

        // 8082 应该可以连接成功
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8082,
            connector_8082,
            NetNS::new(Some(network.namespace("net_d").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_secs(5),
        )
        .await;
        assert!(result.is_ok(), "{}", result.unwrap_err());

        // 8080 应该连接失败（被 ACL 拦截）
        let result = _tunnel_pingpong_netns_with_timeout(
            listener_8080,
            connector_8080,
            NetNS::new(Some(network.namespace("net_d").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            Duration::from_millis(500),
        )
        .await;

        let stats = insts[2].get_core_instance().acl_stats();
        println!("ACL stats after UDP tests: {}", stats);

        assert!(
            result.is_err(),
            "UDP 连接子网代理 8080 应被 ACL 拦截，不能成功"
        );
    }

    // 测试 ICMP 到子网代理（应该被拒绝，因为 Any 协议被拒绝）
    let ping_network = network.clone();
    tokio::spawn(async move {
        wait_for_condition(
            || async { ping_test(ping_network.namespace("net_a"), "10.1.2.4", None).await },
            Duration::from_secs(1),
        )
        .await
    })
    .await
    .unwrap_err();

    // 移除 ACL 规则
    reload_instance_acl(&insts[2], None).await;

    // 验证移除 ACL 后，ICMP 可以正常工作
    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.1.2.4", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(insts).await;
}

async fn assert_panics_ext<F, Fut>(f: F, expect_panic: bool)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future + Send + 'static,
{
    // Run the async function in a separate task so panics surface as JoinError
    let res = tokio::spawn(async move {
        f().await;
    })
    .await;

    if expect_panic {
        assert!(
            res.is_err() && res.as_ref().unwrap_err().is_panic(),
            "Expected function to panic, but it didn't",
        );
    } else {
        assert!(res.is_ok(), "Expected function not to panic, but it did");
    }
}

async fn wait_route_cost(inst: &Instance, peer_id: u32, cost: i32, timeout: Duration) {
    let core = inst.get_core_instance();
    wait_for_condition(
        move || {
            let core = core.clone();
            async move {
                core.route_snapshots()
                    .await
                    .iter()
                    .any(|route| route.peer_id == peer_id && route.cost == cost)
            }
        },
        timeout,
    )
    .await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn p2p_only_test(
    #[values(true, false)] has_p2p_conn: bool,
    #[values(true, false)] enable_kcp_proxy: bool,
    #[values(true, false)] enable_quic_proxy: bool,
) {
    let network = Arc::new(prepare_linux_namespaces());
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if cfg.get_inst_name() == "inst1" {
                let mut flags = cfg.get_flags();
                flags.enable_kcp_proxy = enable_kcp_proxy;
                flags.enable_quic_proxy = enable_quic_proxy;
                flags.disable_p2p = true;
                flags.p2p_only = true;
                cfg.set_flags(flags);
            } else if cfg.get_inst_name() == "inst3" {
                // 添加子网代理配置
                cfg.add_proxy_cidr("10.1.2.0/24".parse().unwrap(), None)
                    .unwrap();
            }
            cfg
        },
        false,
    )
    .await;

    if has_p2p_conn {
        insts[2].add_connector_url(insts[0].ring_listener_url());
        wait_route_cost(&insts[2], insts[0].peer_id(), 1, Duration::from_secs(5)).await;
    }

    let target_ip = "10.1.2.4";

    for target_ip in ["10.144.144.3", target_ip] {
        let ping_network = network.clone();
        assert_panics_ext(
            move || async move {
                subnet_proxy_test_icmp(&ping_network, target_ip, Duration::from_millis(100)).await;
            },
            !has_p2p_conn,
        )
        .await;

        let listen_ip = if target_ip == "10.144.144.3" {
            "0.0.0.0"
        } else {
            "10.1.2.4"
        };
        let tcp_network = network.clone();
        assert_panics_ext(
            move || async move {
                subnet_proxy_test_tcp(
                    &tcp_network,
                    listen_ip,
                    target_ip,
                    Duration::from_millis(100),
                )
                .await;
            },
            !has_p2p_conn,
        )
        .await;

        let udp_network = network.clone();
        assert_panics_ext(
            move || async move {
                subnet_proxy_test_udp(
                    &udp_network,
                    listen_ip,
                    target_ip,
                    Duration::from_millis(100),
                )
                .await;
            },
            !has_p2p_conn,
        )
        .await;
    }

    drop_insts(insts).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn acl_group_base_test(
    #[values("tcp", "udp")] protocol: &str,
    #[values(true, false)] enable_kcp_proxy: bool,
    #[values(true, false)] enable_quic_proxy: bool,
) {
    let network = prepare_linux_namespaces();
    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;
    use rand::Rng;

    // 构造 ACL 配置，包含组信息
    use crate::proto::acl::*;

    // 设置组信息
    let group_declares = vec![
        GroupIdentity {
            group_name: "admin".to_string(),
            group_secret: "admin-secret".to_string(),
        },
        GroupIdentity {
            group_name: "user".to_string(),
            group_secret: "user-secret".to_string(),
        },
    ];

    let mut chain = Chain {
        name: "group_acl_test".to_string(),
        chain_type: ChainType::Inbound as i32,
        enabled: true,
        default_action: Action::Drop as i32,
        ..Default::default()
    };

    // 规则1: 允许admin组访问所有端口
    let admin_allow_rule = Rule {
        name: "allow_admin_all".to_string(),
        priority: 300,
        enabled: true,
        action: Action::Allow as i32,
        protocol: Protocol::Any as i32,
        source_groups: vec!["admin".to_string()],
        stateful: true,
        ..Default::default()
    };
    chain.rules.push(admin_allow_rule);

    // 规则2: 允许user组访问8080端口
    let user_8080_rule = Rule {
        name: "allow_user_8080".to_string(),
        priority: 200,
        enabled: true,
        action: Action::Allow as i32,
        protocol: Protocol::Any as i32,
        source_groups: vec!["user".to_string()],
        ports: vec!["8080".to_string()],
        stateful: true,
        ..Default::default()
    };
    chain.rules.push(user_8080_rule);

    let acl_admin = Acl {
        acl_v1: Some(AclV1 {
            group: Some(GroupInfo {
                declares: group_declares.clone(),
                members: vec!["admin".to_string()],
            }),
            ..AclV1::default()
        }),
    };

    let acl_user = Acl {
        acl_v1: Some(AclV1 {
            group: Some(GroupInfo {
                declares: group_declares.clone(),
                members: vec!["user".to_string()],
            }),
            ..AclV1::default()
        }),
    };

    let acl_target = Acl {
        acl_v1: Some(AclV1 {
            chains: vec![chain.clone()],
            group: Some(GroupInfo {
                declares: group_declares.clone(),
                members: vec![],
            }),
        }),
    };

    let insts = init_three_node_ex(
        &network,
        protocol,
        move |cfg| {
            match cfg.get_inst_name().as_str() {
                "inst1" => {
                    cfg.set_acl(Some(acl_admin.clone()));
                }
                "inst2" => {
                    cfg.set_acl(Some(acl_user.clone()));
                }
                "inst3" => {
                    cfg.set_acl(Some(acl_target.clone()));
                }
                _ => {}
            }

            let mut flags = cfg.get_flags();
            flags.enable_kcp_proxy = enable_kcp_proxy;
            flags.enable_quic_proxy = enable_quic_proxy;
            cfg.set_flags(flags);

            cfg
        },
        false,
    )
    .await;

    println!("Testing group-based ACL rules...");

    let make_listener = |port: u16| -> Box<dyn SocketListener<Accepted = Box<dyn Tunnel>> + Sync> {
        match protocol {
            "tcp" => Box::new(core_tcp_listener(
                format!("tcp://0.0.0.0:{}", port).parse().unwrap(),
            )),
            "udp" => Box::new(core_udp_listener(
                format!("udp://0.0.0.0:{}", port).parse().unwrap(),
            )),
            _ => panic!("unsupported protocol: {}", protocol),
        }
    };

    let make_connector = |port: u16| -> Box<dyn TunnelDialer> {
        match protocol {
            "tcp" => Box::new(core_tcp_dialer(
                format!("tcp://10.144.144.3:{}", port).parse().unwrap(),
            )),
            "udp" => Box::new(core_udp_dialer(
                format!("udp://10.144.144.3:{}", port).parse().unwrap(),
            )),
            _ => panic!("unsupported protocol: {}", protocol),
        }
    };

    // 构造测试数据
    let mut buf = vec![0; 32];
    rand::thread_rng().fill(&mut buf[..]);

    // 测试1: inst1 (admin组) 访问8080 - 应该成功
    let result = _tunnel_pingpong_netns_with_timeout(
        make_listener(8080),
        make_connector(8080),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf.clone(),
        std::time::Duration::from_millis(30000),
    )
    .await;
    assert!(
        result.is_ok(),
        "Admin group access to port 8080 should be allowed (protocol={})",
        protocol
    );
    println!(
        "✓ Admin group access to port 8080 succeeded ({})\n",
        protocol
    );

    // 测试2: inst1 (admin组) 访问8081 - 应该成功
    let result = _tunnel_pingpong_netns_with_timeout(
        make_listener(8081),
        make_connector(8081),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf.clone(),
        std::time::Duration::from_millis(30000),
    )
    .await;
    assert!(
        result.is_ok(),
        "Admin group access to port 8081 should be allowed (protocol={})",
        protocol
    );
    println!(
        "✓ Admin group access to port 8081 succeeded ({})\n",
        protocol
    );

    // 测试3: inst2 (user组) 访问8080 - 应该成功
    let result = _tunnel_pingpong_netns_with_timeout(
        make_listener(8080),
        make_connector(8080),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_b").into())),
        buf.clone(),
        std::time::Duration::from_millis(30000),
    )
    .await;
    assert!(
        result.is_ok(),
        "User group access to port 8080 should be allowed (protocol={})",
        protocol
    );
    println!(
        "✓ User group access to port 8080 succeeded ({})\n",
        protocol
    );

    // 测试4: inst2 (user组) 访问8081 - 应该失败
    let result = _tunnel_pingpong_netns_with_timeout(
        make_listener(8081),
        make_connector(8081),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_b").into())),
        buf.clone(),
        std::time::Duration::from_millis(200),
    )
    .await;
    assert!(
        result.is_err(),
        "User group access to port 8081 should be blocked (protocol={})",
        protocol
    );
    println!(
        "✓ User group access to port 8081 blocked as expected ({})\n",
        protocol
    );

    let stats = insts[2].get_core_instance().acl_stats();
    println!("ACL stats after group {} tests: {:?}", protocol, stats);

    println!("✓ All group-based ACL tests completed successfully");

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn lazy_p2p_builds_direct_connection_on_demand() {
    let network = prepare_linux_namespaces();
    let insts = init_lazy_p2p_three_node_ex(&network, "udp", |cfg| {
        if cfg.get_inst_name() == "inst1" {
            let mut flags = cfg.get_flags();
            flags.lazy_p2p = true;
            cfg.set_flags(flags);
        }
        cfg
    })
    .await;

    let inst3_peer_id = insts[2].peer_id();
    assert!(
        !insts[0]
            .get_core_instance()
            .connected_peers()
            .await
            .contains(&inst3_peer_id),
        "inst1 should not proactively connect to inst3 when lazy_p2p is enabled"
    );
    wait_route_cost(&insts[0], inst3_peer_id, 2, Duration::from_secs(5)).await;

    assert!(
        ping_test(network.namespace("net_a"), "10.144.144.3", None).await,
        "initial relay traffic should still succeed"
    );

    wait_for_condition(
        || async {
            insts[0]
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&inst3_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;
    wait_route_cost(&insts[0], inst3_peer_id, 1, Duration::from_secs(10)).await;

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn need_p2p_overrides_lazy_p2p() {
    let network = prepare_linux_namespaces();
    let insts = init_lazy_p2p_three_node_ex(&network, "udp", |cfg| {
        let mut flags = cfg.get_flags();
        if cfg.get_inst_name() == "inst1" {
            flags.lazy_p2p = true;
        }
        if cfg.get_inst_name() == "inst3" {
            flags.need_p2p = true;
        }
        cfg.set_flags(flags);
        cfg
    })
    .await;

    let inst3_peer_id = insts[2].peer_id();
    wait_route_cost(&insts[0], inst3_peer_id, 2, Duration::from_secs(5)).await;
    wait_for_condition(
        || async {
            insts[0]
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&inst3_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;
    wait_route_cost(&insts[0], inst3_peer_id, 1, Duration::from_secs(10)).await;

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn disable_p2p_still_connects_to_need_p2p_peers() {
    let network = prepare_linux_namespaces();
    let insts = init_lazy_p2p_three_node_ex(&network, "udp", |cfg| {
        let mut flags = cfg.get_flags();
        if cfg.get_inst_name() == "inst1" {
            flags.disable_p2p = true;
        }
        if cfg.get_inst_name() == "inst3" {
            flags.need_p2p = true;
        }
        cfg.set_flags(flags);
        cfg
    })
    .await;

    let inst3_peer_id = insts[2].peer_id();
    wait_route_cost(&insts[0], inst3_peer_id, 2, Duration::from_secs(5)).await;
    wait_for_condition(
        || async {
            insts[0]
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&inst3_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;
    wait_route_cost(&insts[0], inst3_peer_id, 1, Duration::from_secs(10)).await;

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn ordinary_nodes_do_not_proactively_connect_to_disable_p2p_peers() {
    let network = prepare_linux_namespaces();
    let insts = init_lazy_p2p_three_node_ex(&network, "udp", |cfg| {
        if cfg.get_inst_name() == "inst3" {
            let mut flags = cfg.get_flags();
            flags.disable_p2p = true;
            cfg.set_flags(flags);
        }
        cfg
    })
    .await;

    let inst3_peer_id = insts[2].peer_id();
    wait_route_cost(&insts[0], inst3_peer_id, 2, Duration::from_secs(5)).await;
    assert!(
        ping_test(network.namespace("net_a"), "10.144.144.3", None).await,
        "relay traffic to disable-p2p peers should still succeed"
    );

    tokio::time::sleep(Duration::from_secs(3)).await;

    assert!(
        !insts[0]
            .get_core_instance()
            .connected_peers()
            .await
            .contains(&inst3_peer_id),
        "ordinary nodes should not proactively establish p2p with disable-p2p peers"
    );
    wait_route_cost(&insts[0], inst3_peer_id, 2, Duration::from_secs(3)).await;

    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn lazy_p2p_warms_up_before_p2p_only_send() {
    let network = prepare_linux_namespaces();
    let insts = init_lazy_p2p_three_node_ex(&network, "udp", |cfg| {
        if cfg.get_inst_name() == "inst1" {
            let mut flags = cfg.get_flags();
            flags.lazy_p2p = true;
            flags.p2p_only = true;
            cfg.set_flags(flags);
        }
        cfg
    })
    .await;

    let inst3_peer_id = insts[2].peer_id();
    wait_route_cost(&insts[0], inst3_peer_id, 2, Duration::from_secs(5)).await;
    assert!(
        !ping_test(network.namespace("net_a"), "10.144.144.3", None).await,
        "the first send should still fail under p2p_only before direct connectivity exists"
    );

    wait_for_condition(
        || async {
            insts[0]
                .get_core_instance()
                .connected_peers()
                .await
                .contains(&inst3_peer_id)
        },
        Duration::from_secs(10),
    )
    .await;
    wait_route_cost(&insts[0], inst3_peer_id, 1, Duration::from_secs(10)).await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.3", None).await },
        Duration::from_secs(6),
    )
    .await;

    drop_insts(insts).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn acl_group_self_test(
    #[values("tcp", "udp")] protocol: &str,
    #[values(true, false)] enable_kcp_proxy: bool,
    #[values(true, false)] enable_quic_proxy: bool,
) {
    let network = prepare_linux_namespaces();
    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;
    use rand::Rng;

    // 构造 ACL 配置，包含组信息
    use crate::proto::acl::*;

    // 设置组信息
    let group_declares = vec![GroupIdentity {
        group_name: "admin".to_string(),
        group_secret: "admin-secret".to_string(),
    }];

    let mut chain = Chain {
        name: "group_acl_test".to_string(),
        chain_type: ChainType::Inbound as i32,
        enabled: true,
        default_action: Action::Drop as i32,
        ..Default::default()
    };

    // 规则1: 允许admin组访问admin组
    let admin_allow_rule = Rule {
        name: "allow_admin_admin".to_string(),
        priority: 300,
        enabled: true,
        action: Action::Allow as i32,
        protocol: Protocol::Any as i32,
        source_groups: vec!["admin".to_string()],
        destination_groups: vec!["admin".to_string()],
        stateful: true,
        ..Default::default()
    };
    chain.rules.push(admin_allow_rule);

    let acl_admin = Acl {
        acl_v1: Some(AclV1 {
            chains: vec![chain.clone()],
            group: Some(GroupInfo {
                declares: group_declares.clone(),
                members: vec!["admin".to_string()],
            }),
        }),
    };

    let acl_common = Acl {
        acl_v1: Some(AclV1 {
            chains: vec![chain.clone()],
            group: Some(GroupInfo {
                declares: group_declares.clone(),
                members: vec![],
            }),
        }),
    };

    let insts = init_three_node_ex(
        &network,
        protocol,
        move |cfg| {
            match cfg.get_inst_name().as_str() {
                "inst1" => {
                    cfg.set_acl(Some(acl_admin.clone()));
                }
                "inst2" => {
                    cfg.set_acl(Some(acl_common.clone()));
                }
                "inst3" => {
                    cfg.set_acl(Some(acl_admin.clone()));
                }
                _ => {}
            }

            let mut flags = cfg.get_flags();
            flags.enable_kcp_proxy = enable_kcp_proxy;
            flags.enable_quic_proxy = enable_quic_proxy;
            cfg.set_flags(flags);

            cfg
        },
        false,
    )
    .await;

    println!("Testing group-based ACL rules...");

    let make_listener = |port: u16| -> Box<dyn SocketListener<Accepted = Box<dyn Tunnel>> + Sync> {
        match protocol {
            "tcp" => Box::new(core_tcp_listener(
                format!("tcp://0.0.0.0:{}", port).parse().unwrap(),
            )),
            "udp" => Box::new(core_udp_listener(
                format!("udp://0.0.0.0:{}", port).parse().unwrap(),
            )),
            _ => panic!("unsupported protocol: {}", protocol),
        }
    };

    let make_connector = |port: u16| -> Box<dyn TunnelDialer> {
        match protocol {
            "tcp" => Box::new(core_tcp_dialer(
                format!("tcp://10.144.144.3:{}", port).parse().unwrap(),
            )),
            "udp" => Box::new(core_udp_dialer(
                format!("udp://10.144.144.3:{}", port).parse().unwrap(),
            )),
            _ => panic!("unsupported protocol: {}", protocol),
        }
    };

    // 构造测试数据
    let mut buf = vec![0; 32];
    rand::thread_rng().fill(&mut buf[..]);

    // 测试1: inst1 (admin组) 访问inst3 (admin组) - 应该成功
    let result = _tunnel_pingpong_netns_with_timeout(
        make_listener(8080),
        make_connector(8080),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf.clone(),
        std::time::Duration::from_millis(30000),
    )
    .await;
    assert!(
        result.is_ok(),
        "Admin group access to Admin group should be allowed (protocol={})",
        protocol
    );
    println!(
        "✓ Admin group access to Admin group succeeded ({})\n",
        protocol
    );

    // 测试2: inst2 (无组) 访问inst3 (admin组) - 应该失败
    let result = _tunnel_pingpong_netns_with_timeout(
        make_listener(8080),
        make_connector(8080),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_b").into())),
        buf.clone(),
        std::time::Duration::from_millis(200),
    )
    .await;
    assert!(
        result.is_err(),
        "None group access to inst3 (admin group) should be blocked (protocol={})",
        protocol
    );
    println!(
        "✓ None group access to inst3 (admin group) blocked as expected ({})\n",
        protocol
    );

    let stats = insts[2].get_core_instance().acl_stats();
    println!("ACL stats after group {} tests: {:?}", protocol, stats);

    println!("✓ All group-based ACL tests completed successfully");

    drop_insts(insts).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn whitelist_test(
    #[values("tcp", "udp")] protocol: &str,
    #[values(true, false)] test_outbound_allow_list: bool,
) {
    let network = prepare_linux_namespaces();
    let port = 44553;
    let acl_configured_inst = if test_outbound_allow_list {
        "inst1"
    } else {
        "inst3"
    };
    let insts = init_three_node_ex(
        &network,
        protocol,
        move |cfg| {
            let port = if test_outbound_allow_list { 0 } else { port };
            if cfg.get_inst_name() == acl_configured_inst {
                if protocol == "tcp" {
                    cfg.set_tcp_whitelist(vec![format!("{}", port)]);
                } else if protocol == "udp" {
                    cfg.set_udp_whitelist(vec![format!("{}", port)]);
                }
            }
            cfg
        },
        false,
    )
    .await;

    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;
    use rand::Rng;

    let make_listener =
        |protocol: &str, port: u16| -> Box<dyn SocketListener<Accepted = Box<dyn Tunnel>> + Sync> {
            match protocol {
                "tcp" => Box::new(core_tcp_listener(
                    format!("tcp://0.0.0.0:{}", port).parse().unwrap(),
                )),
                "udp" => Box::new(core_udp_listener(
                    format!("udp://0.0.0.0:{}", port).parse().unwrap(),
                )),
                _ => panic!("unsupported protocol: {}", protocol),
            }
        };

    let make_connector = |protocol: &str, port: u16| -> Box<dyn TunnelDialer> {
        match protocol {
            "tcp" => Box::new(core_tcp_dialer(
                format!("tcp://10.144.144.3:{}", port).parse().unwrap(),
            )),
            "udp" => Box::new(core_udp_dialer(
                format!("udp://10.144.144.3:{}", port).parse().unwrap(),
            )),
            _ => panic!("unsupported protocol: {}", protocol),
        }
    };

    let mut buf = vec![0; 32];
    rand::thread_rng().fill(&mut buf[..]);

    for p in &["tcp", "udp"] {
        _tunnel_pingpong_netns_with_timeout(
            make_listener(p, port),
            make_connector(p, port),
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap_or_else(|_| panic!("{} should be allowed", p));
    }

    if test_outbound_allow_list {
        drop_insts(insts).await;
        return;
    }

    // test other port
    let other_port = port + 1;
    for p in ["tcp", "udp"] {
        let r = _tunnel_pingpong_netns_with_timeout(
            make_listener(p, other_port),
            make_connector(p, other_port),
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            buf.clone(),
            std::time::Duration::from_millis(100),
        )
        .await;

        if p != protocol {
            assert!(r.is_ok(), "{} should be allowed", p);
        } else {
            assert!(r.is_err(), "{} should be blocked", p);
        }
    }

    drop_insts(insts).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn config_patch_test() {
    let network = prepare_linux_namespaces();
    use crate::proto::{
        api::config::{
            ConfigPatchAction, InstanceConfigPatch, PortForwardPatch, ProxyNetworkPatch,
        },
        common::{PortForwardConfigPb, SocketType},
    };
    use crate::tunnel::common::tests::_tunnel_pingpong_netns_with_timeout;

    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            cfg.set_ipv6(None);
            cfg
        },
        false,
    )
    .await;

    check_route(
        "10.144.144.2/24",
        insts[1].peer_id(),
        insts[0].get_core_instance().route_snapshots().await,
    );

    check_route(
        "10.144.144.3/24",
        insts[2].peer_id(),
        insts[0].get_core_instance().route_snapshots().await,
    );

    // 测试1： 修改hostname、ip、子网代理
    let patch = InstanceConfigPatch {
        hostname: Some("new_inst1".to_string()),
        ipv4: Some("10.144.144.22/24".parse().unwrap()),
        proxy_networks: vec![ProxyNetworkPatch {
            action: ConfigPatchAction::Add as i32,
            cidr: Some("10.144.145.0/24".parse().unwrap()),
            mapped_cidr: None,
        }],
        ..Default::default()
    };
    insts[1]
        .get_config_patcher()
        .apply_patch(patch)
        .await
        .unwrap();
    assert_eq!(insts[1].get_global_ctx().get_hostname(), "new_inst1");
    assert_eq!(
        insts[1].get_global_ctx().get_ipv4().unwrap(),
        "10.144.144.22/24".parse().unwrap()
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    check_route_ex(
        insts[0].get_core_instance().route_snapshots().await,
        insts[1].peer_id(),
        |r| {
            assert_eq!(r.hostname, "new_inst1");
            assert_eq!(r.ipv4_addr, Some("10.144.144.22/24".parse().unwrap()));
            assert_eq!(r.proxy_cidrs[0], "10.144.145.0/24");
            true
        },
    );
    let patch = InstanceConfigPatch {
        proxy_networks: vec![ProxyNetworkPatch {
            action: ConfigPatchAction::Clear as i32,
            ..Default::default()
        }],
        ..Default::default()
    };
    insts[1]
        .get_config_patcher()
        .apply_patch(patch)
        .await
        .unwrap();
    assert!(
        insts[1]
            .get_global_ctx()
            .config
            .get_proxy_cidrs()
            .is_empty()
    );

    // 测试1.1：修改公网 IPv6 provider 相关配置
    let public_prefix = "2001:db8:100::/64";
    let patch = InstanceConfigPatch {
        ipv6_public_addr_provider: Some(true),
        ipv6_public_addr_auto: Some(true),
        ipv6_public_addr_prefix: Some(public_prefix.to_string()),
        ..Default::default()
    };
    insts[1]
        .get_config_patcher()
        .apply_patch(patch)
        .await
        .unwrap();
    assert!(
        insts[1]
            .get_global_ctx()
            .config
            .get_ipv6_public_addr_provider()
    );
    assert!(insts[1].get_global_ctx().config.get_ipv6_public_addr_auto());
    assert_eq!(
        insts[1]
            .get_global_ctx()
            .config
            .get_ipv6_public_addr_prefix(),
        Some(public_prefix.parse().unwrap())
    );
    assert!(
        insts[1]
            .get_core_instance()
            .node_snapshot()
            .await
            .feature_flags
            .ipv6_public_addr_provider
    );
    assert_eq!(
        insts[1]
            .get_core_instance()
            .node_snapshot()
            .await
            .ipv6_public_addr_prefix,
        Some(public_prefix.parse().unwrap())
    );

    // 测试2: 端口转发
    let patch = InstanceConfigPatch {
        port_forwards: vec![PortForwardPatch {
            action: ConfigPatchAction::Add as i32,
            cfg: Some(PortForwardConfigPb {
                bind_addr: Some("0.0.0.0:23458".parse::<SocketAddr>().unwrap().into()),
                dst_addr: Some("10.144.144.3:23457".parse::<SocketAddr>().unwrap().into()),
                socket_type: SocketType::Tcp as i32,
                ..Default::default()
            }),
        }],
        ..Default::default()
    };
    insts[0]
        .get_config_patcher()
        .apply_patch(patch)
        .await
        .unwrap();

    let mut buf = vec![0; 32];
    rand::thread_rng().fill(&mut buf[..]);
    let tcp_listener = core_tcp_listener("tcp://0.0.0.0:23457".parse().unwrap());
    let tcp_connector = core_tcp_dialer("tcp://127.0.0.1:23458".parse().unwrap());
    let result = _tunnel_pingpong_netns_with_timeout(
        tcp_listener,
        tcp_connector,
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        buf.clone(),
        std::time::Duration::from_millis(30000),
    )
    .await;
    assert!(result.is_ok(), "Port forward pingpong should succeed");

    drop_insts(insts).await;
}

#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn config_patch_disable_relay_data_test() {
    let network = prepare_linux_namespaces();
    use crate::proto::api::config::InstanceConfigPatch;

    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            cfg.set_ipv6(None);
            cfg
        },
        false,
    )
    .await;

    let relay_peer_id = insts[1].peer_id();
    let dst_peer_id = insts[2].peer_id();
    assert!(!insts[1].get_global_ctx().get_flags().disable_relay_data);
    assert!(
        !insts[1]
            .get_core_instance()
            .node_snapshot()
            .await
            .feature_flags
            .avoid_relay_data
    );

    check_route_ex(
        insts[0].get_core_instance().route_snapshots().await,
        dst_peer_id,
        |route| {
            assert_eq!(route.next_hop_peer_id, relay_peer_id);
            true
        },
    );

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.3", None).await },
        Duration::from_secs(5),
    )
    .await;

    insts[1]
        .get_config_patcher()
        .apply_patch(InstanceConfigPatch {
            disable_relay_data: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();

    assert!(insts[1].get_global_ctx().get_flags().disable_relay_data);
    assert!(
        insts[1]
            .get_global_ctx()
            .config
            .get_flags()
            .disable_relay_data
    );
    assert!(
        insts[1]
            .get_core_instance()
            .node_snapshot()
            .await
            .feature_flags
            .avoid_relay_data
    );

    wait_for_condition(
        || {
            let core = insts[0].get_core_instance();
            async move {
                core.route_snapshots().await.iter().any(|route| {
                    route.peer_id == relay_peer_id
                        && route
                            .feature_flag
                            .as_ref()
                            .map(|flag| flag.avoid_relay_data)
                            .unwrap_or(false)
                })
            }
        },
        Duration::from_secs(5),
    )
    .await;

    check_route_ex(
        insts[0].get_core_instance().route_snapshots().await,
        dst_peer_id,
        |route| {
            assert_eq!(route.next_hop_peer_id, relay_peer_id);
            true
        },
    );
    assert!(
        !ping_test(network.namespace("net_a"), "10.144.144.3", None).await,
        "traffic from inst1 to inst3 should be blocked while inst2 relay data is disabled"
    );

    insts[1]
        .get_config_patcher()
        .apply_patch(InstanceConfigPatch {
            disable_relay_data: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();

    assert!(!insts[1].get_global_ctx().get_flags().disable_relay_data);
    assert!(
        !insts[1]
            .get_global_ctx()
            .config
            .get_flags()
            .disable_relay_data
    );
    assert!(
        !insts[1]
            .get_core_instance()
            .node_snapshot()
            .await
            .feature_flags
            .avoid_relay_data
    );

    wait_for_condition(
        || {
            let core = insts[0].get_core_instance();
            async move {
                core.route_snapshots().await.iter().any(|route| {
                    route.peer_id == relay_peer_id
                        && route
                            .feature_flag
                            .as_ref()
                            .map(|flag| !flag.avoid_relay_data)
                            .unwrap_or(false)
                })
            }
        },
        Duration::from_secs(5),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.3", None).await },
        Duration::from_secs(5),
    )
    .await;

    drop_insts(insts).await;
}

/// Generate SecureModeConfig with specified x25519 private key
pub fn generate_secure_mode_config_with_key(
    private_key: &x25519_dalek::StaticSecret,
) -> SecureModeConfig {
    use base64::{Engine, prelude::BASE64_STANDARD};
    use x25519_dalek::PublicKey;

    let public = PublicKey::from(private_key);

    SecureModeConfig {
        enabled: true,
        local_private_key: Some(BASE64_STANDARD.encode(private_key.as_bytes())),
        local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
    }
}

/// Generate SecureModeConfig with random x25519 keypair
pub fn generate_secure_mode_config() -> SecureModeConfig {
    let private = StaticSecret::random_from_rng(OsRng);
    generate_secure_mode_config_with_key(&private)
}

/// Test relay peer end-to-end encryption with TCP
#[rstest::rstest]
#[tokio::test]
#[serial_test::serial]
pub async fn relay_peer_e2e_encryption(#[values("tcp", "udp")] proto: &str) {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        proto,
        |cfg| {
            cfg.set_secure_mode(Some(generate_secure_mode_config()));
            cfg
        },
        false,
    )
    .await;

    let inst1_peer_id = insts[0].peer_id();
    let inst2_peer_id = insts[1].peer_id();
    let inst3_peer_id = insts[2].peer_id();

    println!(
        "Test topology: inst1({}) <-> inst2({}) <-> inst3({})",
        inst1_peer_id, inst2_peer_id, inst3_peer_id
    );

    // Check secure mode is enabled
    let secure_mode_1 = insts[0].get_global_ctx().config.get_secure_mode();
    let secure_mode_2 = insts[1].get_global_ctx().config.get_secure_mode();
    let secure_mode_3 = insts[2].get_global_ctx().config.get_secure_mode();
    println!(
        "Secure mode enabled: inst1={}, inst2={}, inst3={}",
        secure_mode_1.is_some(),
        secure_mode_2.is_some(),
        secure_mode_3.is_some()
    );

    // Wait for routes to be established
    wait_for_condition(
        || async {
            let routes = insts[0].get_core_instance().route_snapshots().await;
            routes.len() == 2
        },
        Duration::from_secs(10),
    )
    .await;

    // Verify inst1 sees inst3 via inst2 (non-direct path)
    let next_hop_to_inst3 = insts[0]
        .get_core_instance()
        .route_snapshots()
        .await
        .into_iter()
        .find(|route| route.peer_id == inst3_peer_id)
        .map(|route| route.next_hop_peer_id);
    println!("Next hop from inst1 to inst3: {:?}", next_hop_to_inst3);
    assert_eq!(
        next_hop_to_inst3,
        Some(inst2_peer_id),
        "inst1 should reach inst3 via inst2 (relay)"
    );

    // Verify inst1 has no direct connection to inst3
    assert!(
        !insts[0]
            .get_core_instance()
            .connected_peers()
            .await
            .contains(&inst3_peer_id),
        "inst1 should NOT have direct connection to inst3"
    );

    // Check if noise_static_pubkey is available for relay handshake
    let route_has_static_key = insts[0]
        .get_core_instance()
        .relay_route_has_static_key_for_test(inst3_peer_id)
        .await;
    println!(
        "Route info for inst3 on inst1 has a relay static key: {}",
        route_has_static_key
    );

    // Wait until relay route info includes inst3 static pubkey for IK handshake.
    wait_for_condition(
        || async {
            insts[0]
                .get_core_instance()
                .relay_route_has_static_key_for_test(inst3_peer_id)
                .await
        },
        Duration::from_secs(10),
    )
    .await;

    // Test basic connectivity through relay
    println!("Starting ping test from net_a to 10.144.144.3...");

    assert!(
        ping_test(network.namespace("net_a"), "10.144.144.3", None).await,
        "Ping from net_a to inst3 should succeed"
    );

    // Verify relay sessions are established
    let relay_1 = insts[0]
        .get_core_instance()
        .relay_session_snapshot_for_test(inst3_peer_id);
    let relay_3 = insts[2]
        .get_core_instance()
        .relay_session_snapshot_for_test(inst1_peer_id);

    println!(
        "Relay states after ping: inst1->inst3: {}, inst3->inst1: {}",
        relay_1.has_state, relay_3.has_state
    );

    // Test bidirectional connectivity
    assert!(
        ping_test(network.namespace("net_a"), "10.144.144.3", None).await,
        "Ping from net_a to inst3 should work"
    );
    assert!(
        ping_test(network.namespace("net_c"), "10.144.144.1", None).await,
        "Ping from net_c to inst1 should work"
    );

    println!("Test completed successfully!");
    drop_insts(insts).await;
}

#[tokio::test]
#[serial_test::serial]
pub async fn relay_peer_e2e_encryption_udp() {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            cfg.set_secure_mode(Some(generate_secure_mode_config()));
            cfg
        },
        false,
    )
    .await;

    let inst1_id = insts[0].get_global_ctx().get_id().to_string();
    let inst3_id = insts[2].get_global_ctx().get_id().to_string();
    let network_name = insts[0].get_global_ctx().get_network_name();
    let total_labels =
        LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone()));

    wait_for_condition(
        || async {
            let routes = insts[0].get_core_instance().route_snapshots().await;
            routes.len() == 2
        },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.3", None).await },
        Duration::from_secs(6),
    )
    .await;

    let tx_labels = LabelSet::new()
        .with_label_type(LabelType::NetworkName(network_name.clone()))
        .with_label_type(LabelType::ToInstanceId(inst3_id.clone()));
    let rx_labels = LabelSet::new()
        .with_label_type(LabelType::NetworkName(network_name.clone()))
        .with_label_type(LabelType::FromInstanceId(inst1_id.clone()));

    wait_for_condition(
        || async {
            let metrics = insts[0].get_core_instance().metric_snapshots();
            metric_value(&metrics, MetricName::TrafficBytesTx, &tx_labels).is_none()
                && metric_value(&metrics, MetricName::TrafficPacketsTx, &tx_labels).is_none()
                && metric_value(&metrics, MetricName::TrafficBytesTx, &total_labels)
                    .is_some_and(|value| value > 0)
                && metric_value(&metrics, MetricName::TrafficPacketsTx, &total_labels)
                    .is_some_and(|value| value > 0)
                && metric_value(&metrics, MetricName::TrafficBytesTxByInstance, &tx_labels)
                    .is_some_and(|value| value > 0)
                && metric_value(&metrics, MetricName::TrafficPacketsTxByInstance, &tx_labels)
                    .is_some_and(|value| value > 0)
        },
        Duration::from_secs(10),
    )
    .await;

    wait_for_condition(
        || async {
            let metrics = insts[2].get_core_instance().metric_snapshots();
            metric_value(&metrics, MetricName::TrafficBytesRx, &rx_labels).is_none()
                && metric_value(&metrics, MetricName::TrafficPacketsRx, &rx_labels).is_none()
                && metric_value(&metrics, MetricName::TrafficBytesRx, &total_labels)
                    .is_some_and(|value| value > 0)
                && metric_value(&metrics, MetricName::TrafficPacketsRx, &total_labels)
                    .is_some_and(|value| value > 0)
                && metric_value(&metrics, MetricName::TrafficBytesRxByInstance, &rx_labels)
                    .is_some_and(|value| value > 0)
                && metric_value(&metrics, MetricName::TrafficPacketsRxByInstance, &rx_labels)
                    .is_some_and(|value| value > 0)
        },
        Duration::from_secs(10),
    )
    .await;

    drop_insts(insts).await;
}

/// Test Relay Peer session cleanup on relay failure - TCP
#[tokio::test]
#[serial_test::serial]
pub async fn relay_peer_session_cleanup() {
    let network = prepare_linux_namespaces();
    let mut insts = init_three_node_ex(
        &network,
        "tcp",
        |cfg| {
            cfg.set_secure_mode(Some(generate_secure_mode_config()));
            cfg
        },
        false,
    )
    .await;

    let inst2_peer_id = insts[1].peer_id();
    let inst3_peer_id = insts[2].peer_id();
    let core_1 = insts[0].get_core_instance();

    wait_for_condition(
        || async { ping_test(network.namespace("net_a"), "10.144.144.3", None).await },
        Duration::from_secs(6),
    )
    .await;

    wait_for_condition(
        || async {
            let relay = core_1.relay_session_snapshot_for_test(inst3_peer_id);
            relay.has_state && relay.has_session
        },
        Duration::from_secs(3),
    )
    .await;

    let next_hop = insts[0]
        .get_core_instance()
        .route_snapshots()
        .await
        .into_iter()
        .find(|route| route.peer_id == inst3_peer_id)
        .map(|route| route.next_hop_peer_id);
    assert_eq!(next_hop, Some(inst2_peer_id));

    let mut inst2 = insts.remove(1);
    inst2.clear_resources().await;
    drop(inst2);

    wait_for_condition(
        || async {
            let routes = insts[0].get_core_instance().route_snapshots().await;
            !routes.iter().any(|r| r.peer_id == inst3_peer_id)
        },
        Duration::from_secs(6),
    )
    .await;

    core_1.evict_idle_relay_sessions_for_test(Duration::from_millis(0));
    assert!(
        !core_1
            .relay_session_snapshot_for_test(inst3_peer_id)
            .has_state
    );

    core_1.evict_unused_peer_sessions_for_test(Duration::from_millis(0));

    wait_for_condition(
        || async {
            !core_1
                .relay_session_snapshot_for_test(inst3_peer_id)
                .has_session
        },
        Duration::from_secs(1),
    )
    .await;

    drop(core_1);
    drop_insts(insts).await;
}

#[rstest::rstest]
#[case::ipv6_only(false, false)]
#[case::dual_stack(true, false)]
#[case::static_ipv4(false, true)]
#[tokio::test]
#[serial_test::serial]
pub async fn dhcpv6_three_node_connectivity(#[case] dhcp_ipv4: bool, #[case] static_ipv4: bool) {
    let network = prepare_linux_namespaces();
    let insts = init_three_node_ex(
        &network,
        "udp",
        |cfg| {
            if !static_ipv4 {
                cfg.set_ipv4(None);
            }
            cfg.set_ipv6(None);
            cfg.set_dhcp(dhcp_ipv4);
            cfg.set_dhcpv6_config(easytier_core::config::DhcpConfig::Cidr(
                "fd42:1234::/64".parse().unwrap(),
            ));
            cfg
        },
        false,
    )
    .await;
    wait_for_condition(
        || async {
            insts.iter().all(|inst| {
                inst.get_global_ctx().get_ipv6().is_some()
                    && (!dhcp_ipv4 || inst.get_global_ctx().get_ipv4().is_some())
            })
        },
        Duration::from_secs(30),
    )
    .await;
    let addresses = insts
        .iter()
        .map(|inst| inst.get_global_ctx().get_ipv6().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        addresses
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        3
    );
    for address in &addresses {
        assert_eq!(address.network(), "fd42:1234::/64".parse().unwrap());
    }
    // DHCP can temporarily assign the same IPv4 address to multiple peers.
    // Wait for conflict resolution and route propagation in both directions
    // before opening connections; IPv6 readiness alone does not imply this.
    wait_for_condition_named(
        || async {
            let ipv4_addresses = insts
                .iter()
                .map(|inst| inst.get_global_ctx().get_ipv4())
                .collect::<Vec<_>>();
            if (dhcp_ipv4 || static_ipv4)
                && ipv4_addresses
                    .iter()
                    .flatten()
                    .map(|address| address.address())
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != insts.len()
            {
                return false;
            }
            for (inst, address) in insts.iter().zip(&addresses) {
                let routes = inst.get_core_instance().route_snapshots().await;
                if routes.len() != insts.len() - 1 {
                    return false;
                }
                for (index, peer) in insts.iter().enumerate() {
                    if peer.peer_id() == inst.peer_id() {
                        continue;
                    }
                    if !routes.iter().any(|route| {
                        route.peer_id == peer.peer_id()
                            && route.ipv6_addr == Some(addresses[index].into())
                            && route.ipv4_addr == ipv4_addresses[index].map(Into::into)
                    }) {
                        return false;
                    }
                }

                // Linux can still mark an advertised TUN address tentative.
                // Connecting then can pin the veth source for every SYN retry.
                let ip = address.address();
                match inst
                    .get_global_ctx()
                    .net_ns
                    .run(|| std::net::UdpSocket::bind((ip, 0)))
                {
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable => return false,
                    Err(err) => panic!("failed to bind DHCPv6 address {ip}: {err}"),
                }
            }
            true
        },
        Duration::from_secs(15),
        "distinct addresses, matching peer routes and usable DHCPv6 addresses",
    )
    .await;
    for (index, inst) in insts.iter().enumerate() {
        let info = easytier_core::management::network_instance_running_info(
            inst.get_core_instance().as_ref(),
        )
        .await
        .unwrap();
        assert_eq!(
            info.my_node_info.unwrap().virtual_ipv6,
            Some(addresses[index].into())
        );
        easytier_core::management::apply_config_patch(
            &inst.get_core_instance(),
            easytier_proto::api::config::InstanceConfigPatch {
                ipv6: Some("fd55::1/64".parse::<cidr::Ipv6Inet>().unwrap().into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(inst.get_global_ctx().get_ipv6(), Some(addresses[index]));
        if static_ipv4 {
            assert_eq!(
                inst.get_global_ctx()
                    .get_ipv4()
                    .unwrap()
                    .address()
                    .to_string(),
                format!("10.144.144.{}", index + 1)
            );
        } else if !dhcp_ipv4 {
            assert!(inst.get_global_ctx().get_ipv4().is_none());
        }
    }
    _tunnel_pingpong_netns_with_timeout(
        core_tcp_listener("tcp://[::]:23461".parse().unwrap()),
        core_tcp_dialer(
            format!("tcp://[{}]:23461", addresses[2].address())
                .parse()
                .unwrap(),
        ),
        NetNS::new(Some(network.namespace("net_c").into())),
        NetNS::new(Some(network.namespace("net_a").into())),
        vec![0x6; 256],
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    if dhcp_ipv4 || static_ipv4 {
        _tunnel_pingpong_netns_with_timeout(
            core_tcp_listener("tcp://0.0.0.0:23462".parse().unwrap()),
            core_tcp_dialer(
                format!(
                    "tcp://{}:23462",
                    insts[2].get_global_ctx().get_ipv4().unwrap().address()
                )
                .parse()
                .unwrap(),
            ),
            NetNS::new(Some(network.namespace("net_c").into())),
            NetNS::new(Some(network.namespace("net_a").into())),
            vec![0x4; 256],
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    }
    drop_insts(insts).await;
}
