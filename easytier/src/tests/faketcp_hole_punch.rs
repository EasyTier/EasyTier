use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Command,
    sync::Arc,
    time::Duration,
};

use easytier_core::{
    connectivity::stun::{StunInfoProvider, StunSocketMapper},
    process_runtime::CoreProcessRuntime,
};

use super::{InstanceTestExt as _, drop_insts, ping_test};
use crate::{
    common::{
        config::{ConfigLoader, TomlConfigLoader},
        stun::MockStunInfoCollector,
    },
    instance::test_instance::TestInstance as Instance,
    proto::common::{NatType, StunInfo},
    socket::udp::RuntimeUdpSocket,
    tunnel::common::tests::wait_for_condition,
};

const NS_A: &str = "ftpa";
const NS_C: &str = "ftpc";
const GW_A: &str = "ftpga";
const GW_C: &str = "ftpgc";
const EXTERNAL_A_IP: Ipv4Addr = Ipv4Addr::new(11, 33, 0, 1);
const EXTERNAL_C_IP: Ipv4Addr = Ipv4Addr::new(11, 33, 0, 2);

const SETUP: &str = r#"
for ns in ftpa ftpc ftpga ftpgc; do ip netns add $ns; ip -n $ns link set lo up; done
lan() {
    ip link add ${1}0 netns $1 type veth peer name ${2}0 netns $2
    ip -n $1 addr add $3.2/24 dev ${1}0
    ip -n $1 link set ${1}0 up
    ip -n $1 route add default via $3.1
    ip -n $2 addr add $3.1/24 dev ${2}0
    ip -n $2 link set ${2}0 up
}
lan ftpa ftpga 172.31.1
lan ftpc ftpgc 172.31.2
ip link add ftpw netns ftpga type veth peer name ftpw netns ftpgc
ip -n ftpga addr add 11.33.0.1/24 dev ftpw
ip -n ftpgc addr add 11.33.0.2/24 dev ftpw
for gw in ftpga ftpgc; do
    ip -n $gw link set ftpw up
    ip netns exec $gw sysctl -qw net.ipv4.ip_forward=1
    ip netns exec $gw iptables -t nat -A POSTROUTING -o ftpw -j MASQUERADE
    ip netns exec $gw iptables -A INPUT -i ftpw -p tcp -m conntrack --ctstate NEW -j DROP
    ip netns exec $gw iptables -A FORWARD -i ftpw -m conntrack --ctstate NEW -j DROP
done
"#;

fn cleanup() {
    for ns in [NS_A, NS_C, GW_A, GW_C] {
        let _ = Command::new("ip").args(["netns", "del", ns]).output();
    }
}

struct NatTestNet;

impl NatTestNet {
    fn new() -> Self {
        cleanup();
        let output = Command::new("sh").args(["-euc", SETUP]).output().unwrap();
        assert!(
            output.status.success(),
            "NAT test network setup failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self
    }
}

impl Drop for NatTestNet {
    fn drop(&mut self) {
        cleanup();
    }
}

/// Reports what a STUN server on the WAN would see: a port-restricted TCP
/// NAT that keeps the local port, as masquerading does when it is free.
struct NatStun {
    external_ip: Ipv4Addr,
}

#[async_trait::async_trait]
impl StunInfoProvider for NatStun {
    fn get_stun_info(&self) -> StunInfo {
        StunInfo {
            udp_nat_type: NatType::PortRestricted as i32,
            tcp_nat_type: NatType::PortRestricted as i32,
            last_update_time: 0,
            min_port: 0,
            max_port: 0,
            public_ip: vec![self.external_ip.to_string()],
        }
    }

    async fn get_udp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(self.external_ip), local_port))
    }

    async fn get_tcp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(self.external_ip), local_port))
    }

    fn update_stun_info(&self) {}
}

#[async_trait::async_trait]
impl StunSocketMapper<RuntimeUdpSocket> for NatStun {
    async fn get_udp_port_mapping_with_socket(
        &self,
        _socket: Arc<RuntimeUdpSocket>,
    ) -> anyhow::Result<SocketAddr> {
        anyhow::bail!("UDP hole punching is disabled in this test")
    }
}

fn instance(
    name: &str,
    ipv4: &str,
    nat: Option<(&str, Ipv4Addr)>,
    process_runtime: Arc<CoreProcessRuntime>,
) -> Instance {
    let config = TomlConfigLoader::default();
    config.set_inst_name(name.to_owned());
    config.set_netns(nat.map(|(netns, _)| netns.to_owned()));
    config.set_ipv4(Some(ipv4.parse().unwrap()));
    config.set_listeners(Vec::new());
    let mut flags = config.get_flags();
    flags.disable_udp_hole_punching = true;
    flags.disable_tcp_hole_punching = true;
    config.set_flags(flags);
    let stun: Box<dyn StunSocketMapper<RuntimeUdpSocket>> = match nat {
        Some((_, external_ip)) => Box::new(NatStun { external_ip }),
        None => Box::new(MockStunInfoCollector {
            udp_nat_type: NatType::Unknown,
        }),
    };
    Instance::new_with_process_runtime_and_stun_provider(config, process_runtime, stun)
}

async fn has_faketcp_conn(inst: &Instance, peer_id: u32) -> bool {
    inst.get_core_instance()
        .peer_snapshots()
        .await
        .into_iter()
        .filter(|peer| peer.peer_id == peer_id)
        .flat_map(|peer| peer.conns)
        .filter_map(|conn| conn.tunnel)
        .any(|tunnel| tunnel.tunnel_type.starts_with("faketcp"))
}

#[tokio::test]
#[serial_test::serial(faketcp_hole_punch)]
async fn peers_behind_nat_punch_faketcp_connection() {
    let _net = NatTestNet::new();
    let runtime = CoreProcessRuntime::new();
    let mut inst_a = instance(
        "ftp-a",
        "10.144.210.1/24",
        Some((NS_A, EXTERNAL_A_IP)),
        runtime.clone(),
    );
    let mut inst_b = instance("ftp-b", "10.144.210.2/24", None, runtime.clone());
    let mut inst_c = instance(
        "ftp-c",
        "10.144.210.3/24",
        Some((NS_C, EXTERNAL_C_IP)),
        runtime,
    );

    inst_a.run().await.unwrap();
    inst_b.run().await.unwrap();
    inst_c.run().await.unwrap();
    inst_a.add_connector_url(inst_b.ring_listener_url());
    inst_c.add_connector_url(inst_b.ring_listener_url());

    let peer_c = inst_c.peer_id();
    wait_for_condition(
        || has_faketcp_conn(&inst_a, peer_c),
        Duration::from_secs(60),
    )
    .await;
    wait_for_condition(
        || async { ping_test(NS_A, "10.144.210.3", None).await },
        Duration::from_secs(10),
    )
    .await;
    assert!(has_faketcp_conn(&inst_a, peer_c).await);

    drop_insts(vec![inst_a, inst_b, inst_c]).await;
}
