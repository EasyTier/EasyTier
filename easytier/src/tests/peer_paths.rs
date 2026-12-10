use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use easytier_core::{
    foundation::stats::MetricName, host::packet::HostPacket, process_runtime::CoreProcessRuntime,
    tunnel::ring::create_ring_tunnel_pair,
};
use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
use tokio::{sync::mpsc, time::timeout};

use crate::{
    common::{
        config::{ConfigLoader, TomlConfigLoader},
        global_ctx::GlobalCtx,
    },
    instance::{
        composition::{NativeCoreInstance, runtime_core_host_adapters},
        config::test_core_instance_config,
    },
    tunnel::common::tests::wait_for_condition_named,
};

const WAIT: Duration = Duration::from_secs(20);

struct Node {
    core: Arc<NativeCoreInstance>,
    packets: mpsc::Receiver<Vec<u8>>,
    ip: Ipv4Addr,
}

impl Node {
    async fn start(last_octet: u8, toml: &str, tcp_listener: bool) -> Self {
        let ip = Ipv4Addr::new(192, 0, 2, last_octet);
        let config = TomlConfigLoader::new_from_str(toml).unwrap();
        config.set_ipv4(Some(format!("{ip}/24").parse().unwrap()));
        config.set_listeners(if tcp_listener {
            vec!["tcp://127.0.0.1:0".parse().unwrap()]
        } else {
            Vec::new()
        });
        config.set_stun_servers(Some(Vec::new()));
        config.set_stun_servers_v6(Some(Vec::new()));
        config.set_tcp_stun_servers(Some(Vec::new()));
        let mut flags = config.get_flags();
        flags.bind_device = false;
        flags.disable_tcp_hole_punching = true;
        flags.disable_udp_hole_punching = true;
        flags.disable_upnp = true;
        flags.enable_ipv6 = false;
        config.set_flags(flags);
        let ctx = Arc::new(GlobalCtx::new(config));
        let mut normalized = test_core_instance_config(&ctx);
        normalized.connectivity.direct.testing = true; // Permit the loopback TCP listener.
        normalized.connectivity.startup_plan.gateway = false;
        normalized.connectivity.startup_plan.packet_proxy = false;
        let (sink, packets) = mpsc::channel(16);
        let adapters = runtime_core_host_adapters(ctx, CoreProcessRuntime::new(), Arc::new(sink));
        let core = NativeCoreInstance::new(normalized, adapters).unwrap();
        core.start().await.unwrap();
        if tcp_listener {
            assert!(
                core.running_listeners().iter().any(|url| {
                    url.scheme() == "tcp" && url.port().is_some_and(|port| port != 0)
                })
            );
        }
        Self { core, packets, ip }
    }

    async fn connect(&self, server: &Node) -> anyhow::Result<uuid::Uuid> {
        let (client_end, server_end) = create_ring_tunnel_pair();
        let (client, accepted) = tokio::join!(
            self.core.peer_manager().add_client_tunnel(client_end),
            server.core.peer_manager().add_tunnel_as_server(server_end),
        );
        accepted?;
        Ok(client?.1)
    }

    async fn wait_route(&self, other: &Node, hops: i32) {
        wait_for_condition_named(
            || async {
                self.core.route_snapshots().await.iter().any(|route| {
                    route.peer_id == other.core.peer_id()
                        && route.cost == hops
                        && route.ipv4_addr.and_then(|inet| inet.address) == Some(other.ip.into())
                })
            },
            WAIT,
            &format!("{} -> {} ({hops} hops)", self.ip, other.ip),
        )
        .await;
    }

    fn forwarded(&self) -> u64 {
        self.core
            .metric_snapshots()
            .iter()
            .filter(|metric| metric.name == MetricName::TrafficPacketsForwarded)
            .map(|metric| metric.value)
            .sum()
    }

    async fn send(&self, dst: &Node) -> anyhow::Result<Vec<u8>> {
        let mut bytes = vec![0; 28];
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(28);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(self.ip);
        ip.set_dst_addr(dst.ip);
        ip.fill_checksum();
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_src_port(49000);
        udp.set_dst_port(49001);
        udp.set_len(8);
        self.core
            .packet_plane()
            .send_ip_packet(HostPacket::copy_from_payload(&bytes))
            .await?;
        Ok(bytes)
    }
}

async fn expect_path(from: &Node, to: &mut Node, relay: &Node, relayed: bool) {
    timeout(WAIT, async {
        loop {
            let before = relay.forwarded();
            let sent = from.send(to).await.unwrap();
            let received = timeout(Duration::from_secs(1), to.packets.recv())
                .await
                .expect("test datagram not delivered")
                .expect("destination packet sink closed");
            assert_eq!(received, sent);
            if (relay.forwarded() > before) == relayed {
                return;
            }
            // The alternate route may still be propagating with the direct edge present.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("test datagram did not take the required path");
}

async fn expect_blocked(from: &Node, to: &mut Node, relay: &Node, sender_uses_relay: bool) {
    let before = relay.forwarded();
    let _ = from.send(to).await;
    if sender_uses_relay {
        wait_for_condition_named(
            || async { relay.forwarded() > before },
            WAIT,
            "unconfigured sender's datagram reached the relay",
        )
        .await;
    }
    assert!(
        timeout(Duration::from_millis(300), to.packets.recv())
            .await
            .is_err()
    );
    assert_eq!(relay.forwarded() > before, sender_uses_relay);
}

#[rstest::rstest]
#[case("force_p2p_peers", false)]
#[case("prefer_p2p_peers", true)]
#[tokio::test]
async fn per_peer_p2p_outage_and_recovery(#[case] list: &str, #[case] allow_relay: bool) {
    let mut a = Node::start(
        1,
        &format!(
            "{list} = ['192.0.2.2']\n[flags]\nlazy_p2p = true\ndisable_p2p = true\np2p_only = true"
        ),
        false,
    )
    .await;
    let relay = Node::start(10, "", false).await;
    let mut b = Node::start(2, "", false).await;
    a.connect(&relay).await.unwrap();
    b.connect(&relay).await.unwrap();
    a.wait_route(&b, 2).await;
    b.wait_route(&a, 2).await;
    if allow_relay {
        expect_path(&a, &mut b, &relay, true).await;
        expect_path(&b, &mut a, &relay, true).await;
    } else {
        expect_blocked(&a, &mut b, &relay, false).await;
        expect_blocked(&b, &mut a, &relay, true).await;
    }

    b.core.stop().await;
    let mut b = Node::start(2, "[flags]\nlazy_p2p = true", true).await;
    b.connect(&relay).await.unwrap();
    // Only B exposes a TCP listener. A must dial the new PeerId without traffic.
    a.wait_route(&b, 1).await;
    b.wait_route(&a, 1).await;
    expect_path(&a, &mut b, &relay, false).await;
    expect_path(&b, &mut a, &relay, false).await;
    tokio::join!(a.core.stop(), b.core.stop(), relay.core.stop());
}

#[tokio::test]
async fn per_peer_force_relay_rejects_reverse_connections() {
    let mut a = Node::start(
        1,
        "force_relay_peers = ['192.0.2.2']\nforce_p2p_peers = ['192.0.2.3']\n[flags]\nlazy_p2p = true\np2p_only = true",
        false,
    )
    .await;
    let mut b = Node::start(2, "[flags]\nneed_p2p = true", false).await;
    let relay = Node::start(10, "", false).await;
    // B can reach A before A has learned the address corresponding to B's PeerId.
    let _ = b.connect(&a).await;
    a.connect(&relay).await.unwrap();
    b.connect(&relay).await.unwrap();
    a.wait_route(&b, 2).await;
    b.wait_route(&a, 2).await;
    assert!(b.connect(&a).await.is_err());
    expect_path(&a, &mut b, &relay, true).await;
    expect_path(&b, &mut a, &relay, true).await;
    assert!(!a.core.connected_peers().await.contains(&b.core.peer_id()));

    let mut c = Node::start(3, "", true).await;
    b.connect(&c).await.unwrap();
    b.wait_route(&c, 1).await;
    expect_path(&b, &mut c, &relay, false).await;
    a.wait_route(&c, 1).await;
    expect_path(&a, &mut c, &relay, false).await;
    tokio::join!(c.core.stop(), relay.core.stop());
    // The attempted reverse connection cannot become a direct fallback.
    let _ = b.connect(&a).await;
    expect_blocked(&a, &mut b, &relay, false).await;
    tokio::join!(a.core.stop(), b.core.stop());
}

#[tokio::test]
async fn per_peer_prefer_relay_with_a_direct_neighbor() {
    let mut a = Node::start(
        1,
        "prefer_relay_peers = ['192.0.2.2']\n[flags]\np2p_only = true",
        false,
    )
    .await;
    let mut b = Node::start(2, "[flags]\nlazy_p2p = true", true).await;
    let relay = Node::start(10, "[flags]\ndisable_relay_data = true", false).await;
    a.connect(&relay).await.unwrap();
    b.connect(&relay).await.unwrap();
    // Only control traffic can use this relay. A must discover B, then dial B's TCP listener.
    a.wait_route(&b, 1).await;
    expect_path(&a, &mut b, &relay, false).await;
    relay.core.stop().await;

    let relay = Node::start(10, "", false).await;
    let link = a.connect(&relay).await.unwrap();
    b.connect(&relay).await.unwrap();
    relay.wait_route(&b, 1).await;
    expect_path(&a, &mut b, &relay, true).await;
    expect_path(&b, &mut a, &relay, false).await;
    a.core
        .close_peer_conn(relay.core.peer_id(), &link)
        .await
        .unwrap();
    wait_for_condition_named(
        || async {
            !a.core
                .connected_peers()
                .await
                .contains(&relay.core.peer_id())
        },
        WAIT,
        "relay connection closed",
    )
    .await;
    expect_path(&a, &mut b, &relay, false).await;
    a.connect(&relay).await.unwrap();
    expect_path(&a, &mut b, &relay, true).await;
    tokio::join!(a.core.stop(), b.core.stop(), relay.core.stop());
}
