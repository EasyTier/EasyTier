use super::*;
use crate::{
    config::{IpPrefix, NetworkIdentity, runtime::CoreInstanceRuntimeConfig},
    foundation::stats::{LabelSet, LabelType, MetricName},
    host::packet::{HostPacketReceiver, host_packet_channel},
    packet::ZCPacket,
    peers::route::DefaultRouteCostCalculator,
};
use std::{net::Ipv4Addr, time::Duration};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

struct MockOverlayAdapter(Mutex<Option<oneshot::Sender<OverlayIngress>>>);

#[async_trait]
impl OverlayAdapter for MockOverlayAdapter {
    async fn run(&self, ingress: OverlayIngress) -> Result<()> {
        assert!(self.0.lock().await.take().unwrap().send(ingress).is_ok());
        std::future::pending().await
    }
}

struct Device {
    core: Arc<PeerManagerCore>,
    config: CoreInstanceRuntimeConfig,
    overlay: OverlayPeer<MockOverlayAdapter>,
    ingress: OverlayIngress,
    packets: HostPacketReceiver,
    ip: Ipv4Addr,
}

impl Device {
    async fn start(index: u8, p2p_only: bool) -> Self {
        Self::on_network(index, p2p_only, "overlay-test").await
    }

    async fn on_network(index: u8, p2p_only: bool, network: &str) -> Self {
        let ip = Ipv4Addr::new(10, 85, 0, index);
        let identity = NetworkIdentity::new(network.into(), "shared overlay secret 123".into());
        let mut peer = PortablePeerManagerConfig::new(PeerRuntimeConfig {
            network_identity: identity,
            core: Default::default(),
            secure_mode: Some(
                normalize_secure_mode_config(SecureModeConfig {
                    enabled: true,
                    ..Default::default()
                })
                .unwrap(),
            ),
            host_routing: Default::default(),
            stun_info: Default::default(),
            feature_flags: Default::default(),
        });
        peer.snapshot.runtime.core.routes.ipv4 = Some(IpPrefix::new(ip.into(), 24).unwrap());
        peer.snapshot.flags.p2p_only = p2p_only;
        if cfg!(feature = "chacha20") {
            peer.snapshot.flags.encryption_algorithm = "chacha20".into();
        }
        let config = CoreInstanceRuntimeConfig {
            services: Default::default(),
            peer: Arc::new(peer.snapshot.clone()),
        };
        let (sender, packets) = host_packet_channel();
        let core = Arc::new(PeerManagerCore::new_portable_for_test(peer, sender).unwrap());
        core.run().await.unwrap();
        let (sender, receiver) = oneshot::channel();
        let overlay = Box::pin(OverlayPeer::start(
            core.clone(),
            Box::new(DefaultRouteCostCalculator),
            MockOverlayAdapter(Mutex::new(Some(sender))),
        ))
        .await
        .unwrap();
        let ingress = receiver.await.unwrap();
        Self {
            core,
            config,
            overlay,
            ingress,
            packets,
            ip,
        }
    }

    async fn connect_direct(&self, other: &Device) {
        let (client, server) = create_ring_tunnel_pair();
        let (sent, received) = tokio::join!(
            self.core.add_client_tunnel(client),
            other.core.add_tunnel_as_server(server)
        );
        sent.unwrap();
        received.unwrap();
    }

    async fn connect_overlay(&self, other: &Self) -> PeerConnId {
        let (left, right) = create_ring_tunnel_pair();
        let (sent, received) = tokio::join!(
            Box::pin(self.ingress.admit(left, HandshakeRole::Initiator)),
            Box::pin(other.ingress.admit(right, HandshakeRole::Responder))
        );
        let (peer, connection) = sent.unwrap();
        assert_eq!(peer, other.overlay.peer_id());
        assert_eq!(received.unwrap().0, self.overlay.peer_id());
        connection
    }

    fn forwarded(&self) -> u64 {
        let labels = LabelSet::new()
            .with_label_type(LabelType::NetworkName(self.core.network_name().to_owned()));
        self.overlay
            .node
            .context
            .stats_manager()
            .get_counter(MetricName::TrafficPacketsForwarded, labels)
            .get()
    }

    async fn disable_relay(&mut self, disabled: bool) {
        Arc::make_mut(&mut self.config.peer)
            .flags
            .disable_relay_data = disabled;
        self.core
            .update_runtime_config(self.config.clone())
            .await
            .unwrap();
    }

    async fn set_recv_limit(&mut self, limit: u64) {
        Arc::make_mut(&mut self.config.peer)
            .runtime
            .core
            .traffic
            .instance_recv_bps_limit = Some(limit);
        self.core
            .update_runtime_config(self.config.clone())
            .await
            .unwrap();
    }

    async fn stop(self) {
        self.overlay.stop().await;
        self.core.clear_resources().await;
    }
}

async fn send_data(source: &Device, destination: Ipv4Addr) -> [u8; 20] {
    let mut data = [0u8; 20];
    data[0] = 0x45;
    data[3] = 20;
    data[8] = 64;
    data[9] = 253;
    data[12..16].copy_from_slice(&source.ip.octets());
    data[16..].copy_from_slice(&destination.octets());
    source
        .core
        .send_msg_by_ip(ZCPacket::new_with_payload(&data), destination.into(), false)
        .await
        .unwrap();
    data
}

async fn wait_until(condition: impl AsyncFn() -> bool) {
    timeout(Duration::from_secs(10), async {
        while !condition().await {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("topology did not converge");
}

async fn deliver(source: &Device, destination: &mut Device, first: PeerId, last: PeerId, hops: u8) {
    wait_until(async || {
        if hops == 3
            && (source
                .overlay
                .route
                .get_next_hop(destination.core.my_peer_id())
                .await
                != Some(last)
                || destination
                    .overlay
                    .route
                    .get_next_hop(source.core.my_peer_id())
                    .await
                    != Some(first))
        {
            return false;
        }
        source
            .core
            .get_route()
            .get_next_hop(destination.core.my_peer_id())
            .await
            == Some(first)
            && destination
                .core
                .get_route()
                .get_next_hop(source.core.my_peer_id())
                .await
                == Some(last)
    })
    .await;
    let before = source.forwarded();
    let data = send_data(source, destination.ip).await;
    let packet = timeout(Duration::from_secs(5), destination.packets.recv())
        .await
        .unwrap_or_else(|_| panic!("missing packet after {before} overlay sends, expected {hops} hops, source forwarded {}, destination forwarded {}", source.forwarded(), destination.forwarded()))
        .unwrap()
        .into_core_packet();
    assert_eq!(packet.payload(), data);
    let header = packet.peer_manager_header().unwrap();
    assert_eq!(header.from_peer_id.get(), source.core.my_peer_id());
    assert_eq!(header.to_peer_id.get(), destination.core.my_peer_id());
    assert_eq!(header.forward_counter, hops);
    assert_eq!(
        source.forwarded(),
        before + u64::from(first == source.overlay.peer_id())
    );
}

#[test]
fn overlay_feature_flags_use_wire_fields_13_and_14() {
    use crate::connectivity::hole_punch::policy::should_try_p2p_with_peer;
    use prost::Message;

    let overlay = PeerFeatureFlag::decode(&[0x68, 0x01, 0x70, 0x2a][..]).unwrap();
    assert!(overlay.disable_relay_data);
    assert_eq!(overlay.overlay_owner_peer_id, Some(42));
    assert!(!should_try_p2p_with_peer(
        Some(&overlay),
        false,
        false,
        false
    ));

    let legacy = PeerFeatureFlag::decode(&[0x10, 0x01][..]).unwrap();
    assert!(legacy.avoid_relay_data);
    assert!(!legacy.disable_relay_data);
    assert_eq!(legacy.overlay_owner_peer_id, None);
    assert!(should_try_p2p_with_peer(Some(&legacy), false, false, false));
}

#[test]
fn ordinary_routes_keep_legacy_weights_until_an_overlay_is_reachable() {
    use crate::peers::route::peer_ospf_route::{
        OspfPeerConnInfo, OspfPeerInfo, OspfRouteSnapshot, OspfRouteTable,
    };
    use crate::proto::peer_rpc::RoutePeerInfo;
    use std::collections::{BTreeMap, BTreeSet};

    fn check(paths: [&[u8]; 2], disabled: u8, avoid: &[u8], hops: [(u8, u8, u8); 2]) {
        let mut neighbors = BTreeMap::<u8, BTreeSet<PeerId>>::new();
        for path in paths {
            for pair in path.windows(2) {
                neighbors.entry(pair[0]).or_default().insert(pair[1].into());
                neighbors.entry(pair[1]).or_default().insert(pair[0].into());
            }
        }
        let owner = PeerId::from(b'S');
        let target = PeerId::from(*paths[0].last().unwrap());
        let snapshot = |neighbors: &BTreeMap<u8, BTreeSet<PeerId>>| {
            let mut peer_infos = Vec::new();
            let mut conn_map = Vec::new();
            for (&label, links) in neighbors {
                let peer_id = PeerId::from(label);
                let flags = PeerFeatureFlag {
                    avoid_relay_data: label == disabled || avoid.contains(&label) || label == b'R',
                    disable_relay_data: label == disabled,
                    overlay_owner_peer_id: (label == b'R').then_some(owner),
                    ..Default::default()
                };
                let info = RoutePeerInfo {
                    peer_id,
                    version: 1,
                    feature_flag: Some(flags),
                    ..Default::default()
                };
                peer_infos.push(OspfPeerInfo { peer_id, info });
                conn_map.push(OspfPeerConnInfo {
                    peer_id,
                    connected_peers: links.clone(),
                });
            }
            OspfRouteSnapshot {
                peer_infos,
                conn_map,
                suppressed_peer_ids: BTreeSet::new(),
                version: 1,
            }
        };
        let assert_hops = |snapshot: &OspfRouteSnapshot, overlay_reachable: bool| {
            let cost = DefaultRouteCostCalculator;
            for (src, legacy, overlay) in hops {
                let expected = PeerId::from(if overlay_reachable { overlay } else { legacy });
                let table = OspfRouteTable::new();
                table.build_from_snapshot(src.into(), snapshot, &cost);
                let route = table
                    .list_routes(src.into())
                    .into_iter()
                    .find(|route| route.peer_id == target)
                    .unwrap();
                assert_eq!(route.next_hop_peer_id, expected, "from {}", char::from(src));
                assert_eq!(
                    route.next_hop_peer_id_latency_first,
                    Some(expected),
                    "from {}",
                    char::from(src)
                );
            }
        };

        assert_hops(&snapshot(&neighbors), false);
        let relay = PeerId::from(b'R');
        neighbors.insert(b'R', BTreeSet::from([owner]));
        neighbors.get_mut(&b'S').unwrap().insert(relay);
        let mut active = snapshot(&neighbors);
        assert_hops(&active, true);
        active.suppressed_peer_ids.insert(owner);
        assert_hops(&active, false);
        active.suppressed_peer_ids.clear();
        let overlay = active
            .peer_infos
            .iter_mut()
            .find(|peer| peer.peer_id == relay)
            .unwrap();
        overlay.info.version = 0;
        assert_hops(&active, false);
        neighbors.get_mut(&b'S').unwrap().remove(&relay);
        assert_hops(&snapshot(&neighbors), false);
    }

    check(
        [b"SONYZ", b"OABCZ"],
        b'Y',
        b"A",
        [(b'O', b'N', b'A'), (b'N', b'Y', b'O')],
    );
    check(
        [b"SADT", b"ABXYT"],
        b'D',
        b"XY",
        [(b'A', b'D', b'B'), (b'B', b'A', b'X')],
    );
}

#[cfg(feature = "derp")]
#[tokio::test(start_paused = true)]
async fn a_stalled_direct_connection_loses_eligibility_before_it_closes() {
    use futures::StreamExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    let source = Device::start(1, false).await;
    let target = Device::start(2, false).await;
    let overlay = (
        target.overlay.peer_id(),
        source.connect_overlay(&target).await,
    );
    let (client, server) = create_ring_tunnel_pair();
    let (stream, sink) = client.split();
    let stalled = Arc::new(AtomicBool::new(false));
    let drop_rx = stalled.clone();
    let stream = stream.filter_map(move |packet| {
        std::future::ready((!drop_rx.load(Ordering::Relaxed)).then_some(packet))
    });
    let tunnel = crate::tunnel::wrapper::TunnelWrapper::new(stream, sink, client.info());
    let (sent, received) = tokio::join!(
        source.core.add_client_tunnel(Box::new(tunnel)),
        target.core.add_tunnel_as_server(server)
    );
    sent.unwrap();
    received.unwrap();
    let ingress = &source.ingress;
    wait_until(async || ingress.direct_path(overlay).await.is_some()).await;
    let mut path = ingress.direct_path(overlay).await.unwrap();
    wait_until(async || path.stable(ingress, Duration::from_secs(1))).await;
    stalled.store(true, Ordering::Relaxed);
    assert!(!path.confirmed(ingress));
    sleep(Duration::from_secs(4)).await;
    assert!(
        source
            .core
            .has_directly_connected_conn(target.core.my_peer_id())
    );
    assert!(!path.confirmed(ingress));
    assert!(!path.stable(ingress, Duration::from_secs(3)));
    assert!(source.overlay.neighbors().await.contains(&overlay.0));
    source.stop().await;
    target.stop().await;
}

#[cfg(feature = "derp")]
#[tokio::test]
async fn redundant_release_requires_direct_route_and_closes_exact_connection() {
    let source = Device::start(1, false).await;
    let target = Device::start(2, false).await;
    let no_alternative = Device::start(3, false).await;
    let first = source.connect_overlay(&target).await;
    let second = source.connect_overlay(&target).await;
    let retained = source.connect_overlay(&no_alternative).await;
    let peer = target.overlay.peer_id();
    let retained_peer = no_alternative.overlay.peer_id();

    let ingress = &source.ingress;
    assert!(ingress.direct_path((peer, first)).await.is_none());
    assert!(
        ingress
            .direct_path((retained_peer, retained))
            .await
            .is_none()
    );
    source.connect_direct(&target).await;
    let owner = target.core.my_peer_id();
    wait_until(async || {
        source.core.get_route().get_next_hop(owner).await == Some(owner)
            && source.core.has_directly_connected_conn(owner)
    })
    .await;

    assert!(
        ingress
            .direct_path((peer, uuid::Uuid::new_v4()))
            .await
            .is_none()
    );
    let path = ingress.direct_path((peer, first)).await.unwrap();
    assert!(!path.stable(ingress, Duration::from_secs(1)));
    wait_until(async || path.stable(ingress, Duration::from_secs(1))).await;
    assert!(ingress.direct_route(&path, Some((peer, first))).await);
    assert!(ingress.retire((peer, first)));
    assert!(!ingress.direct_route(&path, Some((peer, first))).await);
    source.core.get_peer_map().close_peer(owner).await.unwrap();
    source.connect_direct(&target).await;
    assert!(!path.stable(ingress, Duration::from_secs(1)));
    wait_until(async || {
        let conns = source
            .overlay
            .node
            .peers
            .list_peer_conns(peer)
            .await
            .unwrap();
        conns.len() == 1 && conns[0].conn_id == second.to_string()
    })
    .await;
    let conns = source
        .overlay
        .node
        .peers
        .list_peer_conns(retained_peer)
        .await
        .unwrap();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].conn_id, retained.to_string());
    source.stop().await;
    target.stop().await;
    no_alternative.stop().await;
}

#[tokio::test]
async fn six_nodes_share_routes_and_switch_actual_traffic() {
    let source = Device::start(1, false).await;
    let mut bridge = Device::start(2, false).await;
    let mut target = Device::start(3, true).await;
    source.connect_overlay(&bridge).await;
    bridge.connect_overlay(&target).await;
    source.connect_overlay(&target).await;
    for device in [&source, &bridge, &target] {
        wait_until(async || {
            device.core.list_route_snapshots().await.len() == 5
                && device.overlay.routes().await.len() == 5
        })
        .await;
        assert_eq!(device.core.list_peer_snapshots().await.len(), 1);
        assert_eq!(device.overlay.neighbors().await.len(), 3);
        let owner_key = device
            .overlay
            .node
            .peers
            .get_peer_public_key(device.core.my_peer_id())
            .unwrap();
        let overlay_key = device
            .core
            .get_peer_map()
            .get_peer_public_key(device.overlay.peer_id())
            .unwrap();
        assert_ne!(owner_key, overlay_key);
    }
    let (multicast, _) = target
        .core
        .get_msg_dst_peer_ipv6(&"ff02::1".parse().unwrap())
        .await;
    assert_eq!(multicast.len(), 2);
    let first = source.overlay.peer_id();
    let last = target.overlay.peer_id();
    let via = bridge.core.my_peer_id();
    let dest = target.core.my_peer_id();
    let src = source.core.my_peer_id();
    deliver(&source, &mut target, first, last, 3).await;
    assert!(
        target
            .core
            .send_msg_for_proxy(ZCPacket::new_with_payload(&[0; 20]), src)
            .await
            .is_err()
    );
    source.connect_direct(&bridge).await;
    bridge.connect_direct(&target).await;
    deliver(&source, &mut target, via, via, 2).await;
    bridge.disable_relay(true).await;
    deliver(&source, &mut target, first, last, 3).await;
    bridge.disable_relay(false).await;
    deliver(&source, &mut target, via, via, 2).await;
    bridge.stop().await;
    deliver(&source, &mut target, first, last, 3).await;
    source.connect_direct(&target).await;
    deliver(&source, &mut target, dest, src, 1).await;
    source.core.get_peer_map().close_peer(dest).await.unwrap();
    deliver(&source, &mut target, first, last, 3).await;
    source.connect_direct(&target).await;
    source.overlay.node.peers.close_peer(last).await.unwrap();
    deliver(&source, &mut target, dest, src, 1).await;
    source.stop().await;
    target.stop().await;
}

#[tokio::test]
async fn ring_repair_and_last_connection_loss_preserve_identity() {
    let mut source = Device::start(1, false).await;
    source.set_recv_limit(1_000_000).await;
    let mut target = Device::start(2, false).await;
    let first = source.overlay.peer_id();
    let last = target.overlay.peer_id();
    let original = source.connect_overlay(&target).await;
    let second = source.connect_overlay(&target).await;
    let peers = &source.overlay.node.peers;
    peers.close_peer_conn(last, &original).await.unwrap();
    wait_until(async || peers.list_peer_conns(last).await.unwrap().len() == 1).await;
    source.core.get_peer_map().close_peer(first).await.unwrap();
    wait_until(async || source.core.has_directly_connected_conn(first)).await;
    deliver(&source, &mut target, first, last, 3).await;
    peers.close_peer_conn(last, &second).await.unwrap();
    wait_until(async || {
        !peers.has_peer(last)
            && source
                .core
                .get_route()
                .get_next_hop(target.core.my_peer_id())
                .await
                .is_none()
    })
    .await;
    source.connect_overlay(&target).await;
    deliver(&source, &mut target, first, last, 3).await;
    let (left, _pending) = create_ring_tunnel_pair();
    let handle = source.ingress.clone();
    let admission = tokio::spawn(async move { handle.admit(left, HandshakeRole::Responder).await });
    tokio::task::yield_now().await;
    let route = Arc::downgrade(&source.overlay.route);
    let map = Arc::downgrade(peers);
    source.overlay.stop().await;
    assert!(source.core.instance_recv_metered_bytes().is_some());
    assert!(
        timeout(Duration::from_secs(1), admission)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(!source.core.get_peer_map().has_peer(first));
    wait_until(async || route.upgrade().is_none() && map.upgrade().is_none()).await;
    assert!(
        source
            .ingress
            .admit(create_ring_tunnel_pair().0, HandshakeRole::Initiator)
            .await
            .is_err()
    );
    source.core.clear_resources().await;
    target.stop().await;
}

#[tokio::test]
async fn foreign_overlay_never_becomes_a_neighbor() {
    let local = Device::start(1, false).await;
    let foreign = Device::on_network(2, false, "other").await;
    let (left, right) = create_ring_tunnel_pair();
    let (sent, received) = tokio::join!(
        Box::pin(local.ingress.admit(left, HandshakeRole::Initiator)),
        Box::pin(foreign.ingress.admit(right, HandshakeRole::Responder))
    );
    assert!(sent.is_err() && received.is_err());
    for device in [local, foreign] {
        assert_eq!(
            device.overlay.neighbors().await,
            vec![device.core.my_peer_id()]
        );
        device.stop().await;
    }
}

#[tokio::test]
async fn uncommitted_peer_never_runs_the_adapter() {
    let owner = Device::start(1, false).await;
    let (sender, mut receiver) = oneshot::channel();
    let peer = Box::pin(OverlayPeer::prepare(
        owner.core.clone(),
        Box::new(DefaultRouteCostCalculator),
        MockOverlayAdapter(Mutex::new(Some(sender))),
    ))
    .await
    .unwrap();
    let id = peer.peer_id();
    assert!(owner.core.has_directly_connected_conn(id));
    peer.stop().await;
    assert!(!owner.core.has_directly_connected_conn(id));
    assert!(matches!(
        receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    owner.stop().await;
}

#[tokio::test]
async fn overlay_rejects_owner_as_a_remote_neighbor() {
    let device = Device::start(1, false).await;
    let (local, remote) = create_ring_tunnel_pair();
    let (_, admitted) = tokio::join!(
        device.core.add_client_tunnel(local),
        Box::pin(device.ingress.admit(remote, HandshakeRole::Responder))
    );
    assert!(admitted.is_err());
    assert_eq!(
        device.overlay.neighbors().await,
        vec![device.core.my_peer_id()]
    );
    device.stop().await;
}

#[tokio::test]
async fn transit_policy_and_receive_budget_follow_owner_updates() {
    let source = Device::start(1, false).await;
    let mut bridge = Device::start(2, false).await;
    let mut target = Device::start(3, false).await;
    source.connect_overlay(&bridge).await;
    bridge.set_recv_limit(1_000_000).await;
    bridge.connect_overlay(&target).await;
    let first = source.overlay.peer_id();
    let last = target.overlay.peer_id();
    let middle = bridge.overlay.peer_id();
    deliver(&source, &mut target, first, last, 4).await;
    assert_eq!(bridge.forwarded(), 1);
    assert!(bridge.core.instance_recv_metered_bytes().unwrap() > 0);
    bridge.disable_relay(true).await;
    send_data(&source, target.ip).await;
    wait_until(async || source.forwarded() == 2).await;
    deliver(&source, &mut bridge, first, middle, 3).await;
    assert_eq!(bridge.forwarded(), 2);
    assert!(
        timeout(Duration::from_millis(200), target.packets.recv())
            .await
            .is_err()
    );
    bridge.set_recv_limit(u64::MAX).await;
    bridge.disable_relay(false).await;
    deliver(&source, &mut target, first, last, 4).await;
    assert_eq!(bridge.core.instance_recv_metered_bytes(), None);
    for device in [source, bridge, target] {
        device.stop().await;
    }
}

#[tokio::test]
async fn overlay_delivers_to_local_attached_clients_when_transit_is_disabled() {
    use crate::peers::attached::{AttachedPeerConfig, AttachedPeerRuntime};
    let source = Device::start(1, false).await;
    let mut owner = Device::start(2, false).await;
    owner.disable_relay(true).await;
    source.connect_overlay(&owner).await;
    let address = Ipv4Addr::new(10, 85, 0, 4);
    let client = Box::pin(AttachedPeerRuntime::connect(
        owner.core.clone(),
        owner.core.peer_context().runtime_config_store(),
        AttachedPeerConfig {
            name: "portal-client".to_string(),
            virtual_ip: cidr::Ipv4Inet::new(address, 24).unwrap(),
            groups: Vec::new(),
            identity_private_key: [42; 32],
        },
    ))
    .await
    .unwrap();
    timeout(Duration::from_secs(10), async {
        while source.core.get_route().get_next_hop(client.peer_id()).await
            != Some(source.overlay.peer_id())
        {
            sleep(Duration::from_millis(20)).await;
        }
        let data = send_data(&source, address).await;
        assert_eq!(client.recv_packet().await.unwrap().payload(), data);
    })
    .await
    .unwrap();
    client.close().await;
    owner.stop().await;
    source.stop().await;
}
