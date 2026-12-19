use std::net::Ipv4Addr;

use super::*;
use crate::{
    config::{IpPrefix, toml::TomlConfig},
    host::packet::{HostPacketReceiver, host_packet_channel},
    instance::CoreInstanceConfig,
    packet::ZCPacket,
    peers::{peer_center::instance::PeerCenterInstance, peer_manager::PeerManagerCore},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{Mutex, oneshot},
};
use tokio_util::task::AbortOnDropHandle;

#[test]
fn derp_map_rejects_unusable_regions_and_invalid_nodes() {
    let keys = Keys::from_root([1; 32]);
    let regions = map::parse(map::BUILTIN, &keys).unwrap();
    assert_eq!(regions.len(), 4);
    for node in [
        r#"{"RegionID":1,"HostName":"a.org","STUNOnly":true}"#,
        r#"{"RegionID":2,"HostName":"a.org"}"#,
        r#"{"RegionID":1,"HostName":"a.org:123"}"#,
        r#"{"RegionID":1,"HostName":"x@a.org"}"#,
        r#"{"RegionID":1,"HostName":"a.org","InsecureForTests":true}"#,
        r#"{"RegionID":1,"HostName":"a.org","DERPPort":65536}"#,
    ] {
        let json = format!(r#"{{"Regions":{{"1":{{"RegionID":1,"Nodes":[{node}]}}}}}}"#);
        assert!(map::parse(json.as_bytes(), &keys).is_err());
    }
    let custom = br#"{"Regions":{"304":{"RegionID":304,"Nodes":[{"RegionID":304,"HostName":"example.org","DERPPort":4433}]},"301":{"RegionID":301,"Nodes":[{"RegionID":301,"HostName":"example.com"}]}}}"#;
    let subset = map::parse(custom, &keys).unwrap();
    assert_eq!(
        subset.iter().map(|region| region.id).collect::<Vec<_>>(),
        regions
            .iter()
            .map(|region| region.id)
            .filter(|id| [301, 304].contains(id))
            .collect::<Vec<_>>()
    );
    assert!(
        subset
            .iter()
            .any(|region| region.nodes[0].as_str() == "https://example.org:4433/derp")
    );
}

#[test]
fn derp_discovery_authenticates_both_addresses_and_message_type() {
    let keys = Keys::from_root([1; 32]);
    let source = [3; 32];
    let target = keys.addresses[0];
    let payload = b"opaque challenge";
    let sealed = keys.seal(crypto::HELLO, &source, &target, payload);
    assert!(!sealed.windows(payload.len()).any(|part| part == payload));
    assert!(keys.open(&[4; 32], &target, &mut sealed.clone()).is_none());
    assert!(
        keys.open(&source, &keys.addresses[1], &mut sealed.clone())
            .is_none()
    );
    assert!(
        Keys::from_root([2; 32])
            .open(&source, &target, &mut sealed.clone())
            .is_none()
    );
    for index in [0, 1, 25, sealed.len() - 1] {
        let mut corrupted = sealed.clone();
        corrupted[index] ^= 1;
        assert!(keys.open(&source, &target, &mut corrupted).is_none());
    }
    assert_eq!(
        keys.open(&source, &target, &mut sealed.clone()).unwrap(),
        payload
    );
}

pub(super) struct SessionAdapter(Mutex<Option<oneshot::Sender<Network>>>);

#[async_trait::async_trait]
impl OverlayAdapter for SessionAdapter {
    async fn run(&self, ingress: OverlayIngress) -> Result<()> {
        let network = Network::new(ingress, Arc::new(Keys::from_root([5; 32])));
        assert!(self.0.lock().await.take().unwrap().send(network).is_ok());
        std::future::pending().await
    }
}

pub(super) struct Device {
    pub(super) owner: Arc<PeerManagerCore>,
    pub(super) overlay: OverlayPeer<SessionAdapter>,
    packets: HostPacketReceiver,
    ip: Ipv4Addr,
    pub network: Network,
}

impl Device {
    pub(super) async fn connect_overlay(
        &self,
        other: &Self,
    ) -> (
        crate::config::PeerId,
        crate::peers::conn::peer_conn::PeerConnId,
    ) {
        let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (sent, received) = tokio::join!(
            Box::pin(self.network.ingress.admit(left, HandshakeRole::Initiator)),
            Box::pin(other.network.ingress.admit(right, HandshakeRole::Responder))
        );
        let connection = sent.unwrap();
        received.unwrap();
        connection
    }

    pub(super) async fn connect_direct(&self, other: &Self) {
        let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (sent, received) = tokio::join!(
            self.owner.add_client_tunnel(client),
            other.owner.add_tunnel_as_server(server)
        );
        sent.unwrap();
        received.unwrap();
    }

    async fn deliver_to(&self, target: &mut Device, hops: u8) {
        let mut data = [0u8; 1280];
        data[0] = 0x45;
        let len = data.len() as u16;
        data[2..4].copy_from_slice(&len.to_be_bytes());
        data[8] = 64;
        data[9] = 253;
        data[12..16].copy_from_slice(&self.ip.octets());
        data[16..20].copy_from_slice(&target.ip.octets());
        OsRng.fill(&mut data[20..]);
        self.owner
            .send_msg_by_ip(ZCPacket::new_with_payload(&data), target.ip.into(), false)
            .await
            .unwrap();
        let packet = timeout(Duration::from_secs(5), target.packets.recv())
            .await
            .expect("missing DERP data packet")
            .unwrap()
            .into_core_packet();
        assert_eq!(packet.payload(), data);
        let header = packet.peer_manager_header().unwrap();
        assert_eq!(header.from_peer_id.get(), self.owner.my_peer_id());
        assert_eq!(header.to_peer_id.get(), target.owner.my_peer_id());
        assert_eq!(header.forward_counter, hops);
    }

    pub async fn stop(self) {
        self.overlay.stop().await;
        self.owner.clear_resources().await;
    }
}

async fn owner(index: u8) -> (Arc<PeerManagerCore>, HostPacketReceiver, Ipv4Addr) {
    let config = TomlConfig::new_from_str(
        r#"
            [network_identity]
            network_name = "derp-route-test"
            network_secret = "test shared 12345678"
            [secure_mode]
            enabled = true
        "#,
    )
    .unwrap();
    let mut peer = CoreInstanceConfig::from_toml(&config).unwrap().peer;
    if cfg!(feature = "chacha20") {
        peer.snapshot.flags.encryption_algorithm = "chacha20".into();
    }
    let ip = Ipv4Addr::new(10, 86, 0, index);
    peer.snapshot.runtime.core.routes.ipv4 = Some(IpPrefix::new(ip.into(), 24).unwrap());
    assert!(peer.snapshot.runtime.secure_mode.as_ref().unwrap().enabled);
    let (sender, packets) = host_packet_channel();
    let owner = Arc::new(PeerManagerCore::new_portable_for_test(peer, sender).unwrap());
    owner.run().await.unwrap();
    (owner, packets, ip)
}

pub(super) async fn device(index: u8) -> Device {
    let (owner, packets, ip) = owner(index).await;
    let costs = PeerCenterInstance::new(owner.clone()).get_cost_calculator();
    let (sender, receiver) = oneshot::channel();
    let overlay = Box::pin(OverlayPeer::start(
        owner.clone(),
        costs,
        SessionAdapter(Mutex::new(Some(sender))),
    ))
    .await
    .unwrap();
    let network = receiver.await.unwrap();
    Device {
        owner,
        overlay,
        packets,
        ip,
        network,
    }
}

fn relay_pair(
    left: &Device,
    right: &Device,
    region: u32,
    discovery: &watch::Sender<u32>,
) -> AbortOnDropHandle<()> {
    let (left, right) = (&left.network, &right.network);
    let keys = left.keys.clone();
    let left_key = *left.identity.public_key().as_bytes();
    let right_key = *right.identity.public_key().as_bytes();
    let (left_out, mut from_left) = mpsc::channel(64);
    let (right_out, mut from_right) = mpsc::channel(64);
    let (to_left, left_in) = mpsc::channel(64);
    let (to_right, right_in) = mpsc::channel(64);
    let (_, left_hello) = mpsc::channel(8);
    let (right_slots, right_hello) = mpsc::channel(8);
    let left_session = session::Session::new(left, left_out).run(
        left_in,
        left_hello,
        watch::channel(0).1,
        region,
        discovery.subscribe(),
    );
    let right_session = session::Session::new(right, right_out).run(
        right_in,
        right_hello,
        watch::channel(1).1,
        region,
        discovery.subscribe(),
    );
    let forward = async move {
        loop {
            tokio::select! {
                Some((destination, data)) = from_left.recv() => {
                    if destination == keys.addresses[1] {
                        right_slots.send((1, left_key, data)).await.unwrap();
                    } else if destination == right_key {
                        to_right.send((left_key, data)).await.unwrap();
                    } else {
                        assert_eq!(data[0], crypto::HELLO);
                        assert_ne!(destination, keys.addresses[0]);
                    }
                }
                Some((destination, data)) = from_right.recv() => {
                    if destination == left_key {
                        to_left.send((right_key, data)).await.unwrap();
                    } else {
                        assert_eq!(data[0], crypto::HELLO);
                    }
                }
            }
        }
    };
    AbortOnDropHandle::new(tokio::spawn(async move {
        tokio::select! {
            _ = forward => unreachable!(),
            _ = left_session => {},
            _ = right_session => {},
        }
    }))
}

async fn wait_for_routes(left: &Device, right: &Device) {
    for (local, remote) in [(left, right), (right, left)] {
        let target = remote.owner.my_peer_id();
        let overlay = local.overlay.peer_id();
        while local.owner.get_route().get_next_hop(target).await != Some(overlay) {
            sleep(Duration::from_millis(20)).await;
        }
        let peers = local.owner.list_peer_snapshots().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].peer_id, overlay);
        assert!(!local.owner.has_directly_connected_conn(target));
    }
}

#[tokio::test]
async fn one_sided_discovery_establishes_noise_and_routes_on_individual_keys() {
    let mut left = device(1).await;
    let mut right = device(2).await;
    let (discovery, _) = watch::channel(301);
    let relay = relay_pair(&left, &right, 301, &discovery);
    timeout(Duration::from_secs(10), wait_for_routes(&left, &right))
        .await
        .unwrap();
    for (node, other) in [(&left, &right), (&right, &left)] {
        let peers = node.overlay.neighbors().await;
        assert_eq!(peers.len(), 2);
        assert!(peers.contains(&other.overlay.peer_id()));
    }
    Box::pin(left.deliver_to(&mut right, 3)).await;
    Box::pin(right.deliver_to(&mut left, 3)).await;
    drop(relay);
    timeout(Duration::from_secs(5), async {
        while left.overlay.neighbors().await.len() != 1
            || right.overlay.neighbors().await.len() != 1
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let relay = relay_pair(&left, &right, 301, &discovery);
    timeout(Duration::from_secs(10), async {
        while left.overlay.neighbors().await.len() != 2
            || right.overlay.neighbors().await.len() != 2
        {
            sleep(Duration::from_millis(20)).await;
        }
        wait_for_routes(&left, &right).await;
        Box::pin(left.deliver_to(&mut right, 3)).await;
    })
    .await
    .unwrap();
    drop(relay);
    left.stop().await;
    right.stop().await;
}

#[test]
fn derp_rotation_visits_late_nodes_and_ignores_previous_region_failures() {
    let keys = Keys::from_root([5; 32]);
    let mut regions = map::parse(map::BUILTIN, &keys).unwrap();
    regions[2].nodes = (1..=32)
        .map(|index| Url::parse(&format!("https://relay{index}.example.org/derp")).unwrap())
        .collect();
    let mut rotation = Rotation::new(1);
    let initial = rotation.target(&regions, 1).unwrap();
    rotation.failed(initial.id);
    assert!(rotation.target(&regions, 1).is_none());
    for (cycle, node) in regions[2].nodes.iter().enumerate() {
        let window = (cycle * regions.len() + 2) as u64;
        assert!(rotation.target(&regions, window).is_none());
        rotation.failed(initial.id);
        rotation.retry = Instant::now();
        let target = rotation.target(&regions, window).unwrap();
        assert_eq!(target.id, regions[2].id);
        assert_eq!(target.nodes.first(), Some(node));
    }
}

#[tokio::test]
async fn derp_window_merges_two_linked_groups_through_a_third_region() {
    let [west, west_bridge, east_bridge, mut east] = [
        device(1).await,
        device(2).await,
        device(3).await,
        device(4).await,
    ];
    let regions = map::parse(map::BUILTIN, &west.network.keys).unwrap();
    let (west_window, _) = watch::channel(regions[0].id);
    let (east_window, _) = watch::channel(regions[1].id);
    let west_relay = relay_pair(&west, &west_bridge, regions[0].id, &west_window);
    let east_relay = relay_pair(&east_bridge, &east, regions[1].id, &east_window);
    timeout(Duration::from_secs(12), async {
        wait_for_routes(&west, &west_bridge).await;
        wait_for_routes(&east_bridge, &east).await;
        let mut rotation = Rotation::new(1);
        assert!(rotation.target(&regions, 2).is_none());
        rotation.retry = Instant::now();
        let common = rotation.target(&regions, 2).unwrap().id;
        assert_eq!(common, regions[2].id);
        west_window.send_replace(common);
        east_window.send_replace(common);
        let bridge = relay_pair(&west_bridge, &east_bridge, common, &west_window);
        wait_for_routes(&west, &east).await;
        Box::pin(west.deliver_to(&mut east, 5)).await;
        assert!(!west_relay.is_finished() && !east_relay.is_finished());
        for node in [&west_bridge, &east_bridge] {
            let peers = node.overlay.neighbors().await;
            assert_eq!(peers.len(), 3);
        }
        drop(bridge);
        while west_bridge
            .overlay
            .neighbors()
            .await
            .contains(&east_bridge.overlay.peer_id())
        {
            sleep(Duration::from_millis(20)).await;
        }
        wait_for_routes(&west, &west_bridge).await;
        wait_for_routes(&east_bridge, &east).await;
    })
    .await
    .unwrap();
    drop((west_relay, east_relay));
    for node in [west, west_bridge, east_bridge, east] {
        node.stop().await;
    }
}

struct LocalRelay(mpsc::Sender<(Key, DuplexStream)>);

#[async_trait::async_trait]
impl RelayConnector for LocalRelay {
    type Stream = DuplexStream;

    async fn fetch_map(&self, url: &Url) -> Result<bytes::Bytes> {
        assert_eq!(url.host_str(), Some("map.invalid"));
        Ok(bytes::Bytes::from_static(br#"{"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"relay.invalid"}]}}}"#))
    }

    async fn connect(&self, url: &Url, key: &SecretKey) -> Result<DuplexStream> {
        assert_eq!(url.host_str(), Some("relay.invalid"));
        let (client, server) = tokio::io::duplex(65536);
        self.0
            .send((*key.public_key().as_bytes(), server))
            .await
            .unwrap();
        Ok(client)
    }
}

#[tokio::test]
async fn discovery_reaches_a_fifth_region_while_earlier_offers_are_live() {
    let node = device(1).await;
    let (sender, mut incoming) = mpsc::channel(12);
    let relay = LocalRelay(sender);
    let mut regions: Vec<_> = (1..=5)
        .map(|id| Region {
            id,
            nodes: vec![Url::parse("https://relay.invalid/derp").unwrap()],
        })
        .collect();
    let (maps, mut updates) = watch::channel(regions.clone());
    let keys = &node.network.keys;
    let check = async {
        let mut streams = Vec::new();
        for index in 1..=5 {
            let (_, mut stream) = incoming.recv().await.unwrap();
            let (slot, mut listener) = incoming.recv().await.unwrap();
            assert!(keys.addresses.contains(&slot));
            if index == 5 {
                break;
            }
            let remote = [index; 32];
            let hello = keys.seal(crypto::HELLO, &remote, &slot, &[index; 16]);
            listener.write_u8(5).await.unwrap();
            listener.write_u32((32 + hello.len()) as u32).await.unwrap();
            listener.write_all(&remote).await.unwrap();
            listener.write_all(&hello).await.unwrap();
            loop {
                assert_eq!(stream.read_u8().await.unwrap(), 4);
                let mut body = vec![0; stream.read_u32().await.unwrap() as usize];
                stream.read_exact(&mut body).await.unwrap();
                if body[..32] == remote && body[32] == crypto::OFFER {
                    break;
                }
            }
            streams.push(stream);
            regions.rotate_left(1);
            maps.send_replace(regions.clone());
        }
        for mut stream in streams {
            assert!(
                timeout(
                    Duration::from_millis(20),
                    stream.read_to_end(&mut Vec::new())
                )
                .await
                .is_err()
            );
        }
    };
    tokio::select! {
        result = connect(&relay, &node.network, &mut updates) => panic!("discovery stopped: {result:?}"),
        result = timeout(Duration::from_secs(6), check) => result.unwrap(),
    }
    node.stop().await;
}

#[tokio::test]
async fn adapter_reconnects_identity_and_releases_streams_on_stop() {
    let (owner, _packets, _) = owner(1).await;
    let (sender, mut incoming) = mpsc::channel(8);
    let keys = Arc::new(Keys::from_root([7; 32]));
    let adapter = DerpAdapter {
        dialer: LocalRelay(sender),
        map_url: Some(Url::parse("https://map.invalid/").unwrap()),
        keys: keys.clone(),
    };
    let costs = PeerCenterInstance::new(owner.clone()).get_cost_calculator();
    let overlay = Box::pin(OverlayPeer::start(owner.clone(), costs, adapter))
        .await
        .unwrap();
    let id = overlay.peer_id();
    timeout(Duration::from_secs(12), async {
        let (key, stream) = incoming.recv().await.unwrap();
        assert!(!keys.addresses.contains(&key));
        let (slot, _) = incoming.recv().await.unwrap();
        assert!(keys.addresses.contains(&slot));
        drop(stream);
        let (next, mut stream) = loop {
            let (next, stream) = incoming.recv().await.unwrap();
            if !keys.addresses.contains(&next) {
                break (next, stream);
            }
        };
        assert_eq!(next, key);
        assert!(owner.has_directly_connected_conn(id));
        overlay.stop().await;
        assert!(!owner.has_directly_connected_conn(id));
        assert!(incoming.is_closed());
        stream.read_to_end(&mut Vec::new()).await.unwrap();
    })
    .await
    .unwrap();
    owner.clear_resources().await;
}
