use std::net::Ipv4Addr;

use super::*;
use crate::{
    config::{IpPrefix, toml::TomlConfig},
    host::packet::{HostPacketReceiver, host_packet_channel},
    instance::CoreInstanceConfig,
    packet::ZCPacket,
    peers::{peer_center::instance::PeerCenterInstance, peer_manager::PeerManagerCore},
};
use tokio::io::{AsyncReadExt, DuplexStream};
use tokio::sync::{Mutex, oneshot};
use tokio_util::task::AbortOnDropHandle;

#[test]
fn explicit_endpoints_normalize_authorities_and_reject_map_urls() {
    let urls = |items: &[&str]| items.iter().map(|item| Url::parse(item).unwrap()).collect();
    assert_eq!(
        endpoints(urls(&[
            "derp://EXAMPLE.com",
            "derp://example.com:443",
            "derp://[::1]:1234"
        ]))
        .unwrap(),
        urls(&["https://example.com/derp", "https://[::1]:1234/derp"])
    );
    assert!(endpoints(Vec::new()).is_err());
    for invalid in [
        "https://example.org/derpmap.json",
        "derp://example.org:0",
        "derp://user@example.org",
        "derp://example.org/map",
        "derp://example.org/?x",
        "derp://example.org/#x",
    ] {
        assert!(endpoints(urls(&[invalid])).is_err());
    }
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
    pub network: Arc<Network>,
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
        network: Arc::new(network),
    }
}

fn relay_pair(left: &Device, right: &Device) -> AbortOnDropHandle<()> {
    let left = left.network.clone();
    let right = right.network.clone();
    AbortOnDropHandle::new(tokio::spawn(async move {
        let left_key = *left.identity.public_key().as_bytes();
        let right_key = *right.identity.public_key().as_bytes();
        let (left_out, mut from_left) = mpsc::channel(64);
        let (right_out, mut from_right) = mpsc::channel(64);
        let (to_left, left_in) = mpsc::channel(64);
        let (to_right, right_in) = mpsc::channel(64);
        to_left.send(Event::Connected(1, left_out)).await.unwrap();
        to_right.send(Event::Connected(1, right_out)).await.unwrap();
        let forward = async {
            loop {
                tokio::select! {
                    Some((destination, data)) = from_left.recv() => {
                        if destination == left.keys.addresses[0] || destination == right_key {
                            to_right.send(Event::Received(1, (destination != right_key).then_some(0), (left_key, data))).await.unwrap();
                        }
                    }
                    Some((destination, data)) = from_right.recv() => {
                        if destination == left_key {
                            to_left.send(Event::Received(1, None, (right_key, data))).await.unwrap();
                        }
                    }
                }
            }
        };
        tokio::select! {
            _ = forward => unreachable!(),
            _ = Session::new(&left).run(left_in) => {},
            _ = Session::new(&right).run(right_in) => {},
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
    let relay = relay_pair(&left, &right);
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
    let relay = relay_pair(&left, &right);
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

struct LocalRelay {
    server: Key,
    incoming: mpsc::Sender<DuplexStream>,
}

#[async_trait::async_trait]
impl RelayConnector for LocalRelay {
    type Stream = DuplexStream;

    async fn resolve(&self, _url: &Url) -> Result<Vec<SocketAddr>> {
        Ok(vec!["127.0.0.1:443".parse()?])
    }

    async fn open(&self, _url: &Url, _address: SocketAddr) -> Result<(DuplexStream, Key)> {
        let (client, server) = tokio::io::duplex(4096);
        self.incoming.send(server).await?;
        Ok((client, self.server))
    }
}

#[tokio::test(start_paused = true)]
async fn adapter_reconnects_identity_and_releases_streams_on_stop() {
    let (owner, _packets, _) = owner(1).await;
    let costs = PeerCenterInstance::new(owner.clone()).get_cost_calculator();
    let server = SecretKey::generate(&mut OsRng);
    let (sender, mut incoming) = mpsc::channel(4);
    let keys = Arc::new(Keys::from_root([7; 32]));
    let adapter = DerpAdapter {
        dialer: LocalRelay {
            server: *server.public_key().as_bytes(),
            incoming: sender,
        },
        endpoints: endpoints(vec![Url::parse("derp://relay.test").unwrap()]).unwrap(),
        keys: keys.clone(),
    };
    let overlay = Box::pin(OverlayPeer::start(owner.clone(), costs, adapter))
        .await
        .unwrap();
    let id = overlay.peer_id();
    let accept = async |incoming: &mut mpsc::Receiver<DuplexStream>| {
        let mut stream = incoming.recv().await.unwrap();
        let key = client::accept_test_connection(&mut stream, &server).await;
        (key, stream)
    };
    timeout(Duration::from_secs(10), async {
        let (identity, stream) = accept(&mut incoming).await;
        assert!(!keys.addresses.contains(&identity));
        let (slot, mut listener) = accept(&mut incoming).await;
        assert!(keys.addresses.contains(&slot));
        drop(stream);
        listener.read_to_end(&mut Vec::new()).await.unwrap();

        let (replacement, mut stream) = accept(&mut incoming).await;
        assert_eq!(replacement, identity);
        let (slot, mut listener) = accept(&mut incoming).await;
        assert!(keys.addresses.contains(&slot));
        assert!(owner.has_directly_connected_conn(id));

        overlay.stop().await;
        assert!(!owner.has_directly_connected_conn(id));
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        listener.read_to_end(&mut Vec::new()).await.unwrap();
        assert!(incoming.recv().await.is_none());
    })
    .await
    .unwrap();
    owner.clear_resources().await;
}

#[cfg(all(feature = "system-certificates", not(target_family = "wasm")))]
mod interop {
    use super::*;
    use crate::{
        host::dns::DnsQuery,
        socket::tcp::{TcpConnectOptions, VirtualTcpSocket},
    };
    use std::{io, net::IpAddr};
    use tokio::net::TcpStream;

    struct Loopback;

    impl VirtualTcpSocket for TcpStream {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            TcpStream::local_addr(self)
        }
        fn peer_addr(&self) -> io::Result<SocketAddr> {
            TcpStream::peer_addr(self)
        }
    }

    #[async_trait::async_trait]
    impl VirtualTcpSocketFactory for Loopback {
        type Socket = TcpStream;
        async fn connect_tcp(&self, options: TcpConnectOptions) -> Result<TcpStream> {
            ensure!(options.remote_addr.ip().is_loopback());
            Ok(TcpStream::connect(options.remote_addr).await?)
        }
    }

    #[async_trait::async_trait]
    impl DnsResolver for Loopback {
        async fn resolve(&self, query: DnsQuery) -> Result<Vec<IpAddr>> {
            let hosts = match query.host.as_str() {
                "relay.test" => vec![3, 4, 5, 6, 7, 8, 9, 10, 1, 2],
                "alias.test" => vec![1],
                _ => anyhow::bail!("unexpected DNS query"),
            };
            Ok(hosts
                .into_iter()
                .map(|last| IpAddr::from([127, 0, 0, last]))
                .collect())
        }
    }

    fn entries(hosts: &[&str]) -> Vec<Url> {
        let port: u16 = std::env::var("DERPER_TEST_PORT").unwrap().parse().unwrap();
        endpoints(
            hosts
                .iter()
                .map(|host| Url::parse(&format!("derp://{host}:{port}")).unwrap())
                .collect(),
        )
        .unwrap()
    }

    fn run(node: &Device, hosts: &[&str]) -> AbortOnDropHandle<()> {
        let urls = entries(hosts);
        let network = node.network.clone();
        AbortOnDropHandle::new(tokio::spawn(async move {
            let dialer = Dialer {
                host: Arc::new(Loopback),
                dns: Arc::new(Loopback),
                bind: Default::default(),
            };
            network.run(&dialer, &urls).await;
        }))
    }

    #[tokio::test]
    #[ignore = "requires two trusted TLS derpers on 127.0.0.{1,2} at DERPER_TEST_PORT"]
    async fn official_derper_reconnects_only_the_disconnected_backend() {
        let node = device(1).await;
        let urls = entries(&["127.0.0.1", "127.0.0.2"]);
        let dialer = Dialer {
            host: Arc::new(Loopback),
            dns: Arc::new(Loopback),
            bind: Default::default(),
        };
        let (events, mut inbox) = mpsc::channel(8);
        let test = async {
            let Some(Event::Connected(first, sender)) = inbox.recv().await else {
                panic!()
            };
            let Some(Event::Connected(second, retained)) = inbox.recv().await else {
                panic!()
            };
            assert_ne!(first, second);
            drop(sender);
            assert!(matches!(inbox.recv().await, Some(Event::Disconnected(id)) if id == first));
            let Some(Event::Connected(replacement, _sender)) = inbox.recv().await else {
                panic!()
            };
            assert_ne!(first, replacement);
            assert!(!retained.is_closed());
            assert_eq!(node.network.servers.lock().len(), 2);
        };
        tokio::select! {
            _ = node.network.maintain(&dialer, &urls[0], &events) => unreachable!(),
            _ = node.network.maintain(&dialer, &urls[1], &events) => unreachable!(),
            result = timeout(Duration::from_secs(10), test) => result.unwrap(),
        }
        assert!(node.network.servers.lock().is_empty());
        node.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires two independent TLS derpers on 127.0.0.{1,2} at DERPER_TEST_PORT with trusted relay.test and alias.test certificates"]
    async fn official_derper_multi_address_and_alias() {
        let mut bridge = device(1).await;
        let mut west = device(2).await;
        let mut east = device(3).await;
        let tasks = [
            run(&bridge, &["relay.test", "alias.test"]),
            run(&west, &["127.0.0.1"]),
            run(&east, &["127.0.0.2"]),
        ];
        timeout(Duration::from_secs(60), async {
            wait_for_routes(&bridge, &west).await;
            wait_for_routes(&bridge, &east).await;
            wait_for_routes(&west, &east).await;
        })
        .await
        .unwrap();
        let west_key = *west.network.servers.lock().keys().next().unwrap();
        let east_key = *east.network.servers.lock().keys().next().unwrap();
        assert_ne!(west_key, east_key);
        for key in [west_key, east_key] {
            assert!(bridge.network.servers.lock().contains_key(&key));
            assert!(bridge.network.register(key).is_err());
        }
        assert_eq!(bridge.overlay.neighbors().await.len(), 3);
        for _ in 0..5 {
            Box::pin(west.deliver_to(&mut bridge, 3)).await;
            Box::pin(bridge.deliver_to(&mut west, 3)).await;
            Box::pin(east.deliver_to(&mut west, 4)).await;
            Box::pin(west.deliver_to(&mut east, 4)).await;
            sleep(Duration::from_secs(1)).await;
        }
        drop(tasks);
        for node in [bridge, west, east] {
            node.stop().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires a trusted TLS derper on 127.0.0.1 at DERPER_TEST_PORT"]
    async fn official_derper_more_nodes_than_slots() {
        let mut nodes = Vec::new();
        let mut tasks = Vec::new();
        let start = std::time::Instant::now();
        for index in 1..=10 {
            let node = device(index).await;
            tasks.push(run(&node, &["127.0.0.1"]));
            nodes.push(node);
        }
        timeout(Duration::from_secs(180), async {
            loop {
                let mut counts = Vec::new();
                for node in &nodes {
                    counts.push(node.overlay.neighbors().await.len() - 1);
                }
                eprintln!("{:?} DERP neighbors {counts:?}", start.elapsed());
                if counts.iter().all(|&count| count == nodes.len() - 1) {
                    break;
                }
                sleep(Duration::from_secs(3)).await;
            }
        })
        .await
        .unwrap();
        let (first, rest) = nodes.split_first_mut().unwrap();
        for target in rest {
            timeout(Duration::from_secs(10), wait_for_routes(first, target))
                .await
                .unwrap();
            Box::pin(first.deliver_to(target, 3)).await;
            Box::pin(target.deliver_to(first, 3)).await;
        }
        drop(tasks);
        for node in nodes {
            node.stop().await;
        }
    }
}
