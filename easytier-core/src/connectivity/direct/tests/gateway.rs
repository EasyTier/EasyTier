//! These fakes replace only host IO. The real direct manager, peer admission,
//! key pin lookup and tunnel/route ownership are exercised unchanged.
use super::super::*;
use crate::{
    config::{IpPrefix, peers::PeerRuntimeSnapshot},
    connectivity::{
        NoLocalListeners, gateway_fallback::GatewayRoute, manual::ManualInterfaceAddrs,
    },
    host::{
        packet::host_packet_channel,
        testkit::{TestDns, TestHost, TestTcpSocket, TestUdpSocket},
    },
    peers::{
        peer_manager::PortablePeerManagerConfig,
        route::{Route, RouteInterfaceBox, RoutePeerIdentity},
    },
    proto::{
        common::{PeerFeatureFlag, SecureModeConfig, TunnelInfo},
        peer_rpc::RoutePeerInfo,
    },
    socket::tcp::{TcpConnectOptions, VirtualTcpSocketFactory},
    tunnel::{ring::create_ring_tunnel_pair, wrapper::TunnelWrapper},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    collections::BTreeSet,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use x25519_dalek::{PublicKey, StaticSecret};

const TARGET: &str = "192.168.20.3:11010";
const MARK: u32 = 0xe7f001;
#[derive(Clone, Copy)]
enum Ordinary {
    Error,
    Pending,
    Success,
}
struct GatewayHost {
    ordinary: Ordinary,
    calls: Mutex<Vec<(SocketAddr, Option<u32>)>>,
    acquired: AtomicUsize,
    released: Arc<AtomicUsize>,
    fail_marked: bool,
    unsupported: AtomicBool,
    marked_pending: AtomicBool,
}
struct Release(Arc<AtomicUsize>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
#[async_trait]
impl VirtualTcpSocketFactory for GatewayHost {
    type Socket = TestTcpSocket;
    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        let marked = options.bind.context.socket_mark;
        self.calls
            .lock()
            .unwrap()
            .push((options.remote_addr, marked));
        if marked == Some(MARK) {
            assert_eq!(
                options.bind.local_addr,
                Some("192.168.20.2:0".parse().unwrap())
            );
            if self.marked_pending.load(Ordering::SeqCst) {
                return std::future::pending().await;
            }
            if self.fail_marked {
                anyhow::bail!("marked path failed");
            }
            return Ok(TestTcpSocket(tokio::io::duplex(64).0));
        }
        match self.ordinary {
            Ordinary::Error => anyhow::bail!("ordinary path failed"),
            Ordinary::Pending => std::future::pending().await,
            Ordinary::Success => Ok(TestTcpSocket(tokio::io::duplex(64).0)),
        }
    }
}
#[async_trait]
impl VirtualUdpSocketFactory for GatewayHost {
    type Socket = TestUdpSocket;
    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        TestHost::default().bind_udp(options).await
    }
}
#[async_trait]
impl ManualConnectorHost for GatewayHost {
    async fn local_addr_for_remote(
        &self,
        _: SocketAddr,
        _: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        Ok("192.168.20.2:0".parse().unwrap())
    }
    async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
        Ok(ManualInterfaceAddrs {
            interface_ipv4s: vec![],
            interface_ipv6s: vec![],
            public_ipv6: None,
        })
    }
}
#[async_trait]
impl DirectConnectorHost for GatewayHost {
    async fn collect_ip_addrs(&self, _: &SocketContext) -> GetIpListResponse {
        GetIpListResponse::default()
    }
    fn mapped_listeners(&self) -> Vec<Url> {
        vec![]
    }
    fn is_local_ip(&self, _: &IpAddr) -> bool {
        false
    }
    async fn preferred_ipv6_source(
        &self,
        _: Ipv6Addr,
        _: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
    async fn acquire_gateway_route(
        &self,
        target: Ipv4Addr,
        context: SocketContext,
    ) -> anyhow::Result<Option<GatewayRoute>> {
        assert_eq!(target, "192.168.20.3".parse::<Ipv4Addr>().unwrap());
        self.acquired.fetch_add(1, Ordering::SeqCst);
        if self.unsupported.load(Ordering::SeqCst) {
            return Ok(None);
        }
        Ok(Some(GatewayRoute::new(
            "192.168.20.2".parse().unwrap(),
            context.with_socket_mark(Some(MARK)),
            tokio_util::sync::CancellationToken::new(),
            Box::new(Release(self.released.clone())),
        )))
    }
}
struct Protocol {
    remote: Mutex<Arc<PeerManagerCore>>,
    expected_peer: PeerId,
    fail: bool,
    tasks: Mutex<JoinSet<()>>,
}
#[async_trait]
impl ClientProtocolUpgrader<TestTcpSocket> for Protocol {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == "tcp"
    }
    async fn upgrade_client(
        &self,
        _: ConnectedTransport<TestTcpSocket>,
        url: Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        if self.fail {
            anyhow::bail!("protocol rejected");
        }
        let (client, server) = create_ring_tunnel_pair();
        let remote = self.remote.lock().unwrap().clone();
        self.tasks.lock().unwrap().spawn(async move {
            let _ = remote.add_tunnel_as_server(server).await;
        });
        let (reader, writer) = client.split();
        Ok(Box::new(TunnelWrapper::new_with_associate_data(
            reader,
            writer,
            Some(TunnelInfo {
                tunnel_type: "tcp".into(),
                remote_addr: Some(url.clone().into()),
                resolved_remote_addr: Some(url.into()),
                ..Default::default()
            }),
            Some(Box::new(client)),
        )))
    }
}
struct RouteInfo(RoutePeerInfo);
#[async_trait]
impl Route for RouteInfo {
    async fn open(&self, _: RouteInterfaceBox) -> Result<u8, ()> {
        Ok(0)
    }
    async fn close(&self) {}
    async fn get_next_hop(&self, _: PeerId) -> Option<PeerId> {
        None
    }
    async fn list_routes(&self) -> Vec<crate::proto::core_peer::peer::Route> {
        vec![]
    }
    async fn list_proxy_cidrs(&self) -> BTreeSet<cidr::Ipv4Cidr> {
        BTreeSet::new()
    }
    async fn list_proxy_cidrs_v6(&self) -> BTreeSet<cidr::Ipv6Cidr> {
        BTreeSet::new()
    }
    async fn get_peer_info(&self, id: PeerId) -> Option<RoutePeerInfo> {
        (id == self.0.peer_id).then(|| self.0.clone())
    }
    async fn get_peer_identity(&self, id: PeerId) -> Option<RoutePeerIdentity> {
        (id == self.0.peer_id).then(|| (&self.0).into())
    }
    async fn get_peer_info_last_update_time(&self) -> quanta::Instant {
        quanta::Instant::now()
    }
    fn get_peer_groups(&self, _: PeerId) -> Arc<Vec<String>> {
        Arc::new(vec![])
    }
}
fn secure_config(value: u8) -> SecureModeConfig {
    let private = StaticSecret::from([value; 32]);
    SecureModeConfig {
        enabled: true,
        local_private_key: Some(STANDARD.encode(private.as_bytes())),
        local_public_key: Some(STANDARD.encode(PublicKey::from(&private).as_bytes())),
    }
}
fn manager(key: u8, allow: Option<[u8; 32]>, overlay: bool) -> Arc<PeerManagerCore> {
    let mut runtime = PeerRuntimeSnapshot::default().runtime;
    runtime.secure_mode = Some(secure_config(key));
    if overlay {
        runtime.core.routes.ipv4 =
            Some(IpPrefix::new("192.168.20.1".parse().unwrap(), 24).unwrap());
    }
    let mut config = PortablePeerManagerConfig::new(runtime);
    if let Some(key) = allow {
        config.snapshot.flags.gateway_fallback_targets =
            format!("192.168.20.3={}", STANDARD.encode(key));
    }
    let (sender, _receiver) = host_packet_channel();
    Arc::new(PeerManagerCore::new_portable_for_test(config, sender).unwrap())
}
async fn connector(
    ordinary: Ordinary,
    fail_protocol: bool,
    fail_marked: bool,
    allow: bool,
    wrong_key: bool,
    overlay: bool,
    public_server: bool,
) -> (
    DirectConnectorData<GatewayHost>,
    Arc<GatewayHost>,
    Arc<Protocol>,
) {
    let remote = manager(11, None, false);
    let expected_peer = remote.my_peer_id();
    let key: [u8; 32] = PublicKey::from(&StaticSecret::from([11; 32])).to_bytes();
    let local = manager(
        12,
        allow.then_some(if wrong_key { [7; 32] } else { key }),
        overlay,
    );
    local
        .get_peer_map()
        .add_route(Arc::new(RouteInfo(RoutePeerInfo {
            peer_id: expected_peer,
            noise_static_pubkey: key.to_vec(),
            feature_flag: Some(PeerFeatureFlag {
                is_public_server: public_server,
                ..Default::default()
            }),
            ..Default::default()
        })))
        .await;
    let host = Arc::new(GatewayHost {
        ordinary,
        calls: Mutex::new(vec![]),
        acquired: AtomicUsize::new(0),
        released: Arc::new(AtomicUsize::new(0)),
        fail_marked,
        unsupported: AtomicBool::new(false),
        marked_pending: AtomicBool::new(false),
    });
    let protocol = Arc::new(Protocol {
        remote: Mutex::new(remote),
        expected_peer,
        fail: fail_protocol,
        tasks: Mutex::new(JoinSet::new()),
    });
    let dns = Arc::new(TestDns);
    let stun = Arc::new(crate::connectivity::stun::StunInfoCollector::new(
        host.clone(),
        dns.clone(),
        SocketContext::default(),
        vec![],
        vec![],
        vec![],
    ));
    let data = DirectConnectorData {
        peer_manager: local,
        host: host.clone(),
        protected_tcp_ports: Arc::new(ProtectedTcpPortRegistry::default()),
        stun,
        running_listeners: Arc::new(NoLocalListeners),
        dns,
        protocol: protocol.clone(),
        options: DirectConnectorOptions::default(),
        listener_blacklist: ExpiringSet::default(),
        peer_blacklist: ExpiringSet::default(),
    };
    (data, host, protocol)
}

#[tokio::test]
async fn gateway_transport_failure_retries_same_numeric_target_and_authenticates_peer() {
    let (data, host, protocol) =
        connector(Ordinary::Error, false, false, true, false, false, false).await;
    let result = data
        .connect_ordinary(
            protocol.expected_peer,
            format!("tcp://{TARGET}").parse().unwrap(),
        )
        .await;
    assert_eq!(
        host.acquired.load(Ordering::SeqCst),
        1,
        "eligible transport failure must request the native socket route"
    );
    let (peer, conn) = result.expect("authorized gateway path must authenticate the real target");
    assert_eq!(peer, protocol.expected_peer);
    assert_eq!(
        *host.calls.lock().unwrap(),
        vec![
            (TARGET.parse().unwrap(), None),
            (TARGET.parse().unwrap(), Some(MARK))
        ]
    );
    assert_eq!(
        host.released.load(Ordering::SeqCst),
        0,
        "a live authenticated tunnel must retain the route"
    );
    data.peer_manager
        .close_peer_conn(peer, &conn)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while host.released.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(host.released.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn gateway_transport_timeout_can_retry_but_protocol_and_admission_failures_cannot() {
    let (data, host, protocol) =
        connector(Ordinary::Pending, false, true, true, false, false, false).await;
    let _ = data
        .connect_ordinary(
            protocol.expected_peer,
            format!("tcp://{TARGET}").parse().unwrap(),
        )
        .await;
    assert_eq!(
        host.acquired.load(Ordering::SeqCst),
        1,
        "transport timeout must request native fallback"
    );
    assert_eq!(
        host.released.load(Ordering::SeqCst),
        1,
        "failed marked transport must release"
    );
    let (data, host, protocol) =
        connector(Ordinary::Success, true, false, true, false, false, false).await;
    assert!(
        data.connect_ordinary(
            protocol.expected_peer,
            format!("tcp://{TARGET}").parse().unwrap()
        )
        .await
        .is_err()
    );
    assert_eq!(
        host.acquired.load(Ordering::SeqCst),
        0,
        "protocol errors must not mutate routing"
    );
    let (data, host, protocol) =
        connector(Ordinary::Success, false, false, true, false, false, false).await;
    assert!(
        data.connect_ordinary(
            protocol.expected_peer.wrapping_add(1),
            format!("tcp://{TARGET}").parse().unwrap()
        )
        .await
        .is_err()
    );
    assert_eq!(
        host.acquired.load(Ordering::SeqCst),
        0,
        "peer admission errors must not mutate routing"
    );
}

#[tokio::test]
async fn gateway_local_authorization_gates_fail_closed_before_native_acquisition() {
    for (allow, wrong_key, overlay, public) in [
        (false, false, false, false),
        (true, true, false, false),
        (true, false, true, false),
        (true, false, false, true),
    ] {
        let (data, host, protocol) = connector(
            Ordinary::Error,
            false,
            false,
            allow,
            wrong_key,
            overlay,
            public,
        )
        .await;
        assert!(
            data.connect_ordinary(
                protocol.expected_peer,
                format!("tcp://{TARGET}").parse().unwrap()
            )
            .await
            .is_err()
        );
        assert_eq!(
            host.acquired.load(Ordering::SeqCst),
            0,
            "an unauthorized target requested native routing"
        );
    }
}

#[tokio::test]
async fn gateway_does_not_override_an_explicit_zero_or_nonzero_socket_mark() {
    for mark in [0, 456] {
        let (mut data, host, protocol) =
            connector(Ordinary::Error, false, false, true, false, false, false).await;
        data.options.tcp_bind.context.socket_mark = Some(mark);
        assert!(
            data.connect_ordinary(
                protocol.expected_peer,
                format!("tcp://{TARGET}").parse().unwrap()
            )
            .await
            .is_err()
        );
        assert_eq!(
            host.acquired.load(Ordering::SeqCst),
            0,
            "explicit socket marks must be preserved, even zero"
        );
    }
}

#[tokio::test]
async fn gateway_rejects_an_actual_wrong_peer_or_key_after_route_acquisition() {
    for key in [11, 13] {
        let (data, host, protocol) =
            connector(Ordinary::Error, false, false, true, false, false, false).await;
        let replacement = manager(key, None, false);
        let actual_peer = replacement.my_peer_id();
        let expected_peer = if key == 11 {
            assert_ne!(actual_peer, protocol.expected_peer);
            protocol.expected_peer
        } else {
            // Match the real peer ID so this case must reach key verification.
            data.peer_manager
                .get_peer_map()
                .add_route(Arc::new(RouteInfo(RoutePeerInfo {
                    peer_id: actual_peer,
                    noise_static_pubkey: PublicKey::from(&StaticSecret::from([11; 32]))
                        .to_bytes()
                        .to_vec(),
                    feature_flag: Some(PeerFeatureFlag::default()),
                    ..Default::default()
                })))
                .await;
            actual_peer
        };
        *protocol.remote.lock().unwrap() = replacement;
        let error = data
            .connect_ordinary(expected_peer, format!("tcp://{TARGET}").parse().unwrap())
            .await
            .expect_err("a wrong endpoint was admitted");
        let error = format!("{error:#}");
        assert!(
            error.contains(if key == 11 {
                "peer_id mismatch"
            } else {
                "pinned remote static pubkey mismatch"
            }),
            "wrong rejection stage: {error}"
        );
        assert_eq!(
            host.acquired.load(Ordering::SeqCst),
            1,
            "the negative must reach marked peer authentication"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while host.released.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed endpoint authentication retained a route lease");
        assert_eq!(host.released.load(Ordering::SeqCst), 1);
        assert!(!data.peer_manager.has_directly_connected_conn(expected_peer));
        assert!(!data.peer_manager.has_directly_connected_conn(actual_peer));
    }
}

#[tokio::test]
async fn gateway_unsupported_host_and_cancelled_dial_leave_no_route_lease() {
    let (data, host, protocol) =
        connector(Ordinary::Error, false, false, true, false, false, false).await;
    host.unsupported.store(true, Ordering::SeqCst);
    assert!(
        data.connect_ordinary(
            protocol.expected_peer,
            format!("tcp://{TARGET}").parse().unwrap()
        )
        .await
        .is_err()
    );
    assert_eq!(host.acquired.load(Ordering::SeqCst), 1);
    assert_eq!(
        host.calls.lock().unwrap().len(),
        1,
        "unsupported must not create a marked socket"
    );
    assert_eq!(host.released.load(Ordering::SeqCst), 0);
    let (data, host, protocol) =
        connector(Ordinary::Error, false, false, true, false, false, false).await;
    host.marked_pending.store(true, Ordering::SeqCst);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            data.connect_ordinary(
                protocol.expected_peer,
                format!("tcp://{TARGET}").parse().unwrap()
            )
        )
        .await
        .is_err()
    );
    assert_eq!(host.acquired.load(Ordering::SeqCst), 1);
    assert_eq!(
        host.released.load(Ordering::SeqCst),
        1,
        "cancelled marked dial must release the route without a detached task"
    );
}
