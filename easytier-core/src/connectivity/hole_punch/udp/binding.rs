//! Core-owned UDP hole-punch socket/session runtime.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Weak},
};

use anyhow::Context as _;
use async_trait::async_trait;

use crate::{
    connectivity::{
        direct::DirectConnectorHost,
        hole_punch::port_mapping::{UdpPortMappingPlatform, start_udp_port_mapping},
        hole_punch::{HolePunchRpcRegistry, HolePunchTunnelSink},
        protocol::ClientProtocolUpgrader,
        stun::{StunInfoProvider, StunSocketMapper},
    },
    proto::peer_rpc::UdpHolePunchRpcServer,
    socket::{
        IpVersion, ListenerConnectionCounter, SocketContext,
        tcp::VirtualTcpSocketFactory,
        udp::{
            UdpBindOptions, UdpSessionLayer, UdpSessionSocket, UdpSessionStunResponder,
            VirtualUdpSocket, VirtualUdpSocketFactory,
        },
    },
};

use super::{
    ProtocolUdpHolePunchTransportSink, UdpHolePunchConnector, UdpHolePunchPeerSource,
    UdpHolePunchRuntime, UdpPunchAcceptor, UdpPunchListener, UdpPunchSocket, UdpResolvedPublicAddr,
    UdpSymPunchLock,
    rpc::{PeerRpcUdpHolePunchSignaling, UdpHolePunchRpcEndpoint, UdpHolePunchRpcSource},
};

async fn resolve_public_addr_with_policy<S>(
    stun: &dyn StunSocketMapper<S>,
    platform: Option<Arc<dyn UdpPortMappingPlatform>>,
    events: Arc<dyn crate::events::CoreEventSink>,
    socket: Arc<S>,
    local_listener: &url::Url,
    disable_upnp: bool,
) -> anyhow::Result<UdpResolvedPublicAddr>
where
    S: VirtualUdpSocket + 'static,
{
    let port_mapping_lease = if disable_upnp {
        None
    } else if let Some(platform) = platform {
        match start_udp_port_mapping(platform, events, local_listener).await {
            Ok(lease) => lease,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    %local_listener,
                    "failed to establish udp port mapping, fallback to stun-only public addr resolution"
                );
                None
            }
        }
    } else {
        None
    };

    let mapped_addr = stun
        .get_udp_port_mapping_with_socket(socket)
        .await
        .with_context(|| format!("resolve udp public addr for {local_listener}"))?;
    if let Some(lease) = &port_mapping_lease {
        lease.public_addr_resolved(mapped_addr);
    } else {
        tracing::debug!(
            %local_listener,
            stun_mapped_addr = %mapped_addr,
            "udp public addr resolved without port mapping"
        );
    }

    Ok(UdpResolvedPublicAddr {
        mapped_addr,
        port_mapping_lease,
    })
}

fn managed_local_addr_error(
    local_addr: SocketAddr,
    is_local_virtual_ipv4: bool,
    is_easytier_managed_ipv6: bool,
) -> Option<&'static str> {
    match local_addr.ip() {
        IpAddr::V4(_) if is_local_virtual_ipv4 => Some("local address is virtual ipv4"),
        IpAddr::V6(_) if is_easytier_managed_ipv6 => Some("local address is easytier-managed ipv6"),
        _ => None,
    }
}

type HostUdpSocket<H> = <H as VirtualUdpSocketFactory>::Socket;
type HostTcpSocket<H> = <H as VirtualTcpSocketFactory>::Socket;
type CoreUdpSessionLayer<H> = UdpSessionLayer<HostUdpSocket<H>, H>;
type CoreUdpHolePunchTransportSink<H, P> = ProtocolUdpHolePunchTransportSink<HostTcpSocket<H>, P>;
type CoreUdpHolePunchConnector<H, P> = UdpHolePunchConnector<
    P,
    PeerRpcUdpHolePunchSignaling<P>,
    CoreUdpHolePunchTransportSink<H, P>,
    CoreUdpHolePunchRuntime<H, P>,
>;
type CoreUdpHolePunchEndpoint<H, P> =
    UdpHolePunchRpcEndpoint<CoreUdpHolePunchRuntime<H, P>, CoreUdpHolePunchTransportSink<H, P>>;

pub(crate) struct CoreUdpHolePunchService<H, P>
where
    H: DirectConnectorHost,
    P: UdpHolePunchPeerSource
        + HolePunchTunnelSink
        + UdpHolePunchRpcSource
        + HolePunchRpcRegistry
        + 'static,
{
    server: Arc<CoreUdpHolePunchEndpoint<H, P>>,
    client: CoreUdpHolePunchConnector<H, P>,
    peer_source: Arc<P>,
}

impl<H, P> CoreUdpHolePunchService<H, P>
where
    H: DirectConnectorHost + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
    P: UdpHolePunchPeerSource
        + HolePunchTunnelSink
        + UdpHolePunchRpcSource
        + HolePunchRpcRegistry
        + 'static,
{
    pub(crate) fn new(
        peer_source: Arc<P>,
        host: Arc<H>,
        stun: Arc<dyn StunSocketMapper<HostUdpSocket<H>>>,
        platform: Option<Arc<dyn UdpPortMappingPlatform>>,
        events: Arc<dyn crate::events::CoreEventSink>,
        socket_context: SocketContext,
        protocol: Arc<dyn ClientProtocolUpgrader<HostTcpSocket<H>>>,
    ) -> Self {
        let stun_mapper = stun.clone();
        let stun_info: Arc<dyn StunInfoProvider> = stun;
        let transport_sink = Arc::new(ProtocolUdpHolePunchTransportSink::new(
            protocol,
            peer_source.clone(),
        ));
        let runtime = Arc::new(CoreUdpHolePunchRuntime::new(
            host,
            peer_source.clone(),
            stun_mapper,
            platform,
            events,
            socket_context,
        ));
        let sym_punch_lock = UdpSymPunchLock::default();
        let client = UdpHolePunchConnector::new(
            peer_source.clone(),
            Arc::new(PeerRpcUdpHolePunchSignaling::new(peer_source.clone())),
            transport_sink.clone(),
            runtime.clone(),
            stun_info.clone(),
            sym_punch_lock.clone(),
            Some(peer_source.p2p_demand_notify()),
        );

        Self {
            server: UdpHolePunchRpcEndpoint::new(
                stun_info,
                transport_sink,
                sym_punch_lock,
                runtime,
            ),
            client,
            peer_source,
        }
    }

    pub(crate) async fn start(&self) -> anyhow::Result<()> {
        if self
            .peer_source
            .p2p_policy_flags()
            .disable_udp_hole_punching
        {
            return Ok(());
        }

        self.server.start().await;
        self.peer_source
            .register_rpc_service(UdpHolePunchRpcServer::new(Arc::downgrade(&self.server)));
        self.client.run_as_client();
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        self.client.stop().await;
        self.server.begin_stop();
        self.peer_source
            .unregister_rpc_service(UdpHolePunchRpcServer::new(Arc::downgrade(&self.server)));
        self.server.stop().await;
    }
}

struct CoreUdpPunchAcceptor<H>
where
    H: VirtualUdpSocketFactory,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    layer: Arc<CoreUdpSessionLayer<H>>,
}

#[async_trait]
impl<H> UdpPunchAcceptor for CoreUdpPunchAcceptor<H>
where
    H: VirtualUdpSocketFactory + UdpSessionStunResponder<HostUdpSocket<H>> + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
{
    async fn accept(&mut self) -> anyhow::Result<UdpPunchSocket> {
        let session = self.layer.accept().await?;
        let remote_addr = session.peer_addr()?;
        Ok(UdpPunchSocket::new(
            session,
            remote_addr,
            self.layer.clone(),
        ))
    }
}

struct CoreUdpPunchConnCounter<H>
where
    H: VirtualUdpSocketFactory,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    layer: Weak<CoreUdpSessionLayer<H>>,
}

impl<H> std::fmt::Debug for CoreUdpPunchConnCounter<H>
where
    H: VirtualUdpSocketFactory,
    HostUdpSocket<H>: VirtualUdpSocket,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CoreUdpPunchConnCounter")
            .finish_non_exhaustive()
    }
}

impl<H> ListenerConnectionCounter for CoreUdpPunchConnCounter<H>
where
    H: VirtualUdpSocketFactory + UdpSessionStunResponder<HostUdpSocket<H>> + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
{
    fn get(&self) -> Option<u32> {
        Some(
            self.layer
                .upgrade()
                .map(|layer| layer.active_session_count() as u32)
                .unwrap_or(0),
        )
    }
}

pub struct CoreUdpHolePunchRuntime<H, P>
where
    H: DirectConnectorHost,
    P: UdpHolePunchPeerSource + 'static,
{
    host: Arc<H>,
    peer_source: Arc<P>,
    stun: Arc<dyn StunSocketMapper<HostUdpSocket<H>>>,
    platform: Option<Arc<dyn UdpPortMappingPlatform>>,
    events: Arc<dyn crate::events::CoreEventSink>,
    socket_context: SocketContext,
}

impl<H, P> CoreUdpHolePunchRuntime<H, P>
where
    H: DirectConnectorHost + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
    P: UdpHolePunchPeerSource + 'static,
{
    pub fn new(
        host: Arc<H>,
        peer_source: Arc<P>,
        stun: Arc<dyn StunSocketMapper<HostUdpSocket<H>>>,
        platform: Option<Arc<dyn UdpPortMappingPlatform>>,
        events: Arc<dyn crate::events::CoreEventSink>,
        socket_context: SocketContext,
    ) -> Self {
        Self {
            host,
            peer_source,
            stun,
            platform,
            events,
            socket_context,
        }
    }

    fn session_layer(&self, socket: Arc<HostUdpSocket<H>>) -> Arc<CoreUdpSessionLayer<H>> {
        Arc::new(UdpSessionLayer::new_with_stun_responder(
            socket,
            self.host.clone(),
        ))
    }

    async fn create_listener_with_mapping(
        &self,
        resolve_public_addr: bool,
        port: Option<u16>,
    ) -> anyhow::Result<UdpPunchListener<HostUdpSocket<H>>> {
        let bind = match port {
            Some(port) => UdpBindOptions::hole_punch_candidate().with_local_addr(Some(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)),
            )),
            None => UdpBindOptions::hole_punch_control(),
        }
        .with_context(self.socket_context.clone().with_ip_version(IpVersion::V4));
        let socket = self.host.bind_udp(bind).await?;
        let local_port = socket.local_addr()?.port();
        let resolved = if resolve_public_addr {
            self.resolve_public_addr(socket.clone()).await?
        } else {
            UdpResolvedPublicAddr {
                mapped_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local_port)),
                port_mapping_lease: None,
            }
        };

        let layer = self.session_layer(socket.clone());
        let hole_punch_observers = layer.hole_punch_observers();
        let conn_counter = Arc::new(CoreUdpPunchConnCounter {
            layer: Arc::downgrade(&layer),
        });
        let acceptor = Box::new(CoreUdpPunchAcceptor { layer });

        Ok(UdpPunchListener {
            socket,
            hole_punch_observers,
            mapped_addr: resolved.mapped_addr,
            conn_counter,
            acceptor,
            port_mapping_lease: resolved.port_mapping_lease,
        })
    }

    async fn resolve_public_addr(
        &self,
        socket: Arc<HostUdpSocket<H>>,
    ) -> anyhow::Result<UdpResolvedPublicAddr> {
        let local_port = socket.local_addr()?.port();
        let local_listener: url::Url = format!("udp://0.0.0.0:{local_port}").parse()?;
        resolve_public_addr_with_policy(
            self.stun.as_ref(),
            self.platform.clone(),
            self.events.clone(),
            socket,
            &local_listener,
            self.peer_source.p2p_policy_flags().disable_upnp,
        )
        .await
    }

    async fn validate_socket_route(
        &self,
        context: SocketContext,
        remote_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        let local_addr = self
            .host
            .local_addr_for_remote(remote_addr, context)
            .await?;
        let is_local_virtual_ipv4 = match local_addr.ip() {
            IpAddr::V4(ip) => self.peer_source.is_local_virtual_ip(&IpAddr::V4(ip)),
            IpAddr::V6(_) => false,
        };
        let is_easytier_managed_ipv6 = match local_addr.ip() {
            IpAddr::V4(_) => false,
            IpAddr::V6(ip) => self.peer_source.is_easytier_managed_ipv6(&ip).await,
        };
        if let Some(error) =
            managed_local_addr_error(local_addr, is_local_virtual_ipv4, is_easytier_managed_ipv6)
        {
            anyhow::bail!(error);
        }
        Ok(())
    }

    async fn connect_with_socket_inner(
        &self,
        socket: Arc<HostUdpSocket<H>>,
        remotes: &[SocketAddr],
        hole_punch_tid: Option<u32>,
    ) -> anyhow::Result<UdpPunchSocket> {
        let socket_context = socket.socket_context();
        let mut valid_remotes = Vec::with_capacity(remotes.len());
        let mut first_err = None;
        for &remote in remotes {
            match self
                .validate_socket_route(socket_context.clone(), remote)
                .await
            {
                Ok(()) => valid_remotes.push(remote),
                Err(err) if first_err.is_none() => first_err = Some(err),
                Err(_) => {}
            }
        }
        let Some(&primary) = valid_remotes.first() else {
            return Err(
                first_err.unwrap_or_else(|| anyhow::anyhow!("missing remote socket address"))
            );
        };
        let layer = self.session_layer(socket);
        let session = if valid_remotes.len() == 1 && hole_punch_tid.is_none() {
            layer.connect(primary).await?
        } else {
            layer
                .connect_for_hole_punch(&valid_remotes, hole_punch_tid)
                .await?
        };
        let peer_addr = session.peer_addr()?;
        if !valid_remotes.contains(&peer_addr) {
            self.validate_socket_route(socket_context, peer_addr)
                .await?;
            tracing::debug!(recv_addr = ?peer_addr, ?primary, "udp connect addr not match");
        }
        Ok(UdpPunchSocket::new(session, primary, layer))
    }
}

#[async_trait]
impl<H, P> UdpHolePunchRuntime for CoreUdpHolePunchRuntime<H, P>
where
    H: DirectConnectorHost + Send + Sync + 'static,
    HostUdpSocket<H>: VirtualUdpSocket + 'static,
    P: UdpHolePunchPeerSource + 'static,
{
    type Socket = HostUdpSocket<H>;

    fn socket_context(&self) -> SocketContext {
        self.socket_context.clone()
    }

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        self.host.bind_udp(options).await
    }

    async fn bind_direct_connect_udp(&self) -> anyhow::Result<Arc<Self::Socket>> {
        self.host
            .bind_udp(
                UdpBindOptions::hole_punch_candidate()
                    .with_context(self.socket_context.clone().with_ip_version(IpVersion::V4)),
            )
            .await
    }

    async fn resolve_udp_public_addr(
        &self,
        socket: Arc<Self::Socket>,
    ) -> anyhow::Result<UdpResolvedPublicAddr> {
        self.resolve_public_addr(socket).await
    }

    async fn create_listener(
        &self,
        _prefer_port_mapping: bool,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
        self.create_listener_with_mapping(true, None).await
    }

    async fn create_port_bound_listener(
        &self,
        port: u16,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
        self.create_listener_with_mapping(false, Some(port)).await
    }

    async fn connect_with_socket(
        &self,
        socket: Arc<Self::Socket>,
        remote: SocketAddr,
    ) -> anyhow::Result<UdpPunchSocket> {
        self.connect_with_socket_inner(socket, &[remote], None)
            .await
    }

    async fn connect_with_hole_punch_socket(
        &self,
        socket: Arc<Self::Socket>,
        remotes: &[SocketAddr],
        hole_punch_tid: Option<u32>,
    ) -> anyhow::Result<UdpPunchSocket> {
        self.connect_with_socket_inner(socket, remotes, hole_punch_tid)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::{Ipv6Addr, SocketAddrV6},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use crate::{connectivity::stun::StunInfoProvider, proto::common::StunInfo};

    use super::*;

    #[derive(Debug)]
    struct MockSocket {
        local_addr: SocketAddr,
    }

    #[async_trait]
    impl VirtualUdpSocket for MockSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
            Ok(data.len())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
    }

    struct MockStun {
        mapped_addr: SocketAddr,
        fail: bool,
        calls: AtomicUsize,
    }

    impl MockStun {
        fn succeeds_with(mapped_addr: SocketAddr) -> Self {
            Self {
                mapped_addr,
                fail: false,
                calls: AtomicUsize::new(0),
            }
        }

        fn failing() -> Self {
            Self {
                mapped_addr: "0.0.0.0:0".parse().unwrap(),
                fail: true,
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl StunInfoProvider for MockStun {
        fn get_stun_info(&self) -> StunInfo {
            StunInfo::default()
        }

        async fn get_udp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
            Ok(self.mapped_addr)
        }

        async fn get_tcp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
            Ok(self.mapped_addr)
        }

        fn update_stun_info(&self) {}
    }

    #[async_trait]
    impl StunSocketMapper<MockSocket> for MockStun {
        async fn get_udp_port_mapping_with_socket(
            &self,
            _socket: Arc<MockSocket>,
        ) -> anyhow::Result<SocketAddr> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                anyhow::bail!("mock STUN failure");
            }
            Ok(self.mapped_addr)
        }
    }

    #[derive(Debug, Default)]
    struct LeaseState {
        drops: AtomicUsize,
    }

    #[derive(Default)]
    struct MockEvents {
        established: Mutex<Vec<crate::events::CoreEvent>>,
    }

    impl crate::events::CoreEventSink for MockEvents {
        fn emit(&self, event: crate::events::CoreEvent) {
            self.established.lock().unwrap().push(event);
        }
    }

    #[derive(Debug)]
    struct MockMapping {
        state: Arc<LeaseState>,
        backend: crate::connectivity::hole_punch::port_mapping::UdpPortMappingBackend,
    }

    #[async_trait]
    impl crate::connectivity::hole_punch::port_mapping::ActiveUdpPortMapping for MockMapping {
        fn backend(&self) -> crate::connectivity::hole_punch::port_mapping::UdpPortMappingBackend {
            self.backend
        }

        fn local_addr(&self) -> SocketAddr {
            "192.168.1.5:30123".parse().unwrap()
        }

        fn gateway_external_port(&self) -> u16 {
            40123
        }

        async fn renew(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn remove(&self) -> anyhow::Result<()> {
            self.state.drops.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockPlatform {
        calls: AtomicUsize,
        fail: bool,
        lease_state: Arc<LeaseState>,
    }

    impl MockPlatform {
        fn failing() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: true,
                lease_state: Arc::default(),
            }
        }

        fn with_lease(lease_state: Arc<LeaseState>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: false,
                lease_state,
            }
        }
    }

    #[async_trait]
    impl UdpPortMappingPlatform for MockPlatform {
        async fn establish_udp_port_mapping(
            &self,
            backend: crate::connectivity::hole_punch::port_mapping::UdpPortMappingBackend,
            _local_listener: &url::Url,
        ) -> Result<
            Box<dyn crate::connectivity::hole_punch::port_mapping::ActiveUdpPortMapping>,
            crate::connectivity::hole_punch::port_mapping::UdpPortMappingAttemptError,
        > {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(
                    crate::connectivity::hole_punch::port_mapping::UdpPortMappingAttemptError::establishment(
                        anyhow::anyhow!("mock port-mapping failure"),
                    ),
                );
            }
            Ok(Box::new(MockMapping {
                state: self.lease_state.clone(),
                backend,
            }))
        }
    }

    fn socket() -> Arc<MockSocket> {
        Arc::new(MockSocket {
            local_addr: "0.0.0.0:30123".parse().unwrap(),
        })
    }

    fn listener_url() -> url::Url {
        "udp://0.0.0.0:30123".parse().unwrap()
    }

    #[tokio::test]
    async fn port_mapping_failure_falls_back_to_stun() {
        let mapped_addr = "198.51.100.8:40123".parse().unwrap();
        let stun = MockStun::succeeds_with(mapped_addr);
        let platform = Arc::new(MockPlatform::failing());

        let resolved = resolve_public_addr_with_policy(
            &stun,
            Some(platform.clone()),
            Arc::new(()),
            socket(),
            &listener_url(),
            false,
        )
        .await
        .unwrap();

        assert_eq!(resolved.mapped_addr, mapped_addr);
        assert!(resolved.port_mapping_lease.is_none());
        assert_eq!(platform.calls.load(Ordering::SeqCst), 2);
        assert_eq!(stun.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stun_failure_releases_mapping_without_notification() {
        let lease_state = Arc::new(LeaseState::default());
        let platform = Arc::new(MockPlatform::with_lease(lease_state.clone()));
        let events = Arc::new(MockEvents::default());

        let result = resolve_public_addr_with_policy(
            &MockStun::failing(),
            Some(platform),
            events.clone(),
            socket(),
            &listener_url(),
            false,
        )
        .await;

        assert!(result.is_err());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while lease_state.drops.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(lease_state.drops.load(Ordering::SeqCst), 1);
        assert!(events.established.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn disable_upnp_is_applied_per_resolution() {
        let mapped_addr = "198.51.100.9:40124".parse().unwrap();
        let stun = MockStun::succeeds_with(mapped_addr);
        let lease_state = Arc::new(LeaseState::default());
        let platform = Arc::new(MockPlatform::with_lease(lease_state));

        let disabled = resolve_public_addr_with_policy(
            &stun,
            Some(platform.clone()),
            Arc::new(()),
            socket(),
            &listener_url(),
            true,
        )
        .await
        .unwrap();
        assert!(disabled.port_mapping_lease.is_none());
        assert_eq!(platform.calls.load(Ordering::SeqCst), 0);

        let enabled = resolve_public_addr_with_policy(
            &stun,
            Some(platform.clone()),
            Arc::new(()),
            socket(),
            &listener_url(),
            false,
        )
        .await
        .unwrap();
        assert!(enabled.port_mapping_lease.is_some());
        assert_eq!(platform.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn successful_mapping_is_notified_and_held_with_result() {
        let mapped_addr = "198.51.100.10:40125".parse().unwrap();
        let lease_state = Arc::new(LeaseState::default());
        let platform = Arc::new(MockPlatform::with_lease(lease_state.clone()));
        let events = Arc::new(MockEvents::default());

        let resolved = resolve_public_addr_with_policy(
            &MockStun::succeeds_with(mapped_addr),
            Some(platform),
            events.clone(),
            socket(),
            &listener_url(),
            false,
        )
        .await
        .unwrap();

        {
            let established = events.established.lock().unwrap();
            assert!(matches!(
                established.as_slice(),
                [crate::events::CoreEvent::UdpPortMappingEstablished {
                    local_listener,
                    mapped_listener,
                    backend,
                }] if local_listener == &listener_url()
                    && mapped_listener.as_str() == "udp://198.51.100.10:40125"
                    && backend == "igd"
            ));
        }
        assert_eq!(lease_state.drops.load(Ordering::SeqCst), 0);
        drop(resolved);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while lease_state.drops.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(lease_state.drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn managed_local_addresses_are_rejected() {
        let virtual_ipv4 = "10.144.0.2:1234".parse().unwrap();
        assert_eq!(
            managed_local_addr_error(virtual_ipv4, true, false),
            Some("local address is virtual ipv4")
        );
        assert_eq!(managed_local_addr_error(virtual_ipv4, false, false), None);

        let managed_ipv6 = SocketAddr::V6(SocketAddrV6::new(
            "fd00::1".parse::<Ipv6Addr>().unwrap(),
            1234,
            0,
            0,
        ));
        assert_eq!(
            managed_local_addr_error(managed_ipv6, false, true),
            Some("local address is easytier-managed ipv6")
        );
        assert_eq!(managed_local_addr_error(managed_ipv6, false, false), None);
    }
}
