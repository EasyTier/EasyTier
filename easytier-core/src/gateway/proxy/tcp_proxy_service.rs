use std::future::Future;
use std::sync::{Arc, Weak, atomic::Ordering};
use std::time::Duration;

use atomic_shim::AtomicU64;
use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;

use crate::{
    foundation::time::timeout,
    packet::ZCPacket,
    peers::{
        NicPacketFilter, PeerPacketFilter, PeerPacketFilterResult,
        peer_manager::{PeerManagerCore, PipelineRegistrationGuard},
    },
    socket::{
        SocketContext,
        tcp::{TcpBindOptions, TcpListenOptions, VirtualTcpListener, VirtualTcpListenerFactory},
    },
};

use super::cidr_table::ProxyCidrTable;
use super::tcp_proxy_engine::{
    TcpNatEntry, TcpNatEntryState, TcpProxyEngine, TcpProxyMode, TcpProxyNicContext,
    TcpProxyPacketAction, TcpProxyPeerContext,
};
use super::traits::{
    ProxyRuntimeError, TcpProxyConnectContext, TcpProxyDestinationConnector, TcpProxyRuntime,
    TcpProxyStream,
};
#[cfg(feature = "proxy-smoltcp-stack")]
use crate::{
    gateway::smoltcp::{SmolTcpStack, output_dst_ip},
    packet::ZCPacketType,
};

fn spawn_tcp_proxy_task(
    lifecycle: &AtomicU64,
    expected_generation: u64,
    tasks: &Mutex<JoinSet<()>>,
    task: impl Future<Output = ()> + Send + 'static,
) -> bool {
    let mut tasks = tasks.lock();
    if lifecycle.load(Ordering::Acquire) != expected_generation {
        return false;
    }
    tasks.spawn(task);
    true
}

pub struct TcpProxyService<
    R: TcpProxyRuntime + 'static,
    F: VirtualTcpListenerFactory,
    C: TcpProxyDestinationConnector,
> {
    peer_manager: Arc<PeerManagerCore>,
    runtime: Arc<R>,
    listener_factory: Arc<F>,
    socket_context: SocketContext,
    connector: Arc<C>,
    engine: Arc<TcpProxyEngine>,
    mode: TcpProxyMode,
    peer_pipeline_guard: Mutex<Option<PipelineRegistrationGuard>>,
    nic_pipeline_guard: Mutex<Option<PipelineRegistrationGuard>>,
    kernel_listener: Mutex<Option<Arc<F::Listener>>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    smoltcp_stack: Mutex<Option<Arc<SmolTcpStack>>>,
    tasks: Mutex<JoinSet<()>>,
    lifecycle: AtomicU64,
}

impl<R: TcpProxyRuntime + 'static, F: VirtualTcpListenerFactory, C: TcpProxyDestinationConnector>
    TcpProxyService<R, F, C>
{
    pub fn new_with_socket_context(
        peer_manager: Arc<PeerManagerCore>,
        runtime: Arc<R>,
        listener_factory: Arc<F>,
        connector: Arc<C>,
        cidr_table: Arc<ProxyCidrTable>,
        socket_context: SocketContext,
    ) -> Arc<Self> {
        let mode = connector.proxy_mode();
        Arc::new(Self {
            peer_manager,
            runtime,
            listener_factory,
            socket_context,
            connector,
            engine: Arc::new(TcpProxyEngine::new(cidr_table)),
            mode,
            peer_pipeline_guard: Mutex::new(None),
            nic_pipeline_guard: Mutex::new(None),
            kernel_listener: Mutex::new(None),
            #[cfg(feature = "proxy-smoltcp-stack")]
            smoltcp_stack: Mutex::new(None),
            tasks: Mutex::new(JoinSet::new()),
            lifecycle: AtomicU64::new(0),
        })
    }

    pub fn engine(&self) -> Arc<TcpProxyEngine> {
        self.engine.clone()
    }

    pub fn is_started(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) & 1 != 0
    }

    pub async fn start(self: &Arc<Self>, register_pipeline: bool) -> Result<(), ProxyRuntimeError> {
        let generation = loop {
            let stopped = self.lifecycle.load(Ordering::Acquire);
            if stopped & 1 != 0 {
                return Ok(());
            }
            let active = stopped.wrapping_add(1);
            if self
                .lifecycle
                .compare_exchange(stopped, active, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break active;
            }
        };

        self.engine.clear();

        let snapshot = self.runtime.proxy_runtime_snapshot();
        let start_result = if snapshot.smoltcp_enabled {
            #[cfg(feature = "proxy-smoltcp-stack")]
            {
                self.start_smoltcp(generation).await
            }

            #[cfg(not(feature = "proxy-smoltcp-stack"))]
            {
                Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                    "smoltcp proxy stack feature is disabled"
                )))
            }
        } else {
            self.start_kernel_listener(generation).await
        };

        if let Err(err) = start_result {
            let _ = self.lifecycle.compare_exchange(
                generation,
                generation.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return Err(err);
        }

        if register_pipeline {
            self.register_pipeline().await;
        }
        self.spawn_syn_cleanup(generation);

        Ok(())
    }

    pub fn stop(&self) {
        self.stop_resources();
        self.tasks.lock().abort_all();
        self.engine.clear();
    }

    pub(crate) async fn stop_and_wait(&self) {
        self.stop_resources();
        let mut tasks = std::mem::take(&mut *self.tasks.lock());
        tasks.shutdown().await;
        self.engine.clear();
    }

    fn stop_resources(&self) {
        loop {
            let generation = self.lifecycle.load(Ordering::Acquire);
            if generation & 1 == 0
                || self
                    .lifecycle
                    .compare_exchange(
                        generation,
                        generation.wrapping_add(1),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                break;
            }
        }
        if let Some(guard) = self.peer_pipeline_guard.lock().take() {
            guard.close();
        }
        if let Some(guard) = self.nic_pipeline_guard.lock().take() {
            guard.close();
        }
        if let Some(listener) = self.kernel_listener.lock().take() {
            drop(listener);
        }
        #[cfg(feature = "proxy-smoltcp-stack")]
        if let Some(stack) = self.smoltcp_stack.lock().take() {
            drop(stack);
        }
    }

    async fn register_pipeline(self: &Arc<Self>) {
        self.register_peer_pipeline().await;
        self.register_nic_pipeline().await;
    }

    pub async fn register_peer_pipeline(self: &Arc<Self>) {
        if self.peer_pipeline_guard.lock().is_some() {
            return;
        }
        let peer_guard = self
            .peer_manager
            .add_managed_packet_process_pipeline(Box::new(TcpProxyServiceFilter {
                service: Arc::downgrade(self),
            }))
            .await;
        self.peer_pipeline_guard.lock().replace(peer_guard);
    }

    pub async fn register_nic_pipeline(self: &Arc<Self>) {
        if self.nic_pipeline_guard.lock().is_some() {
            return;
        }
        let nic_guard = self
            .peer_manager
            .add_managed_nic_packet_process_pipeline(Box::new(TcpProxyServiceFilter {
                service: Arc::downgrade(self),
            }))
            .await;
        self.nic_pipeline_guard.lock().replace(nic_guard);
    }

    fn spawn_syn_cleanup(self: &Arc<Self>, generation: u64) {
        let service = Arc::downgrade(self);
        let _ = spawn_tcp_proxy_task(&self.lifecycle, generation, &self.tasks, async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(10)).await;
                let Some(service) = service.upgrade() else {
                    break;
                };
                service.engine.cleanup_expired_syn(Duration::from_secs(30));
                service.drain_completed_tasks();
            }
        });
    }

    fn drain_completed_tasks(&self) {
        let mut tasks = self.tasks.lock();
        while let Some(result) = tasks.try_join_next() {
            if let Err(err) = result {
                tracing::warn!(?err, "tcp proxy task finished with error");
            }
        }
    }

    async fn start_kernel_listener(
        self: &Arc<Self>,
        generation: u64,
    ) -> Result<(), ProxyRuntimeError> {
        let listen_addr = std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0);
        let listener = self
            .listener_factory
            .bind_tcp(
                TcpListenOptions::proxy_nat(listen_addr).with_bind(
                    TcpBindOptions::default()
                        .with_need_protect(false)
                        .with_context(
                            self.socket_context
                                .clone()
                                .with_ip_version(crate::socket::IpVersion::V4),
                        )
                        .with_local_addr(Some(listen_addr)),
                ),
            )
            .await?;
        self.engine.set_local_port(listener.local_addr()?.port());
        self.kernel_listener.lock().replace(listener.clone());

        let service = Arc::downgrade(self);
        let _ = spawn_tcp_proxy_task(&self.lifecycle, generation, &self.tasks, async move {
            loop {
                let accept_ret = listener.accept().await;
                let Ok((src_stream, socket_addr)) = accept_ret else {
                    tracing::error!(
                        error = ?accept_ret.err(),
                        "nat tcp listener accept failed"
                    );
                    continue;
                };
                let Some(service) = service.upgrade() else {
                    break;
                };
                service
                    .handle_accept(generation, socket_addr, Box::new(src_stream))
                    .await;
            }
        });

        Ok(())
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    async fn start_smoltcp(self: &Arc<Self>, generation: u64) -> Result<(), ProxyRuntimeError> {
        let local_ip = self
            .runtime
            .proxy_runtime_snapshot()
            .local_inet
            .map(|inet| inet.address())
            .unwrap_or(std::net::Ipv4Addr::new(192, 88, 99, 254));
        let stack = SmolTcpStack::new(local_ip, self.mode.smoltcp_listener_port()).await?;
        self.engine.set_local_port(stack.local_port());

        let mut output_rx = stack.take_output_rx().await?;
        let peer_manager = self.peer_manager.clone();
        let _ = spawn_tcp_proxy_task(&self.lifecycle, generation, &self.tasks, async move {
            while let Some(data) = output_rx.recv().await {
                let packet = ZCPacket::new_from_buf(data, ZCPacketType::NIC);
                tracing::trace!(
                    payload_len = packet.payload_len(),
                    "receive from smoltcp stack and send to peer manager"
                );
                let dst = match output_dst_ip(packet.payload()) {
                    Ok(dst) => dst,
                    Err(err) => {
                        tracing::error!(
                            ?err,
                            payload_len = packet.payload_len(),
                            "invalid smoltcp output packet"
                        );
                        continue;
                    }
                };
                if let Err(err) = peer_manager.send_msg_by_ip(packet, dst, false).await {
                    tracing::error!(?err, "send to peer failed in smoltcp sender");
                }
            }
            tracing::error!("smoltcp stack stream exited");
        });

        let service = Arc::downgrade(self);
        let accept_stack = stack.clone();
        let _ = spawn_tcp_proxy_task(&self.lifecycle, generation, &self.tasks, async move {
            loop {
                let accept_ret = accept_stack.accept().await;
                let Ok((socket_addr, src_stream)) = accept_ret else {
                    tracing::error!(error = ?accept_ret.err(), "smoltcp accept failed");
                    continue;
                };
                let Some(service) = service.upgrade() else {
                    break;
                };
                service
                    .handle_accept(generation, socket_addr, src_stream)
                    .await;
            }
        });

        self.smoltcp_stack.lock().replace(stack);
        Ok(())
    }

    async fn handle_accept(
        self: Arc<Self>,
        generation: u64,
        socket_addr: std::net::SocketAddr,
        src_stream: Box<dyn TcpProxyStream>,
    ) {
        let snapshot = self.runtime.proxy_runtime_snapshot();
        let Some(entry) = self
            .engine
            .accept_connection(socket_addr, snapshot.local_inet)
        else {
            tracing::error!(
                ?socket_addr,
                "tcp connection from unknown source, ignore it"
            );
            return;
        };
        tracing::info!(
            ?socket_addr,
            "tcp connection accepted for proxy, nat dst: {:?}",
            entry.real_dst()
        );

        if !spawn_tcp_proxy_task(
            &self.lifecycle,
            generation,
            &self.tasks,
            Self::connect_to_nat_dst(self.clone(), src_stream, entry.clone()),
        ) {
            entry.set_state(TcpNatEntryState::Closed);
            self.engine.remove_entry(entry.id());
        }
    }

    async fn connect_to_nat_dst(
        service: Arc<Self>,
        mut src_stream: Box<dyn TcpProxyStream>,
        entry: Arc<TcpNatEntry>,
    ) {
        if service.runtime.should_deny_tcp_proxy(entry.real_dst()) {
            tracing::error!(
                ?entry,
                "nat dst port {} is in running listeners, ignore it",
                entry.real_dst().port()
            );
            Self::close_client_after_connect_failure(&service, src_stream, entry).await;
            return;
        }

        let ctx = TcpProxyConnectContext {
            src: entry.src(),
            real_dst: entry.real_dst(),
            mapped_dst: entry.mapped_dst(),
        };
        let socket_dst = if service.runtime.is_ip_local_virtual_ip(&ctx.real_dst.ip()) {
            std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), ctx.real_dst.port())
        } else {
            ctx.real_dst
        };
        service.runtime.record_tcp_proxy_connect(ctx, socket_dst);

        let Ok(dst_stream) = service.connector.connect(ctx.src, socket_dst).await else {
            tracing::error!("connect to dst failed: {:?}", entry);
            Self::close_client_after_connect_failure(&service, src_stream, entry).await;
            return;
        };
        let mut dst_stream: Box<dyn TcpProxyStream> = Box::new(dst_stream);

        tracing::info!(?entry, "tcp connection to dst established");
        if entry.state() == TcpNatEntryState::ConnectingDst {
            entry.set_state(TcpNatEntryState::Connected);
        }

        let ret = copy_bidirectional(src_stream.as_mut(), dst_stream.as_mut()).await;
        tracing::info!(nat_entry = ?entry, ret = ?ret, "nat tcp connection closed");

        Self::shutdown_src_stream(&entry, &mut src_stream).await;

        entry.set_state(TcpNatEntryState::ClosingDst);
        let ret = timeout(Duration::from_secs(10), dst_stream.shutdown()).await;
        tracing::info!(nat_entry = ?entry, ret = ?ret, "dst tcp stream shutdown");

        drop(src_stream);
        drop(dst_stream);

        entry.set_state(TcpNatEntryState::Closed);
        crate::foundation::time::sleep(Duration::from_secs(10)).await;
        service.engine.remove_entry(entry.id());
    }

    async fn shutdown_src_stream(entry: &TcpNatEntry, src_stream: &mut Box<dyn TcpProxyStream>) {
        entry.set_state(TcpNatEntryState::ClosingSrc);
        let ret = timeout(Duration::from_secs(10), src_stream.shutdown()).await;
        tracing::info!(nat_entry = ?entry, ret = ?ret, "src tcp stream shutdown");
    }

    /// Closes a client stream whose destination connection failed (or was
    /// denied) after the proxy had already accepted the client connection.
    /// The client has completed its handshake against the proxy, so the NAT
    /// mapping has to stay in place until the orderly shutdown is sent and the
    /// stream is dropped, then is removed after the same delay as the normal
    /// close path.
    async fn close_client_after_connect_failure(
        service: &Arc<Self>,
        mut src_stream: Box<dyn TcpProxyStream>,
        entry: Arc<TcpNatEntry>,
    ) {
        Self::shutdown_src_stream(&entry, &mut src_stream).await;
        drop(src_stream);

        entry.set_state(TcpNatEntryState::Closed);
        crate::foundation::time::sleep(Duration::from_secs(10)).await;
        service.engine.remove_entry(entry.id());
    }

    async fn handle_peer_packet(self: Arc<Self>, mut packet: ZCPacket) -> Option<ZCPacket> {
        let snapshot = self.runtime.proxy_runtime_snapshot();
        let action = self.engine.try_handle_peer_packet(
            self.mode,
            &mut packet,
            TcpProxyPeerContext {
                local_inet: snapshot.local_inet,
                virtual_ipv4: snapshot.virtual_ipv4,
                local_port: self.engine.local_port(),
                enable_exit_node: snapshot.enable_exit_node,
                no_tun: snapshot.no_tun,
                smoltcp_enabled: snapshot.smoltcp_enabled,
            },
        );
        match action {
            TcpProxyPacketAction::Handled { new_syn: _ } => {}
            TcpProxyPacketAction::Drop => return None,
            TcpProxyPacketAction::Pass => return Some(packet),
        }

        if snapshot.smoltcp_enabled {
            #[cfg(feature = "proxy-smoltcp-stack")]
            self.handle_smoltcp_packet(packet).await;

            #[cfg(not(feature = "proxy-smoltcp-stack"))]
            tracing::error!("smoltcp packet received but proxy-smoltcp-stack is disabled");
        } else if let Err(err) = self
            .peer_manager
            .get_nic_channel()
            .send(crate::host::packet::HostPacket::from_core_packet(packet))
            .await
        {
            tracing::error!(?err, "send to nic failed");
        }

        None
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    async fn handle_smoltcp_packet(&self, packet: ZCPacket) {
        let stack = self.smoltcp_stack.lock().clone();
        let Some(stack) = stack else {
            tracing::error!("smoltcp stack is not started");
            return;
        };
        if let Err(err) = stack.send_ingress(packet).await {
            tracing::error!(?err, "send to smoltcp stack failed");
        }
    }

    async fn handle_nic_packet(&self, packet: &mut ZCPacket) -> bool {
        let snapshot = self.runtime.proxy_runtime_snapshot();
        self.engine.try_process_packet_from_nic(
            packet,
            TcpProxyNicContext {
                local_inet: snapshot.local_inet,
                local_port: self.engine.local_port(),
                my_peer_id: self.peer_manager.my_peer_id(),
                smoltcp_enabled: snapshot.smoltcp_enabled,
            },
        )
    }
}

async fn copy_bidirectional(
    src: &mut dyn TcpProxyStream,
    dst: &mut dyn TcpProxyStream,
) -> Result<(), ProxyRuntimeError> {
    // Forward EOF to the opposite writer while continuing to relay its reply.
    // Returning on the first EOF would discard responses to half-closed requests.
    tokio::io::copy_bidirectional(src, dst).await?;
    Ok(())
}

impl<R: TcpProxyRuntime + 'static, F: VirtualTcpListenerFactory, C: TcpProxyDestinationConnector>
    Drop for TcpProxyService<R, F, C>
{
    fn drop(&mut self) {
        self.stop();
    }
}

struct TcpProxyServiceFilter<
    R: TcpProxyRuntime + 'static,
    F: VirtualTcpListenerFactory,
    C: TcpProxyDestinationConnector,
> {
    service: Weak<TcpProxyService<R, F, C>>,
}

#[async_trait::async_trait]
impl<R: TcpProxyRuntime + 'static, F: VirtualTcpListenerFactory, C: TcpProxyDestinationConnector>
    PeerPacketFilter for TcpProxyServiceFilter<R, F, C>
{
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let Some(service) = self.service.upgrade() else {
            return PeerPacketFilterResult::Pass(packet);
        };
        service.handle_peer_packet(packet).await.into()
    }
}

#[async_trait::async_trait]
impl<R: TcpProxyRuntime + 'static, F: VirtualTcpListenerFactory, C: TcpProxyDestinationConnector>
    NicPacketFilter for TcpProxyServiceFilter<R, F, C>
{
    async fn try_process_packet_from_nic(&self, mut packet: ZCPacket) -> Option<ZCPacket> {
        if let Some(service) = self.service.upgrade() {
            service.handle_nic_packet(&mut packet).await;
        }
        Some(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket};
    use std::{
        net::{IpAddr, SocketAddr, SocketAddrV4},
        pin::Pin,
        sync::atomic::{AtomicBool, AtomicUsize},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

    use crate::{
        config::peers::PeerRuntimeSnapshot,
        gateway::proxy::{
            cidr_table::{ProxyCidrRule, ProxyCidrSnapshot},
            traits::{ProxyRuntimeInfo, ProxyRuntimeSnapshot},
        },
        host::testkit::TestHost,
        packet::PacketType,
        peers::peer_manager::PortablePeerManagerConfig,
    };

    async fn response_after_half_close(source_closes_first: bool, request_size: usize) {
        // Small buffers force the relay to make progress in both directions;
        // the response is deliberately larger than either relay buffer.
        let (mut client, mut src) = tokio::io::duplex(64);
        let (mut dst, mut server) = tokio::io::duplex(64);
        let request = vec![0x35; request_size];
        let response = vec![0xa7; 64 * 1024];
        let relay = async {
            if source_closes_first {
                copy_bidirectional(&mut src, &mut dst).await
            } else {
                copy_bidirectional(&mut dst, &mut src).await
            }
            .unwrap();
        };
        let requester = async {
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, response);
        };
        let responder = async {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
            server.write_all(&response).await.unwrap();
            server.shutdown().await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(relay, requester, responder);
        })
        .await
        .expect("half-closed relay did not finish");
    }

    #[tokio::test]
    async fn source_half_close_preserves_response() {
        for request_size in [0, 32 * 1024] {
            response_after_half_close(true, request_size).await;
        }
    }

    #[tokio::test]
    async fn destination_half_close_preserves_response() {
        for request_size in [0, 32 * 1024] {
            response_after_half_close(false, request_size).await;
        }
    }

    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn pending_task(dropped: Arc<AtomicBool>) -> impl Future<Output = ()> + Send + 'static {
        let signal = DropSignal(dropped);
        async move {
            let _signal = signal;
            std::future::pending::<()>().await;
        }
    }

    #[tokio::test]
    async fn stop_fence_linearizes_task_registration() {
        let lifecycle = AtomicU64::new(1);
        let tasks = Mutex::new(JoinSet::new());
        let accepted_dropped = Arc::new(AtomicBool::new(false));

        assert!(spawn_tcp_proxy_task(
            &lifecycle,
            1,
            &tasks,
            pending_task(accepted_dropped.clone()),
        ));
        lifecycle.store(2, Ordering::Release);
        let mut stopping = std::mem::take(&mut *tasks.lock());
        stopping.shutdown().await;
        assert!(accepted_dropped.load(Ordering::Acquire));

        lifecycle.store(3, Ordering::Release);

        let rejected_dropped = Arc::new(AtomicBool::new(false));
        assert!(!spawn_tcp_proxy_task(
            &lifecycle,
            1,
            &tasks,
            pending_task(rejected_dropped.clone()),
        ));
        assert!(rejected_dropped.load(Ordering::Acquire));

        let current_dropped = Arc::new(AtomicBool::new(false));
        assert!(spawn_tcp_proxy_task(
            &lifecycle,
            3,
            &tasks,
            pending_task(current_dropped.clone()),
        ));
        let mut current = std::mem::take(&mut *tasks.lock());
        current.shutdown().await;
        assert!(current_dropped.load(Ordering::Acquire));
    }

    struct TestRuntime {
        deny: AtomicBool,
        connect_calls: AtomicUsize,
    }

    impl Default for TestRuntime {
        fn default() -> Self {
            Self {
                deny: AtomicBool::new(false),
                connect_calls: AtomicUsize::new(0),
            }
        }
    }

    impl ProxyRuntimeInfo for TestRuntime {
        fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
            ProxyRuntimeSnapshot {
                local_inet: Some("10.144.144.204/24".parse().unwrap()),
                virtual_ipv4: Some("10.144.144.204".parse().unwrap()),
                ..Default::default()
            }
        }

        fn is_ip_local_virtual_ip(&self, _ip: &IpAddr) -> bool {
            false
        }
    }

    impl TcpProxyRuntime for TestRuntime {
        fn should_deny_tcp_proxy(&self, _dst: SocketAddr) -> bool {
            self.deny.load(Ordering::Acquire)
        }

        fn record_tcp_proxy_connect(&self, _ctx: TcpProxyConnectContext, _socket_dst: SocketAddr) {
            self.connect_calls.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct GatedFailConnector {
        attempts: AtomicUsize,
        gate: tokio::sync::Semaphore,
    }

    impl GatedFailConnector {
        fn new() -> Self {
            Self {
                attempts: AtomicUsize::new(0),
                gate: tokio::sync::Semaphore::new(0),
            }
        }

        fn release(&self) {
            self.gate.add_permits(1);
        }
    }

    #[async_trait::async_trait]
    impl TcpProxyDestinationConnector for GatedFailConnector {
        type DstStream = tokio::io::DuplexStream;

        async fn connect(
            &self,
            _src: SocketAddr,
            _dst: SocketAddr,
        ) -> anyhow::Result<Self::DstStream> {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            self.gate
                .acquire()
                .await
                .expect("destination connect gate closed")
                .forget();
            anyhow::bail!("test destination connect failed")
        }

        fn proxy_mode(&self) -> TcpProxyMode {
            TcpProxyMode::Tcp
        }
    }

    type TestProxyService = TcpProxyService<TestRuntime, TestHost, GatedFailConnector>;

    fn test_service(
        runtime: Arc<TestRuntime>,
        connector: Arc<GatedFailConnector>,
    ) -> Arc<TestProxyService> {
        let (packet_tx, _packet_rx) = crate::host::packet::host_packet_channel();
        let peer_manager = Arc::new(
            PeerManagerCore::new_portable_for_test(
                PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime),
                packet_tx,
            )
            .unwrap(),
        );
        TcpProxyService::new_with_socket_context(
            peer_manager,
            runtime,
            Arc::new(TestHost::default()),
            connector,
            Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
                rules: vec![ProxyCidrRule {
                    cidr: "127.0.0.0/24".parse().unwrap(),
                    mapped_cidr: Some("10.10.10.0/24".parse().unwrap()),
                }],
            })),
            SocketContext::default(),
        )
    }

    fn syn_packet(src: SocketAddrV4, dst: SocketAddrV4) -> ZCPacket {
        let mut raw = vec![0; smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::TCP_HEADER_LEN];
        {
            let mut ipv4 = Ipv4Packet::new_unchecked(&mut raw);
            ipv4.set_version(4);
            ipv4.set_header_len(smoltcp::wire::IPV4_HEADER_LEN as u8);
            ipv4.set_total_len(
                (smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::TCP_HEADER_LEN) as u16,
            );
            ipv4.set_hop_limit(64);
            ipv4.set_next_header(IpProtocol::Tcp);
            ipv4.set_src_addr(*src.ip());
            ipv4.set_dst_addr(*dst.ip());
            ipv4.fill_checksum();
        }
        {
            let mut tcp = TcpPacket::new_unchecked(&mut raw[smoltcp::wire::IPV4_HEADER_LEN..]);
            tcp.set_src_port(src.port());
            tcp.set_dst_port(dst.port());
            tcp.set_header_len(smoltcp::wire::TCP_HEADER_LEN as u8);
            tcp.set_syn(true);
            tcp.fill_checksum(&IpAddress::Ipv4(*src.ip()), &IpAddress::Ipv4(*dst.ip()));
        }

        let mut packet = ZCPacket::new_with_payload(&raw);
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet
    }

    fn packet_src(packet: &ZCPacket) -> SocketAddrV4 {
        let ipv4 = Ipv4Packet::new_checked(packet.payload()).unwrap();
        let tcp = TcpPacket::new_checked(ipv4.payload()).unwrap();
        SocketAddrV4::new(ipv4.src_addr(), tcp.src_port())
    }

    fn accepted_entry(service: &TestProxyService) -> Arc<TcpNatEntry> {
        let mut packet = syn_packet(
            "10.144.144.206:50000".parse().unwrap(),
            "10.10.10.42:80".parse().unwrap(),
        );
        let local_inet = "10.144.144.204/24".parse().unwrap();
        let ctx = TcpProxyPeerContext {
            local_inet: Some(local_inet),
            virtual_ipv4: Some("10.144.144.204".parse().unwrap()),
            local_port: 8899,
            enable_exit_node: false,
            no_tun: false,
            smoltcp_enabled: false,
        };
        assert!(matches!(
            service
                .engine
                .try_handle_peer_packet(TcpProxyMode::Tcp, &mut packet, ctx),
            TcpProxyPacketAction::Handled { new_syn: true }
        ));
        let translated_src = SocketAddr::V4(packet_src(&packet));
        let entry = service
            .engine
            .accept_connection(translated_src, Some(local_inet))
            .unwrap();
        assert_eq!(entry.state(), TcpNatEntryState::ConnectingDst);
        entry
    }

    async fn wait_until(mut condition: impl FnMut() -> bool) {
        for _ in 0..100_000 {
            if condition() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("condition was not reached");
    }

    struct TrackedClientStream {
        inner: tokio::io::DuplexStream,
        entry: Arc<TcpNatEntry>,
        shutdown_calls: Arc<AtomicUsize>,
        state_at_shutdown: Arc<std::sync::Mutex<Option<TcpNatEntryState>>>,
    }

    impl AsyncRead for TrackedClientStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TrackedClientStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, std::io::Error>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            self.shutdown_calls.fetch_add(1, Ordering::AcqRel);
            *self.state_at_shutdown.lock().unwrap() = Some(self.entry.state());
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connect_failure_gives_client_eof_and_keeps_mapping_until_delayed_removal() {
        let runtime = Arc::new(TestRuntime::default());
        let connector = Arc::new(GatedFailConnector::new());
        let service = test_service(runtime, connector.clone());
        let entry = accepted_entry(&service);
        let (mut client, src) = tokio::io::duplex(64);
        let shutdown_calls = Arc::new(AtomicUsize::new(0));
        let state_at_shutdown = Arc::new(std::sync::Mutex::new(None));
        let src = TrackedClientStream {
            inner: src,
            entry: entry.clone(),
            shutdown_calls: shutdown_calls.clone(),
            state_at_shutdown: state_at_shutdown.clone(),
        };

        let task = tokio::spawn(TestProxyService::connect_to_nat_dst(
            service.clone(),
            Box::new(src),
            entry.clone(),
        ));

        wait_until(|| connector.attempts.load(Ordering::Acquire) == 1).await;

        // The proxy's userspace TCP stack has already accepted the client
        // handshake, so this first write is accepted while the destination
        // connect is still pending.
        client.write_all(b"request").await.unwrap();
        assert_eq!(entry.state(), TcpNatEntryState::ConnectingDst);

        connector.release();
        wait_until(|| shutdown_calls.load(Ordering::Acquire) >= 1).await;
        assert_eq!(
            *state_at_shutdown.lock().unwrap(),
            Some(TcpNatEntryState::ClosingSrc)
        );
        assert!(
            service
                .engine
                .is_tcp_proxy_flow(entry.src(), entry.mapped_dst())
        );

        // The orderly shutdown reaches the client promptly, without keepalive.
        let mut read_buf = [0u8; 16];
        let read = timeout(Duration::from_secs(1), client.read(&mut read_buf))
            .await
            .expect("client must observe EOF promptly");
        assert_eq!(read.unwrap(), 0);

        wait_until(|| entry.state() == TcpNatEntryState::Closed).await;
        assert!(
            service
                .engine
                .is_tcp_proxy_flow(entry.src(), entry.mapped_dst())
        );
        assert!(
            service
                .engine
                .list_entries()
                .iter()
                .any(|snapshot| snapshot.state == TcpNatEntryState::Closed)
        );
        assert!(!task.is_finished());

        // Removal is delayed like the normal close path: still present at 9s.
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert!(
            service
                .engine
                .is_tcp_proxy_flow(entry.src(), entry.mapped_dst())
        );

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !service
                .engine
                .is_tcp_proxy_flow(entry.src(), entry.mapped_dst())
        );
        assert!(service.engine.list_entries().is_empty());
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn denied_destination_also_closes_client_before_delayed_removal() {
        let runtime = Arc::new(TestRuntime {
            deny: AtomicBool::new(true),
            ..Default::default()
        });
        let connector = Arc::new(GatedFailConnector::new());
        let service = test_service(runtime, connector.clone());
        let entry = accepted_entry(&service);
        let (mut client, src) = tokio::io::duplex(64);
        let shutdown_calls = Arc::new(AtomicUsize::new(0));
        let state_at_shutdown = Arc::new(std::sync::Mutex::new(None));
        let src = TrackedClientStream {
            inner: src,
            entry: entry.clone(),
            shutdown_calls: shutdown_calls.clone(),
            state_at_shutdown: state_at_shutdown.clone(),
        };

        let task = tokio::spawn(TestProxyService::connect_to_nat_dst(
            service.clone(),
            Box::new(src),
            entry.clone(),
        ));

        wait_until(|| shutdown_calls.load(Ordering::Acquire) >= 1).await;
        assert_eq!(connector.attempts.load(Ordering::Acquire), 0);
        assert_eq!(
            *state_at_shutdown.lock().unwrap(),
            Some(TcpNatEntryState::ClosingSrc)
        );
        assert!(
            service
                .engine
                .is_tcp_proxy_flow(entry.src(), entry.mapped_dst())
        );

        let mut read_buf = [0u8; 16];
        let read = timeout(Duration::from_secs(1), client.read(&mut read_buf))
            .await
            .expect("client must observe EOF promptly");
        assert_eq!(read.unwrap(), 0);

        wait_until(|| entry.state() == TcpNatEntryState::Closed).await;
        assert!(
            service
                .engine
                .is_tcp_proxy_flow(entry.src(), entry.mapped_dst())
        );

        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(service.engine.list_entries().is_empty());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn kernel_socket_client_sees_prompt_close_after_connect_failure() {
        let runtime = Arc::new(TestRuntime::default());
        let connector = Arc::new(GatedFailConnector::new());
        let service = test_service(runtime, connector.clone());
        let entry = accepted_entry(&service);

        // A host TCP connection whose handshake has already completed stands
        // in for the kernel-backed proxy listener.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let mut client = client.unwrap();
        let (src, _) = accepted.unwrap();

        let task = tokio::spawn(TestProxyService::connect_to_nat_dst(
            service.clone(),
            Box::new(src),
            entry.clone(),
        ));
        wait_until(|| connector.attempts.load(Ordering::Acquire) == 1).await;
        client.write_all(b"request").await.unwrap();
        connector.release();

        let mut read_buf = [0u8; 16];
        let read = timeout(Duration::from_secs(2), client.read(&mut read_buf))
            .await
            .expect("kernel socket client must observe EOF/reset promptly");
        match read {
            Ok(0) => {}
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("expected EOF or reset, got {other:?}"),
        }

        task.abort();
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    #[tokio::test]
    async fn smoltcp_client_receives_fin_after_connect_failure() {
        use crate::gateway::smoltcp::{
            Net, NetConfig,
            test_utils::{TcpPackets, recv_tcp_for_port},
        };
        use smoltcp::{
            iface::Config,
            phy::{DeviceCapabilities, Medium},
            wire::{HardwareAddress, Ipv4Address, TcpControl},
        };

        let runtime = Arc::new(TestRuntime::default());
        let connector = Arc::new(GatedFailConnector::new());
        let service = test_service(runtime, connector.clone());
        let entry = accepted_entry(&service);

        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = 1280;
        capabilities.medium = Medium::Ip;
        let (device, ingress, mut egress) =
            crate::gateway::smoltcp::channel_device::ChannelDevice::new(capabilities);
        let net = Net::new(
            device,
            NetConfig::new(
                Config::new(HardwareAddress::Ip),
                "10.126.126.1/24".parse().unwrap(),
                Vec::new(),
                None,
            ),
        );
        let mut listener = net
            .tcp_bind("10.126.126.1:34569".parse().unwrap())
            .await
            .unwrap();
        let packets = TcpPackets::new("10.126.126.1".parse().unwrap(), 34569);
        let client_ip = Ipv4Address::new(10, 126, 126, 2);
        let client_port = 40000;
        let client_seq = 1000;

        ingress
            .send(Ok(packets.syn(client_ip, client_port, client_seq)))
            .await
            .unwrap();
        let syn_ack = recv_tcp_for_port(&mut egress, client_port).await;
        assert_eq!(syn_ack.control, TcpControl::Syn);
        ingress
            .send(Ok(packets.ack(
                client_ip,
                client_port,
                smoltcp::wire::TcpSeqNumber(client_seq + 1),
                syn_ack.sequence + 1,
            )))
            .await
            .unwrap();
        let (src, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();

        let task = tokio::spawn(TestProxyService::connect_to_nat_dst(
            service.clone(),
            Box::new(src),
            entry.clone(),
        ));
        wait_until(|| connector.attempts.load(Ordering::Acquire) == 1).await;

        // Send the client's first write and wait until smoltcp acknowledged it
        // while the destination connect is still pending.
        let data_seq = client_seq + 1;
        let payload = b"request";
        ingress
            .send(Ok(packets.data(
                client_ip,
                client_port,
                data_seq,
                syn_ack.sequence.0 + 1,
                payload,
            )))
            .await
            .unwrap();
        let ack = recv_tcp_for_port(&mut egress, client_port).await;
        assert_eq!(ack.control, TcpControl::None);
        assert_eq!(
            ack.ack_number,
            Some(smoltcp::wire::TcpSeqNumber(data_seq + payload.len() as i32))
        );
        assert_eq!(connector.attempts.load(Ordering::Acquire), 1);
        assert_eq!(entry.state(), TcpNatEntryState::ConnectingDst);

        connector.release();
        let fin = recv_tcp_for_port(&mut egress, client_port).await;
        assert_eq!(fin.control, TcpControl::Fin);
        assert_eq!(entry.state(), TcpNatEntryState::ClosingSrc);

        task.abort();
    }
}
