//! Host-listener adapter that translates SOCKS5 sessions into data-plane calls.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{sync::Mutex, task::JoinSet};

use crate::{
    config::runtime::CoreRuntimeConfigStore,
    foundation::task::reap_joinset_background,
    gateway::dataplane::{
        DataPlaneConsumerLease, DataPlaneError, DataPlaneErrorKind, DataPlaneRuntime,
        DataPlaneTcpConnectOptions, DataPlaneTcpStream,
    },
    host::dns::DnsResolver,
    socket::{
        SocketContext, retry,
        tcp::{
            TcpListenOptions, TcpSocketPurpose, VirtualTcpListener, VirtualTcpListenerFactory,
            VirtualTcpSocket, VirtualTcpSocketFactory,
        },
        udp::VirtualUdpSocketFactory,
    },
};

use super::{
    AsyncTcpConnector, Config, HostSocks5ServerRuntime, Result, Socks5Socket, SocksError,
    codec::ReplyError,
};

struct Socks5DataPlaneConnector<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    data_plane: Arc<DataPlaneRuntime<H>>,
    source_addr: SocketAddr,
}

#[async_trait::async_trait]
impl<H> AsyncTcpConnector for Socks5DataPlaneConnector<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    type S = DataPlaneTcpStream;

    async fn tcp_connect(&self, addr: SocketAddr, timeout_s: u64) -> Result<Self::S> {
        self.data_plane
            .connect_tcp(
                addr,
                DataPlaneTcpConnectOptions::gateway(
                    Duration::from_secs(timeout_s),
                    TcpSocketPurpose::Socks5,
                    self.source_addr,
                ),
            )
            .await
            .map_err(map_data_plane_error)
    }
}

fn map_data_plane_error(error: DataPlaneError) -> SocksError {
    match error.kind() {
        DataPlaneErrorKind::DeadlineExceeded => ReplyError::ConnectionTimeout.into(),
        DataPlaneErrorKind::ConnectionRefused => ReplyError::ConnectionRefused.into(),
        DataPlaneErrorKind::NoOverlayRoute | DataPlaneErrorKind::PathNotReady => {
            ReplyError::NetworkUnreachable.into()
        }
        DataPlaneErrorKind::AddressFamilyUnsupported => ReplyError::AddressTypeNotSupported.into(),
        DataPlaneErrorKind::Cancelled
        | DataPlaneErrorKind::InstanceStopped
        | DataPlaneErrorKind::HandleClosed
        | DataPlaneErrorKind::NetworkChanged => ReplyError::ConnectionNotAllowed.into(),
        DataPlaneErrorKind::AddressInUse
        | DataPlaneErrorKind::ResourceLimit
        | DataPlaneErrorKind::BufferTooSmall
        | DataPlaneErrorKind::Io => SocksError::Other(anyhow::Error::new(error)),
    }
}

async fn handle_socks5_stream<H, S>(
    stream: S,
    data_plane: Arc<DataPlaneRuntime<H>>,
    source_addr: SocketAddr,
    command_runtime: Arc<HostSocks5ServerRuntime<H>>,
    config: Arc<Config>,
) where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
    S: VirtualTcpSocket,
{
    let connector = Socks5DataPlaneConnector {
        data_plane,
        source_addr,
    };
    let socket = Socks5Socket::new(stream, config, connector, command_runtime);
    if let Err(error) = socket.upgrade_to_socks5().await {
        tracing::error!(?error, "SOCKS5 session failed");
    }
}

pub(crate) struct Socks5GatewayAdapter<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    operation: Mutex<()>,
    started: AtomicBool,
    runtime_config: CoreRuntimeConfigStore,
    data_plane: Arc<DataPlaneRuntime<H>>,
    host: Arc<H>,
    socket_context: SocketContext,
    command_runtime: Arc<HostSocks5ServerRuntime<H>>,
    consumer_lease: Mutex<Option<DataPlaneConsumerLease>>,
    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

impl<H> Socks5GatewayAdapter<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    pub(crate) fn new(
        runtime_config: CoreRuntimeConfigStore,
        data_plane: Arc<DataPlaneRuntime<H>>,
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        socket_context: SocketContext,
    ) -> Arc<Self> {
        Arc::new(Self {
            operation: Mutex::new(()),
            started: AtomicBool::new(false),
            runtime_config,
            data_plane,
            host: host.clone(),
            socket_context: socket_context.clone(),
            command_runtime: Arc::new(HostSocks5ServerRuntime::new(host, dns, socket_context)),
            consumer_lease: Mutex::new(None),
            tasks: Arc::new(std::sync::Mutex::new(JoinSet::new())),
        })
    }

    async fn start_inner(&self) -> anyhow::Result<()> {
        let snapshot = self.runtime_config.snapshot();
        let gateway = &snapshot.services.gateway;
        let Some(bind_addr) = gateway.socks5_bind else {
            return Ok(());
        };
        let config = Arc::new(Config::new(gateway.socks5_auth.clone()));
        let options = TcpListenOptions::socks5(bind_addr);
        let bind = options
            .bind
            .clone()
            .with_context(self.socket_context.clone());
        let listener = self.host.bind_tcp(options.with_bind(bind)).await?;
        let consumer_lease = self.data_plane.acquire_consumer_lease()?;

        self.tasks.lock().unwrap().spawn(reap_joinset_background(
            Arc::downgrade(&self.tasks),
            "SOCKS5 gateway adapter",
        ));
        let data_plane = self.data_plane.clone();
        let command_runtime = self.command_runtime.clone();
        let session_tasks = self.tasks.clone();
        self.tasks.lock().unwrap().spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((socket, source_addr)) => {
                        tracing::info!(?source_addr, "accepted a SOCKS5 connection");
                        session_tasks.lock().unwrap().spawn(handle_socks5_stream(
                            socket,
                            data_plane.clone(),
                            source_addr,
                            command_runtime.clone(),
                            config.clone(),
                        ));
                    }
                    Err(error) => {
                        tracing::error!(?error, "SOCKS5 accept failed");
                        // Errors such as EMFILE persist until sockets are
                        // released; retrying at once would spin a core.
                        retry::wait().await;
                    }
                }
            }
        });
        self.consumer_lease.lock().await.replace(consumer_lease);
        Ok(())
    }

    pub(crate) async fn start(&self) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Err(error) = self.start_inner().await {
            self.stop_inner().await;
            return Err(error);
        }
        self.started.store(true, Ordering::Release);
        Ok(())
    }

    async fn stop_inner(&self) {
        self.started.store(false, Ordering::Release);
        self.consumer_lease.lock().await.take();
        let mut tasks = {
            let mut tasks = self.tasks.lock().unwrap();
            std::mem::replace(&mut *tasks, JoinSet::new())
        };
        tasks.shutdown().await;
    }

    pub(crate) async fn stop(&self) {
        let _operation = self.operation.lock().await;
        self.stop_inner().await;
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, io};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::{
        config::{IpPrefix, peers::PeerRuntimeSnapshot, runtime::CoreRuntimeConfig},
        foundation::time::Instant,
        host::{
            packet::host_packet_channel,
            testkit::{TestDns, TestHost, TestTcpSocket},
        },
        peers::peer_manager::{PeerManagerCore, PortablePeerManagerConfig},
        socket::{tcp::TcpConnectOptions, udp::UdpBindOptions},
    };

    /// Returns the queued accept errors, then accepts one socket.
    struct FailingListener {
        errors: std::sync::Mutex<VecDeque<io::Error>>,
        socket: std::sync::Mutex<Option<TestTcpSocket>>,
    }

    #[async_trait::async_trait]
    impl VirtualTcpListener for FailingListener {
        type Socket = TestTcpSocket;

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:1080".parse().unwrap())
        }

        async fn accept(&self) -> io::Result<(Self::Socket, SocketAddr)> {
            if let Some(error) = self.errors.lock().unwrap().pop_front() {
                return Err(error);
            }
            let socket = self.socket.lock().unwrap().take();
            match socket {
                Some(socket) => Ok((socket, "127.0.0.1:20001".parse().unwrap())),
                None => std::future::pending().await,
            }
        }
    }

    struct FailingHost {
        inner: TestHost,
        listener: Arc<FailingListener>,
    }

    #[async_trait::async_trait]
    impl VirtualTcpSocketFactory for FailingHost {
        type Socket = TestTcpSocket;

        async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            self.inner.connect_tcp(options).await
        }
    }

    #[async_trait::async_trait]
    impl VirtualTcpListenerFactory for FailingHost {
        type Listener = FailingListener;

        async fn bind_tcp(
            &self,
            _options: TcpListenOptions,
        ) -> anyhow::Result<Arc<Self::Listener>> {
            Ok(self.listener.clone())
        }
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for FailingHost {
        type Socket = <TestHost as VirtualUdpSocketFactory>::Socket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.inner.bind_udp(options).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn accept_errors_back_off_and_recover() {
        // A per-connection error followed by descriptor exhaustion.
        let errors = VecDeque::from([
            io::Error::from(io::ErrorKind::ConnectionAborted),
            io::Error::other("too many open files"),
            io::Error::other("too many open files"),
            io::Error::other("too many open files"),
        ]);
        let failed_accepts = errors.len() as u32;
        let (server, mut client) = tokio::io::duplex(64);
        let host = Arc::new(FailingHost {
            inner: TestHost::default(),
            listener: Arc::new(FailingListener {
                errors: std::sync::Mutex::new(errors),
                socket: std::sync::Mutex::new(Some(TestTcpSocket(server))),
            }),
        });

        let mut runtime = PeerRuntimeSnapshot::default().runtime;
        runtime.core.routes.ipv4 = Some(IpPrefix::new("10.144.0.2".parse().unwrap(), 24).unwrap());
        let peer_config = PortablePeerManagerConfig::new(runtime);
        let mut core_config = CoreRuntimeConfig::default();
        core_config.gateway.socks5_bind = Some("127.0.0.1:1080".parse().unwrap());
        let runtime_config =
            CoreRuntimeConfigStore::new(core_config, Arc::new(peer_config.snapshot.clone()));
        let (packet_sender, _packets) = host_packet_channel();
        let peer_manager =
            Arc::new(PeerManagerCore::new_portable_for_test(peer_config, packet_sender).unwrap());
        let data_plane = DataPlaneRuntime::new(
            runtime_config.clone(),
            peer_manager.clone(),
            None,
            host.clone(),
            SocketContext::default(),
        );
        data_plane.start_runtime().await.unwrap();
        let adapter = Socks5GatewayAdapter::new(
            runtime_config,
            data_plane,
            host,
            Arc::new(TestDns),
            SocketContext::default(),
        );

        let start = Instant::now();
        adapter.start().await.unwrap();

        // The socket accepted after the failures still gets a SOCKS5 session.
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [5, 0]);
        assert!(start.elapsed() >= Duration::from_millis(100) * failed_accepts);

        adapter.stop().await;
    }
}
