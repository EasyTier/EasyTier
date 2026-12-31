//! Single-peer WireGuard client tunnel driven by `boringtun::noise::Tunn`.
//!
//! This module lets an EasyTier node connect to a standard external WireGuard
//! server over UDP without requiring a kernel WireGuard interface. Raw IPv4
//! packets enter/exit via bounded tokio channels while `boringtun` handles the
//! Noise_IKpsk2 handshake, ChaCha20-Poly1305 transport encryption, rekeying,
//! cookies, and keepalive timers.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use async_trait::async_trait;
use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519::{PublicKey, StaticSecret},
};
use easytier_core::{
    config::wireguard_client::{ValidatedWireGuardClientConfig, WireGuardEndpoint},
    gateway::wg_client::{
        DEFAULT_WG_CLIENT_PACKET_CHANNEL_CAPACITY, WireGuardClientHost, WireGuardClientSession,
        WireGuardClientState, WireGuardClientStatusTracker,
    },
    host::dns::{DnsQuery, DnsResolver},
    socket::{
        IpVersion, NetNamespace, SocketContext,
        udp::{UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    common::global_ctx::ArcGlobalCtx, host_runtime::native_host_runtime,
    socket::udp::RuntimeUdpSocket,
};

const DEFAULT_TIMER_INTERVAL: Duration = Duration::from_millis(250);
const MAX_WG_BUFFER_SIZE: usize = 65536;
const WG_DATA_OVERHEAD: usize = 32;
const WG_HANDSHAKE_INIT_SIZE: usize = 148;
const MAX_IP_PAYLOAD_SIZE: usize = MAX_WG_BUFFER_SIZE - WG_HANDSHAKE_INIT_SIZE;

/// Runtime options for [`WireGuardClientTunnel`] and [`WireGuardClientTunnelHost`].
#[derive(Clone)]
pub struct WireGuardClientTunnelOptions {
    pub socket_context: SocketContext,
    pub channel_capacity: usize,
    pub timer_interval: Duration,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
}

impl Default for WireGuardClientTunnelOptions {
    fn default() -> Self {
        Self {
            socket_context: SocketContext::default(),
            channel_capacity: DEFAULT_WG_CLIENT_PACKET_CHANNEL_CAPACITY,
            timer_interval: DEFAULT_TIMER_INTERVAL,
            dns_resolver: None,
        }
    }
}

impl std::fmt::Debug for WireGuardClientTunnelOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireGuardClientTunnelOptions")
            .field("socket_context", &self.socket_context)
            .field("channel_capacity", &self.channel_capacity)
            .field("timer_interval", &self.timer_interval)
            .field("has_custom_dns_resolver", &self.dns_resolver.is_some())
            .finish()
    }
}

/// Standalone `boringtun` WireGuard client tunnel launcher.
pub struct WireGuardClientTunnel;

impl WireGuardClientTunnel {
    /// Resolves the remote endpoint, binds an ephemeral UDP socket, spawns the
    /// `boringtun` event loop, and initiates the WireGuard handshake.
    pub async fn start(
        config: ValidatedWireGuardClientConfig,
        options: WireGuardClientTunnelOptions,
    ) -> anyhow::Result<WireGuardClientSession> {
        let dns: Arc<dyn DnsResolver> = options
            .dns_resolver
            .clone()
            .unwrap_or_else(|| native_host_runtime());

        let remote = resolve_endpoint(&config.endpoint, dns.as_ref(), &options.socket_context)
            .await
            .with_context(|| format!("failed to resolve WireGuard endpoint {}", config.endpoint))?;
        let socket = bind_client_udp_socket(remote, &options.socket_context)
            .await
            .context("failed to bind UDP socket for WireGuard client tunnel")?;

        let status = WireGuardClientStatusTracker::new(&config);
        status.set_resolved_endpoint(Some(remote));
        status.set_state(WireGuardClientState::Connecting);

        let capacity = options.channel_capacity.max(1);
        let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
        let (inbound_tx, inbound_rx) = mpsc::channel(capacity);
        let cancel = CancellationToken::new();

        let tunn = build_boringtun(&config);
        let runner = TunnelRunner {
            config,
            tunn,
            socket,
            remote,
            dns,
            socket_context: options.socket_context,
            outbound_rx,
            inbound_tx,
            status: status.clone(),
            cancel: cancel.clone(),
            timer_interval: options.timer_interval.max(Duration::from_millis(10)),
            has_handshake: false,
            last_observed_handshake_age: None,
        };

        tokio::spawn(runner.run());

        Ok(WireGuardClientSession::new(
            outbound_tx,
            inbound_rx,
            status,
            cancel,
        ))
    }
}

/// Native [`WireGuardClientHost`] implementation backed by [`WireGuardClientTunnel`].
#[derive(Debug, Clone)]
pub struct WireGuardClientTunnelHost {
    options: WireGuardClientTunnelOptions,
}

impl WireGuardClientTunnelHost {
    pub fn new(options: WireGuardClientTunnelOptions) -> Arc<Self> {
        Arc::new(Self { options })
    }

    pub fn from_global_ctx(global_ctx: &ArcGlobalCtx) -> Arc<Self> {
        let socket_context = SocketContext::default()
            .with_socket_mark(global_ctx.get_flags().socket_mark)
            .with_netns(global_ctx.net_ns.name().map(NetNamespace::new));
        Self::new(WireGuardClientTunnelOptions {
            socket_context,
            ..Default::default()
        })
    }
}

#[async_trait]
impl WireGuardClientHost for WireGuardClientTunnelHost {
    async fn start(
        &self,
        config: ValidatedWireGuardClientConfig,
    ) -> anyhow::Result<WireGuardClientSession> {
        WireGuardClientTunnel::start(config, self.options.clone()).await
    }
}

struct TunnelRunner {
    config: ValidatedWireGuardClientConfig,
    tunn: Tunn,
    socket: Arc<RuntimeUdpSocket>,
    remote: SocketAddr,
    dns: Arc<dyn DnsResolver>,
    socket_context: SocketContext,
    outbound_rx: mpsc::Receiver<Vec<u8>>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    status: Arc<WireGuardClientStatusTracker>,
    cancel: CancellationToken,
    timer_interval: Duration,
    has_handshake: bool,
    last_observed_handshake_age: Option<Duration>,
}

impl TunnelRunner {
    async fn run(mut self) {
        let mut recv_buf = vec![0u8; MAX_WG_BUFFER_SIZE];
        let mut work_buf = vec![0u8; MAX_WG_BUFFER_SIZE];

        // Proactively start the WireGuard handshake so the tunnel comes up
        // immediately without waiting for the first outbound IP packet.
        self.initiate_handshake(&mut work_buf, false).await;

        let mut timer = tokio::time::interval(self.timer_interval);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    self.status.set_state(WireGuardClientState::Disconnected);
                    return;
                }
                recv = self.socket.recv_from(&mut recv_buf) => {
                    match recv {
                        Ok((len, src_addr)) => {
                            if !self.handle_incoming_datagram(src_addr, &recv_buf[..len], &mut work_buf).await {
                                self.status.set_state(WireGuardClientState::Disconnected);
                                return;
                            }
                        }
                        Err(error) => {
                            if is_transient_udp_error(&error) {
                                tracing::debug!(%error, "ignoring transient WireGuard client UDP receive error");
                                continue;
                            }
                            tracing::warn!(%error, "WireGuard client UDP socket receive failed; rebinding");
                            self.status.set_error(Some(format!("UDP receive failed: {error}")));
                            self.status.set_state(WireGuardClientState::Error);
                            if !self.rebind_socket().await {
                                self.status.set_state(WireGuardClientState::Disconnected);
                                return;
                            }
                            self.status.set_state(WireGuardClientState::Connecting);
                            self.initiate_handshake(&mut work_buf, true).await;
                        }
                    }
                }
                outbound = self.outbound_rx.recv() => {
                    let Some(payload) = outbound else {
                        self.status.set_state(WireGuardClientState::Disconnected);
                        return;
                    };
                    self.handle_outbound_packet(&payload, &mut work_buf).await;
                }
                _ = timer.tick() => {
                    self.handle_timer_tick(&mut work_buf).await;
                }
            }
        }
    }

    async fn initiate_handshake(&mut self, work_buf: &mut [u8], force_resend: bool) {
        match self
            .tunn
            .format_handshake_initiation(work_buf, force_resend)
        {
            TunnResult::WriteToNetwork(packet) => {
                if let Err(error) = self.socket.send_to(packet, self.remote).await {
                    tracing::warn!(%error, remote = %self.remote, "failed to send WireGuard handshake initiation");
                    self.status
                        .set_error(Some(format!("UDP send failed: {error}")));
                }
            }
            TunnResult::Done => {}
            TunnResult::Err(error) => {
                tracing::debug!(?error, "WireGuard handshake initiation returned error");
                self.status
                    .set_error(Some(format!("WireGuard handshake error: {error:?}")));
            }
            _ => {}
        }
    }

    /// Returns `false` when the inbound packet consumer has closed and the loop
    /// should terminate.
    async fn handle_incoming_datagram(
        &mut self,
        src_addr: SocketAddr,
        datagram: &[u8],
        work_buf: &mut [u8],
    ) -> bool {
        let is_handshake_response = is_handshake_response_packet(datagram);
        let is_data = is_transport_data_packet(datagram);

        let mut result = self
            .tunn
            .decapsulate(Some(src_addr.ip()), datagram, work_buf);
        let mut first_result = true;

        loop {
            match result {
                TunnResult::Done => {
                    if is_data {
                        self.on_authenticated_peer(src_addr);
                        self.sync_handshake_status(false);
                    }
                    break;
                }
                TunnResult::WriteToNetwork(packet) => {
                    let handshake_just_completed = first_result && is_handshake_response;
                    if handshake_just_completed {
                        self.on_authenticated_peer(src_addr);
                        self.sync_handshake_status(true);
                    } else if !first_result
                        && is_transport_data_packet(packet)
                        && packet.len() > WG_DATA_OVERHEAD
                    {
                        // Queued outbound IPv4 packet flushed after handshake completion.
                        self.status.record_tx(packet.len() - WG_DATA_OVERHEAD);
                    }

                    if let Err(error) = self.socket.send_to(packet, self.remote).await {
                        tracing::debug!(%error, remote = %self.remote, "WireGuard client UDP send failed");
                    }

                    // BoringTun requires draining queued outbound packets with
                    // empty decapsulate calls after every WriteToNetwork result.
                    first_result = false;
                    result = self.tunn.decapsulate(None, &[], work_buf);
                }
                TunnResult::WriteToTunnelV4(ip_packet, src_ip) => {
                    self.on_authenticated_peer(src_addr);
                    self.sync_handshake_status(false);

                    if !self.config.allows_ipv4(src_ip) {
                        tracing::debug!(
                            %src_ip,
                            "dropping inbound WireGuard IPv4 packet outside allowed_ips"
                        );
                        break;
                    }

                    self.status.record_rx(ip_packet.len());
                    match self.inbound_tx.try_send(ip_packet.to_vec()) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::debug!(
                                "dropping inbound WireGuard packet because receive channel is full"
                            );
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            return false;
                        }
                    }
                    break;
                }
                TunnResult::WriteToTunnelV6(_, src_ip) => {
                    self.on_authenticated_peer(src_addr);
                    tracing::debug!(%src_ip, "ignoring IPv6 packet on IPv4 WireGuard client tunnel");
                    break;
                }
                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                    self.handle_connection_expired(work_buf).await;
                    break;
                }
                TunnResult::Err(error) => {
                    tracing::debug!(?error, %src_addr, "dropping WireGuard datagram");
                    break;
                }
            }
        }

        true
    }

    async fn handle_outbound_packet(&mut self, payload: &[u8], work_buf: &mut [u8]) {
        if payload.len() > MAX_IP_PAYLOAD_SIZE {
            tracing::debug!(
                len = payload.len(),
                "dropping oversized outbound WireGuard IPv4 packet"
            );
            return;
        }

        let Some(IpAddr::V4(dst_ip)) = Tunn::dst_address(payload) else {
            tracing::debug!("dropping non-IPv4 outbound WireGuard packet");
            return;
        };
        if !self.config.allows_ipv4(dst_ip) {
            tracing::debug!(
                %dst_ip,
                "dropping outbound WireGuard IPv4 packet outside allowed_ips"
            );
            return;
        }

        match self.tunn.encapsulate(payload, work_buf) {
            TunnResult::WriteToNetwork(packet) => {
                if is_transport_data_packet(packet) {
                    self.status.record_tx(payload.len());
                }
                if let Err(error) = self.socket.send_to(packet, self.remote).await {
                    tracing::debug!(%error, remote = %self.remote, "failed to send encapsulated WireGuard packet");
                }
            }
            TunnResult::Done => {
                // Packet queued inside boringtun while handshake is in flight.
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                self.handle_connection_expired(work_buf).await;
            }
            TunnResult::Err(error) => {
                tracing::debug!(?error, "WireGuard encapsulate returned error");
            }
            _ => {}
        }
    }

    async fn handle_timer_tick(&mut self, work_buf: &mut [u8]) {
        match self.tunn.update_timers(work_buf) {
            TunnResult::WriteToNetwork(packet) => {
                if let Err(error) = self.socket.send_to(packet, self.remote).await {
                    tracing::debug!(%error, remote = %self.remote, "failed to send WireGuard timer packet");
                }
            }
            TunnResult::Done => {}
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                self.handle_connection_expired(work_buf).await;
            }
            TunnResult::Err(error) => {
                tracing::debug!(?error, "WireGuard timer tick returned error");
            }
            _ => {}
        }

        self.sync_handshake_status(false);
    }

    async fn handle_connection_expired(&mut self, work_buf: &mut [u8]) {
        tracing::warn!(remote = %self.remote, "WireGuard client connection expired; reconnecting");
        self.has_handshake = false;
        self.last_observed_handshake_age = None;
        self.status.set_error(Some(
            "WireGuard connection expired; reconnecting".to_owned(),
        ));
        self.status.set_state(WireGuardClientState::Connecting);

        if matches!(self.config.endpoint, WireGuardEndpoint::HostPort { .. }) {
            match resolve_endpoint(
                &self.config.endpoint,
                self.dns.as_ref(),
                &self.socket_context,
            )
            .await
            {
                Ok(new_remote) if new_remote != self.remote => {
                    let family_changed = self.remote.is_ipv4() != new_remote.is_ipv4();
                    tracing::info!(
                        old_remote = %self.remote,
                        %new_remote,
                        "re-resolved WireGuard server endpoint"
                    );
                    self.remote = new_remote;
                    self.status.set_resolved_endpoint(Some(new_remote));
                    if family_changed
                        && let Ok(new_socket) =
                            bind_client_udp_socket(new_remote, &self.socket_context).await
                    {
                        self.socket = new_socket;
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        %error,
                        endpoint = %self.config.endpoint,
                        "failed to re-resolve WireGuard endpoint; keeping previous address"
                    );
                }
            }
        }

        self.initiate_handshake(work_buf, true).await;
    }

    async fn rebind_socket(&mut self) -> bool {
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return false,
                _ = easytier_core::socket::retry::wait() => {}
            }
            match bind_client_udp_socket(self.remote, &self.socket_context).await {
                Ok(socket) => {
                    self.socket = socket;
                    return true;
                }
                Err(error) => {
                    tracing::warn!(%error, "WireGuard client UDP rebind failed; retrying");
                    self.status
                        .set_error(Some(format!("UDP rebind failed: {error}")));
                }
            }
        }
    }

    fn on_authenticated_peer(&mut self, src_addr: SocketAddr) {
        if src_addr != self.remote {
            tracing::debug!(
                old_remote = %self.remote,
                new_remote = %src_addr,
                "updating authenticated WireGuard server endpoint"
            );
            self.remote = src_addr;
            self.status.set_resolved_endpoint(Some(src_addr));
        }
    }

    fn sync_handshake_status(&mut self, force_record: bool) {
        let current_age = self.tunn.time_since_last_handshake();
        let rekeyed = match (self.last_observed_handshake_age, current_age) {
            (Some(prev), Some(curr)) => curr < prev,
            (None, Some(_)) => true,
            _ => false,
        };
        self.last_observed_handshake_age = current_age;

        if force_record || rekeyed {
            self.has_handshake = true;
            self.status.record_handshake_now();
            self.status.set_state(WireGuardClientState::Connected);
        } else if self.has_handshake && self.tunn.is_expired() {
            self.has_handshake = false;
            self.status.set_state(WireGuardClientState::Connecting);
        }
    }
}

fn build_boringtun(config: &ValidatedWireGuardClientConfig) -> Tunn {
    let static_private = StaticSecret::from(config.private_key);
    let peer_public = PublicKey::from(config.peer_public_key);
    let local_index = rand::random::<u32>() & 0x00ff_ffff;
    Tunn::new(
        static_private,
        peer_public,
        config.preshared_key,
        config.persistent_keepalive,
        local_index,
        None,
    )
}

async fn resolve_endpoint(
    endpoint: &WireGuardEndpoint,
    dns: &dyn DnsResolver,
    context: &SocketContext,
) -> anyhow::Result<SocketAddr> {
    match endpoint {
        WireGuardEndpoint::SocketAddr(addr) => Ok(*addr),
        WireGuardEndpoint::HostPort { host, port } => {
            let ips = dns
                .resolve(DnsQuery::new(host.clone(), context.clone()))
                .await
                .with_context(|| format!("DNS lookup failed for {host}"))?;
            let selected = select_ip_for_version(&ips, context.ip_version)
                .ok_or_else(|| anyhow::anyhow!("DNS lookup returned no usable IP for {host}"))?;
            Ok(SocketAddr::new(selected, *port))
        }
    }
}

fn select_ip_for_version(ips: &[IpAddr], ip_version: IpVersion) -> Option<IpAddr> {
    match ip_version {
        IpVersion::V4 => ips.iter().copied().find(IpAddr::is_ipv4),
        IpVersion::V6 => ips.iter().copied().find(IpAddr::is_ipv6),
        IpVersion::Both => ips
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| ips.first().copied()),
    }
}

async fn bind_client_udp_socket(
    remote: SocketAddr,
    context: &SocketContext,
) -> anyhow::Result<Arc<RuntimeUdpSocket>> {
    let (local_addr, only_v6) = match remote {
        SocketAddr::V4(_) => (
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            false,
        ),
        SocketAddr::V6(_) => (
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            true,
        ),
    };
    let options = UdpBindOptions::direct_connect()
        .with_context(context.clone())
        .with_local_addr(Some(local_addr))
        .with_only_v6(only_v6);
    native_host_runtime().bind_udp(options).await
}

fn is_transient_udp_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::TimedOut
    )
}

fn is_handshake_response_packet(packet: &[u8]) -> bool {
    packet.len() == 92 && packet.get(..4) == Some(&2u32.to_le_bytes())
}

fn is_transport_data_packet(packet: &[u8]) -> bool {
    packet.len() >= WG_DATA_OVERHEAD && packet.get(..4) == Some(&4u32.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use easytier_core::config::wireguard_client::WireGuardClientConfig;
    use tokio::net::UdpSocket;

    use super::*;

    struct StaticDnsResolver(Vec<IpAddr>);

    #[async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    fn build_ipv4_udp_packet(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let udp_len = (8 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45; // IPv4, IHL = 5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());

        // IPv4 header checksum
        let mut sum = 0u32;
        for chunk in pkt[..20].chunks_exact(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        pkt[10..12].copy_from_slice(&checksum.to_be_bytes());

        // UDP header (checksum optional = 0 for IPv4)
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&54321u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    struct MockWgServer {
        addr: SocketAddr,
        public_key: [u8; 32],
        received_ip_rx: mpsc::Receiver<Vec<u8>>,
        send_ip_tx: mpsc::Sender<Vec<u8>>,
        cancel: CancellationToken,
    }

    impl Drop for MockWgServer {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }

    async fn spawn_mock_wg_server(
        server_private: [u8; 32],
        client_public: [u8; 32],
        preshared_key: Option<[u8; 32]>,
    ) -> MockWgServer {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server_secret = StaticSecret::from(server_private);
        let public_key = *PublicKey::from(&server_secret).as_bytes();
        let mut tunn = Tunn::new(
            server_secret,
            PublicKey::from(client_public),
            preshared_key,
            None,
            1,
            None,
        );

        let (received_ip_tx, received_ip_rx) = mpsc::channel::<Vec<u8>>(32);
        let (send_ip_tx, mut send_ip_rx) = mpsc::channel::<Vec<u8>>(32);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();

        tokio::spawn(async move {
            let mut recv_buf = vec![0u8; MAX_WG_BUFFER_SIZE];
            let mut work_buf = vec![0u8; MAX_WG_BUFFER_SIZE];
            let mut peer_addr: Option<SocketAddr> = None;

            loop {
                tokio::select! {
                    _ = task_cancel.cancelled() => return,
                    recv = socket.recv_from(&mut recv_buf) => {
                        let Ok((len, from)) = recv else { return };
                        let mut result = tunn.decapsulate(Some(from.ip()), &recv_buf[..len], &mut work_buf);
                        loop {
                            match result {
                                TunnResult::Done => {
                                    peer_addr = Some(from);
                                    break;
                                }
                                TunnResult::WriteToNetwork(packet) => {
                                    peer_addr = Some(from);
                                    let _ = socket.send_to(packet, from).await;
                                    result = tunn.decapsulate(None, &[], &mut work_buf);
                                }
                                TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                    peer_addr = Some(from);
                                    let _ = received_ip_tx.send(ip_pkt.to_vec()).await;
                                    break;
                                }
                                TunnResult::WriteToTunnelV6(_, _) | TunnResult::Err(_) => break,
                            }
                        }
                    }
                    outgoing = send_ip_rx.recv() => {
                        let Some(ip_pkt) = outgoing else { return };
                        if let Some(remote) = peer_addr
                            && let TunnResult::WriteToNetwork(packet) = tunn.encapsulate(&ip_pkt, &mut work_buf)
                        {
                            let _ = socket.send_to(packet, remote).await;
                        }
                    }
                }
            }
        });

        MockWgServer {
            addr,
            public_key,
            received_ip_rx,
            send_ip_tx,
            cancel,
        }
    }

    fn make_client_config(
        client_private: [u8; 32],
        server_public: [u8; 32],
        preshared_key: Option<[u8; 32]>,
        endpoint: String,
        allowed_ips: Vec<&str>,
    ) -> ValidatedWireGuardClientConfig {
        WireGuardClientConfig {
            name: String::new(),
            enabled: Some(true),
            private_key: BASE64_STANDARD.encode(client_private),
            address: "10.66.0.2/24".parse().unwrap(),
            peer_public_key: BASE64_STANDARD.encode(server_public),
            preshared_key: preshared_key.map(|k| BASE64_STANDARD.encode(k)),
            endpoint,
            allowed_ips: allowed_ips
                .into_iter()
                .map(|c| c.parse().unwrap())
                .collect(),
            persistent_keepalive: Some(25),
            mtu: Some(1420),
        }
        .validate()
        .unwrap()
    }

    async fn wait_until_connected(session: &WireGuardClientSession) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if session.status().state == WireGuardClientState::Connected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("WireGuard client failed to reach Connected state in time");
    }

    #[tokio::test]
    async fn handshake_and_bidirectional_ipv4_exchange_with_psk() {
        let client_private = [17u8; 32];
        let client_public = *PublicKey::from(&StaticSecret::from(client_private)).as_bytes();
        let server_private = [29u8; 32];
        let psk = Some([99u8; 32]);

        let mut server = spawn_mock_wg_server(server_private, client_public, psk).await;
        let config = make_client_config(
            client_private,
            server.public_key,
            psk,
            server.addr.to_string(),
            vec!["10.66.0.1/32", "192.168.200.0/24"],
        );

        let mut session =
            WireGuardClientTunnel::start(config, WireGuardClientTunnelOptions::default())
                .await
                .unwrap();
        wait_until_connected(&session).await;

        let status = session.status();
        assert_eq!(status.state, WireGuardClientState::Connected);
        assert_eq!(status.resolved_endpoint, Some(server.addr));
        assert!(status.last_handshake_unix_secs.is_some());
        assert_eq!(status.last_error, None);

        // Client -> Server
        let client_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(192, 168, 200, 10),
            b"hello-wg-server",
        );
        session.outbound.send(client_pkt.clone()).await.unwrap();
        let received_by_server =
            tokio::time::timeout(Duration::from_secs(2), server.received_ip_rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(received_by_server, client_pkt);

        // Server -> Client
        let server_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(192, 168, 200, 10),
            Ipv4Addr::new(10, 66, 0, 2),
            b"hello-easytier-client",
        );
        server.send_ip_tx.send(server_pkt.clone()).await.unwrap();
        let received_by_client =
            tokio::time::timeout(Duration::from_secs(2), session.inbound.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(received_by_client, server_pkt);

        let final_status = session.status();
        assert_eq!(final_status.tx_packets, 1);
        assert_eq!(final_status.tx_bytes, client_pkt.len() as u64);
        assert_eq!(final_status.rx_packets, 1);
        assert_eq!(final_status.rx_bytes, server_pkt.len() as u64);

        session.stop();
        assert!(session.is_stopped());
    }

    #[tokio::test]
    async fn enforces_cryptokey_routing_for_outbound_and_inbound_packets() {
        let client_private = [41u8; 32];
        let client_public = *PublicKey::from(&StaticSecret::from(client_private)).as_bytes();
        let server_private = [43u8; 32];

        let mut server = spawn_mock_wg_server(server_private, client_public, None).await;
        let config = make_client_config(
            client_private,
            server.public_key,
            None,
            server.addr.to_string(),
            vec!["10.66.0.1/32"],
        );

        let mut session =
            WireGuardClientTunnel::start(config, WireGuardClientTunnelOptions::default())
                .await
                .unwrap();
        wait_until_connected(&session).await;

        // Disallowed outbound destination must be dropped before encapsulation.
        let disallowed_out = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 99),
            b"drop-out",
        );
        let allowed_out = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 1),
            b"allow-out",
        );
        session.outbound.send(disallowed_out).await.unwrap();
        session.outbound.send(allowed_out.clone()).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), server.received_ip_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, allowed_out);

        // Disallowed inbound source must be dropped after decryption.
        let disallowed_in = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 0, 99),
            Ipv4Addr::new(10, 66, 0, 2),
            b"drop-in",
        );
        let allowed_in = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv4Addr::new(10, 66, 0, 2),
            b"allow-in",
        );
        server.send_ip_tx.send(disallowed_in).await.unwrap();
        server.send_ip_tx.send(allowed_in.clone()).await.unwrap();

        let client_got = tokio::time::timeout(Duration::from_secs(2), session.inbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client_got, allowed_in);

        let status = session.status();
        assert_eq!(status.tx_packets, 1);
        assert_eq!(status.rx_packets, 1);
    }

    #[tokio::test]
    async fn hostname_endpoint_resolves_and_flushes_queued_packet_on_handshake() {
        let client_private = [51u8; 32];
        let client_public = *PublicKey::from(&StaticSecret::from(client_private)).as_bytes();
        let server_private = [53u8; 32];

        let mut server = spawn_mock_wg_server(server_private, client_public, None).await;
        let config = make_client_config(
            client_private,
            server.public_key,
            None,
            format!("wg.test.local:{}", server.addr.port()),
            vec!["10.66.0.1/32"],
        );

        let host = WireGuardClientTunnelHost::new(WireGuardClientTunnelOptions {
            dns_resolver: Some(Arc::new(StaticDnsResolver(vec![IpAddr::V4(
                Ipv4Addr::LOCALHOST,
            )]))),
            ..Default::default()
        });
        let session = host.start(config).await.unwrap();

        // Send immediately without waiting for handshake completion so boringtun
        // queues or transmits the packet right after HandshakeResponse.
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 1),
            b"early-packet",
        );
        session.outbound.send(pkt.clone()).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(3), server.received_ip_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, pkt);
        wait_until_connected(&session).await;
        assert_eq!(session.status().resolved_endpoint, Some(server.addr));
        assert!(session.status().tx_packets >= 1);
    }

    #[tokio::test]
    async fn mismatched_psk_does_not_establish_session() {
        let client_private = [61u8; 32];
        let client_public = *PublicKey::from(&StaticSecret::from(client_private)).as_bytes();
        let server_private = [63u8; 32];

        let server = spawn_mock_wg_server(server_private, client_public, Some([1u8; 32])).await;
        let config = make_client_config(
            client_private,
            server.public_key,
            Some([2u8; 32]),
            server.addr.to_string(),
            vec!["10.66.0.1/32"],
        );

        let session = WireGuardClientTunnel::start(config, WireGuardClientTunnelOptions::default())
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;
        let status = session.status();
        assert_eq!(status.state, WireGuardClientState::Connecting);
        assert_eq!(status.last_handshake_unix_secs, None);
    }
}
