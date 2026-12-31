use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::{
        Arc, Mutex as StdMutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use async_trait::async_trait;
use bytes::BytesMut;
use dashmap::DashMap;
use futures::{SinkExt, StreamExt, task::AtomicWaker};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex as TokioMutex, mpsc, oneshot, watch},
    task::JoinHandle,
};

use crate::{
    foundation::time::{Duration, Instant},
    packet::{UdpPacketType, ZCPacket, ZCPacketType},
    socket::ring::{RingSocket, RingSocketReceiver, RingSocketSendError, RingSocketSender},
};

use super::{
    MAX_UDP_SESSION_DATAGRAM_SIZE, UDP_SESSION_QUEUE_CAPACITY,
    pacer::UdpPacer,
    packet::{new_data_packet, udp_session_payload_len},
    virtual_socket::{
        PreferredIpv6Source, UdpBindOptions, UdpSocketRecvMeta, VirtualUdpSocket,
        send_to_with_pinned_source,
    },
};

#[derive(Debug)]
pub(crate) struct UdpSessionDatagram {
    payload: UdpSessionDatagramPayload,
    pub(crate) dst_ip: Option<IpAddr>,
}

#[derive(Debug)]
enum UdpSessionDatagramPayload {
    Bytes(BytesMut),
    EasyTierPacket(ZCPacket),
}

impl UdpSessionDatagram {
    pub(crate) fn new(payload: BytesMut, meta: UdpSocketRecvMeta) -> Self {
        Self {
            payload: UdpSessionDatagramPayload::Bytes(payload),
            dst_ip: meta.dst_ip,
        }
    }

    pub(crate) fn from_easytier_packet(packet: ZCPacket, meta: UdpSocketRecvMeta) -> Self {
        Self {
            payload: UdpSessionDatagramPayload::EasyTierPacket(packet),
            dst_ip: meta.dst_ip,
        }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        match &self.payload {
            UdpSessionDatagramPayload::Bytes(payload) => payload,
            UdpSessionDatagramPayload::EasyTierPacket(packet) => packet.udp_payload(),
        }
    }

    pub(crate) fn into_tunnel_packet(self) -> Result<ZCPacket, BytesMut> {
        match self.payload {
            UdpSessionDatagramPayload::Bytes(payload) => Err(payload),
            UdpSessionDatagramPayload::EasyTierPacket(packet) => Ok(packet),
        }
    }
}

impl From<BytesMut> for UdpSessionDatagram {
    fn from(payload: BytesMut) -> Self {
        Self {
            payload: UdpSessionDatagramPayload::Bytes(payload),
            dst_ip: None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UdpSessionRecvMeta {
    pub dst_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSessionKind {
    EasyTierMux,
    WireGuard,
    Quic,
}

#[derive(Debug, thiserror::Error)]
pub enum UdpSessionConnectError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("timeout")]
    Timeout,
    #[error("invalid packet: {0}")]
    InvalidPacket(String),
}

#[async_trait]
pub trait UdpSessionSocket: Send + Sync + 'static {
    fn kind(&self) -> UdpSessionKind;

    fn local_addr(&self) -> std::io::Result<SocketAddr>;

    fn peer_addr(&self) -> std::io::Result<SocketAddr>;

    async fn send(&self, data: &[u8]) -> std::io::Result<usize>;

    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize>;

    async fn recv_with_meta(&self, buf: &mut [u8]) -> std::io::Result<(usize, UdpSessionRecvMeta)> {
        let len = self.recv(buf).await?;
        Ok((len, UdpSessionRecvMeta::default()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UdpSessionProtocol {
    WireGuard,
    Quic,
}

impl UdpSessionProtocol {
    pub(super) fn session_kind(self) -> UdpSessionKind {
        match self {
            Self::WireGuard => UdpSessionKind::WireGuard,
            Self::Quic => UdpSessionKind::Quic,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpSessionConnectRequest {
    pub remote_addr: SocketAddr,
    pub bind: UdpBindOptions,
    pub protocol: UdpSessionProtocol,
}

impl UdpSessionConnectRequest {
    pub fn wireguard(remote_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            bind: UdpBindOptions::direct_connect(),
            protocol: UdpSessionProtocol::WireGuard,
        }
    }

    pub fn with_bind(mut self, bind: UdpBindOptions) -> Self {
        self.bind = bind;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpSessionListenRequest {
    pub bind: UdpBindOptions,
}

impl UdpSessionListenRequest {
    pub fn new(bind: UdpBindOptions) -> Self {
        Self { bind }
    }
}

#[async_trait]
pub trait UdpSessionConnector: Send {
    type Session: UdpSessionSocket;

    async fn connect(&mut self, request: UdpSessionConnectRequest)
    -> anyhow::Result<Self::Session>;
}

#[async_trait]
pub trait UdpSessionListener: Send {
    type Session: UdpSessionSocket;

    async fn listen(&mut self, request: UdpSessionListenRequest) -> anyhow::Result<()>;

    fn local_addr(&self) -> std::io::Result<SocketAddr>;

    async fn accept(&mut self) -> anyhow::Result<Self::Session>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct UdpSessionKey {
    pub(super) peer_addr: SocketAddr,
    pub(super) conn_id: u32,
}

impl UdpSessionKey {
    pub(super) fn new(peer_addr: SocketAddr, conn_id: u32) -> Self {
        Self { peer_addr, conn_id }
    }
}

pub(super) type UdpSessionRegistry = DashMap<UdpSessionKey, UdpSessionRegistryEntry>;
pub(super) type ClassifiedUdpSessionRegistry =
    DashMap<ClassifiedUdpSessionKey, UdpSessionRegistryEntry>;
pub(super) type ClassifiedUdpSessionAccepts =
    DashMap<UdpSessionProtocol, Arc<ClassifiedUdpSessionAccept>>;
pub(super) type PendingUdpSessionConnects = DashMap<u32, PendingUdpSessionConnect>;
pub(super) type UdpHolePunchObserverMap = DashMap<u32, UdpHolePunchObserverEntry>;

#[derive(Debug)]
pub(super) struct UdpHolePunchObserverEntry {
    pub(super) source: Arc<watch::Sender<Option<SocketAddr>>>,
    // Only unclaimed listener-selection registrations expire here. Once an RPC
    // takes the observer, its guard owns cleanup through completion/cancellation.
    expires_at: Option<Instant>,
}

/// Registers observers on an existing UDP session layer without another receive task.
#[derive(Debug, Clone)]
pub struct UdpHolePunchObserverRegistry {
    pub(super) observers: Arc<UdpHolePunchObserverMap>,
    pub(super) shutdown: watch::Receiver<bool>,
}

impl UdpHolePunchObserverRegistry {
    fn ensure_running(&self) -> io::Result<()> {
        if *self.shutdown.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP listener closed",
            ));
        }
        Ok(())
    }

    /// Keep the first source even if the UDP packet arrives before the sending RPC.
    pub fn prepare(&self, transaction_id: u32, timeout: Duration) -> io::Result<()> {
        self.ensure_running()?;
        match self.observers.entry(transaction_id) {
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let (sender, _) = watch::channel(None);
                entry.insert(UdpHolePunchObserverEntry {
                    source: Arc::new(sender),
                    expires_at: Some(Instant::now() + timeout),
                });
                Ok(())
            }
            dashmap::mapref::entry::Entry::Occupied(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "UDP hole-punch transaction already observed",
            )),
        }
    }

    pub fn expire_prepared(&self) {
        let now = Instant::now();
        self.observers
            .retain(|_, entry| entry.expires_at.is_none_or(|deadline| deadline > now));
    }

    pub fn observe(&self, transaction_id: u32) -> io::Result<UdpHolePunchObserver> {
        self.ensure_running()?;
        let sender = match self.observers.entry(transaction_id) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                let Some(deadline) = entry.get_mut().expires_at.take() else {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "UDP hole-punch transaction already observed",
                    ));
                };
                if deadline <= Instant::now() {
                    entry.remove();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "UDP hole-punch registration expired",
                    ));
                }
                entry.get().source.clone()
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                // Older clients select a listener without preparing a transaction.
                let (sender, _) = watch::channel(None);
                let sender = Arc::new(sender);
                entry.insert(UdpHolePunchObserverEntry {
                    source: sender.clone(),
                    expires_at: None,
                });
                sender
            }
        };
        Ok(UdpHolePunchObserver {
            transaction_id,
            observers: self.observers.clone(),
            sender: Arc::downgrade(&sender),
            source: sender.subscribe(),
        })
    }
}

/// Observes the first valid source for one active hole-punch transaction.
/// Dropping the observer unregisters it from the socket's receive loop.
#[derive(Debug)]
pub struct UdpHolePunchObserver {
    pub(super) transaction_id: u32,
    pub(super) observers: Arc<UdpHolePunchObserverMap>,
    pub(super) sender: Weak<watch::Sender<Option<SocketAddr>>>,
    pub(super) source: watch::Receiver<Option<SocketAddr>>,
}

impl UdpHolePunchObserver {
    pub fn source_addr(&self) -> Option<SocketAddr> {
        *self.source.borrow()
    }

    pub async fn wait_for_source_addr(&mut self) -> io::Result<SocketAddr> {
        loop {
            if let Some(addr) = self.source_addr() {
                return Ok(addr);
            }
            self.source.changed().await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "UDP hole-punch observer closed",
                )
            })?;
        }
    }
}

impl Drop for UdpHolePunchObserver {
    fn drop(&mut self) {
        self.observers.remove_if(&self.transaction_id, |_, entry| {
            self.sender.ptr_eq(&Arc::downgrade(&entry.source))
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ClassifiedUdpSessionKey {
    pub(super) protocol: UdpSessionProtocol,
    pub(super) peer_addr: SocketAddr,
}

impl ClassifiedUdpSessionKey {
    pub(super) fn new(protocol: UdpSessionProtocol, peer_addr: SocketAddr) -> Self {
        Self {
            protocol,
            peer_addr,
        }
    }
}

#[derive(Debug)]
pub(super) struct ClassifiedUdpSessionAccept {
    pub(super) accepted: mpsc::Sender<UdpSession>,
    pub(super) accepted_rx: TokioMutex<mpsc::Receiver<UdpSession>>,
    pub(super) accept_enabled: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Clone)]
pub(super) struct UdpSessionRegistryEntry {
    pub(super) incoming: Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
    pub(super) close: watch::Sender<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UdpSessionSack {
    pub(super) recv_addr: SocketAddr,
    pub(super) dst_ip: Option<IpAddr>,
}

#[derive(Debug, Clone)]
pub(super) struct PendingUdpSessionConnect {
    pub(super) expected_addr: SocketAddr,
    pub(super) magic: u64,
    pub(super) session_key: Arc<StdMutex<Option<UdpSessionKey>>>,
    pub(super) entry: UdpSessionRegistryEntry,
    pub(super) control: mpsc::Sender<UdpConnectControl>,
    pub(super) sack: watch::Sender<Option<UdpSessionSack>>,
}

#[derive(Debug)]
pub(super) enum UdpConnectControl {
    HolePunch { recv_addr: SocketAddr },
    InvalidPacket(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpSessionLayerControl {
    Stun {
        remote_addr: SocketAddr,
        datagram: BytesMut,
    },
    V4HolePunch {
        remote_addr: SocketAddr,
        dst_addr: SocketAddrV4,
    },
    V6HolePunch {
        remote_addr: SocketAddr,
        dst_addr: SocketAddrV6,
        preferred_src: Option<PreferredIpv6Source>,
    },
}

#[derive(Debug)]
pub struct UdpSession {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    kind: UdpSessionKind,
    codec: UdpSessionCodec,
    incoming: TokioMutex<RingSocketReceiver<UdpSessionDatagram>>,
    outgoing: TokioMutex<RingSocketSender<UdpSessionOutbound>>,
    closed: watch::Receiver<bool>,
    pub(super) _cleanup: UdpSessionCleanup,
}

pub(crate) enum UdpSessionOutbound {
    StartPacing(Arc<PacingBudget>),
    Datagram {
        payload: BytesMut,
        completion: oneshot::Sender<io::Result<usize>>,
    },
    TunnelPacket(ZCPacket),
}

/// One sink and one socket writer. The next packet's size is unknown at
/// poll_ready, so the 10 ms high-water mark can overshoot by one datagram.
pub(crate) struct PacingBudget {
    rate_bps: u64,
    limit: usize,
    queued: AtomicUsize,
    ready: AtomicWaker,
}

impl PacingBudget {
    pub(crate) fn new(rate_bps: u64) -> Self {
        Self {
            rate_bps,
            limit: usize::try_from(rate_bps.div_ceil(800)).unwrap_or(usize::MAX),
            queued: AtomicUsize::new(0),
            ready: AtomicWaker::new(),
        }
    }

    pub(crate) fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.queued.load(Ordering::Acquire) >= self.limit {
            self.ready.register(cx.waker());
            if self.queued.load(Ordering::Acquire) >= self.limit {
                return Poll::Pending;
            }
        }
        Poll::Ready(())
    }

    pub(crate) fn enqueue(&self, bytes: usize) {
        self.queued.fetch_add(bytes, Ordering::Relaxed);
    }

    fn sent(&self, bytes: usize) {
        let prev = self.queued.fetch_sub(bytes, Ordering::Release);
        if prev >= self.limit && prev - bytes < self.limit {
            self.ready.wake();
        }
    }
}

struct PacedWriter {
    pacer: UdpPacer,
    budget: Arc<PacingBudget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpSessionCodec {
    EasyTierData { conn_id: u32 },
    Identity,
}

impl UdpSessionCodec {
    pub(crate) fn validate_payload(&self, payload: &[u8]) -> io::Result<()> {
        self.validate_datagram_size(payload.len())?;
        if matches!(self, Self::EasyTierData { .. }) {
            udp_session_payload_len(payload)?;
        }
        Ok(())
    }

    pub(crate) fn header_len(&self) -> usize {
        match self {
            Self::EasyTierData { .. } => crate::packet::UDP_TUNNEL_HEADER_SIZE,
            Self::Identity => 0,
        }
    }

    fn validate_datagram_size(&self, payload_len: usize) -> io::Result<()> {
        let datagram_len = payload_len.checked_add(self.header_len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp session datagram size overflow",
            )
        })?;
        if datagram_len > MAX_UDP_SESSION_DATAGRAM_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "udp session datagram too large: {datagram_len}, max: \
                     {MAX_UDP_SESSION_DATAGRAM_SIZE}"
                ),
            ));
        }
        Ok(())
    }

    fn encode(&self, payload: &[u8]) -> io::Result<BytesMut> {
        self.validate_payload(payload)?;
        match self {
            Self::EasyTierData { conn_id } => {
                Ok(new_data_packet(*conn_id, payload)?.into_bytes().into())
            }
            Self::Identity => Ok(BytesMut::from(payload)),
        }
    }

    fn encode_tunnel_packet(&self, packet: ZCPacket) -> io::Result<bytes::Bytes> {
        let mut packet = packet.convert_type(ZCPacketType::UDP);
        self.validate_datagram_size(packet.udp_payload().len())?;
        match self {
            Self::EasyTierData { conn_id } => {
                let payload_len = udp_session_payload_len(packet.udp_payload())?;
                let header = packet.mut_udp_tunnel_header().unwrap();
                header.conn_id.set(*conn_id);
                header.msg_type = UdpPacketType::Data as u8;
                header.padding = 0;
                header.len.set(payload_len);
                Ok(packet.into_bytes())
            }
            Self::Identity => Ok(packet.udp_payload_bytes().freeze()),
        }
    }
}

#[derive(Clone)]
enum UdpSessionCloseTarget {
    #[cfg(test)]
    SignalOnly,
    EasyTier {
        key: UdpSessionKey,
        sessions: Arc<UdpSessionRegistry>,
    },
    Classified {
        key: ClassifiedUdpSessionKey,
        sessions: Arc<ClassifiedUdpSessionRegistry>,
    },
}

#[derive(Clone)]
pub(super) struct UdpSessionClose {
    close: watch::Sender<bool>,
    target: UdpSessionCloseTarget,
}

impl UdpSessionClose {
    pub(super) fn easy_tier(
        key: UdpSessionKey,
        close: watch::Sender<bool>,
        sessions: Arc<UdpSessionRegistry>,
    ) -> Self {
        Self {
            close,
            target: UdpSessionCloseTarget::EasyTier { key, sessions },
        }
    }

    pub(super) fn classified(
        key: ClassifiedUdpSessionKey,
        close: watch::Sender<bool>,
        sessions: Arc<ClassifiedUdpSessionRegistry>,
    ) -> Self {
        Self {
            close,
            target: UdpSessionCloseTarget::Classified { key, sessions },
        }
    }

    fn close(&self) {
        match &self.target {
            #[cfg(test)]
            UdpSessionCloseTarget::SignalOnly => {}
            UdpSessionCloseTarget::EasyTier { key, sessions } => {
                close_udp_session(sessions, *key);
            }
            UdpSessionCloseTarget::Classified { key, sessions } => {
                close_classified_udp_session(sessions, *key);
            }
        }
        let _ = self.close.send(true);
    }
}

pub(crate) struct UdpSessionCleanup {
    session_close: Option<UdpSessionClose>,
    shutdown: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
    layer_guard: Arc<StdMutex<Option<Box<dyn Send + Sync>>>>,
}

impl std::fmt::Debug for UdpSessionCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSessionCleanup")
            .field("has_session_close", &self.session_close.is_some())
            .field("has_shutdown", &self.shutdown.is_some())
            .field("tasks", &self.tasks.len())
            .field(
                "has_layer_guard",
                &self.layer_guard.lock().unwrap().is_some(),
            )
            .finish()
    }
}

impl Drop for UdpSessionCleanup {
    fn drop(&mut self) {
        if let Some(shutdown) = &self.shutdown {
            let _ = shutdown.send(true);
        }
        if let Some(close) = &self.session_close {
            close.close();
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl UdpSession {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new<S>(
        socket: Arc<S>,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        local_src_ip: Option<IpAddr>,
        kind: UdpSessionKind,
        codec: UdpSessionCodec,
        rings: UdpSessionRingParts,
        close: UdpSessionClose,
        shutdown: watch::Receiver<bool>,
    ) -> Self
    where
        S: VirtualUdpSocket,
    {
        if *shutdown.borrow() {
            let _ = rings.close_tx.send(true);
        }
        let send_task = tokio::spawn(forward_udp_session_to_socket(
            socket,
            peer_addr,
            local_src_ip,
            codec,
            rings.session_send_rx,
            close.clone(),
        ));
        let layer_guard = Arc::new(StdMutex::new(None));
        let shutdown_task = tokio::spawn(close_udp_session_on_shutdown(
            shutdown,
            close.clone(),
            send_task.abort_handle(),
            layer_guard.clone(),
        ));

        Self {
            local_addr,
            peer_addr,
            kind,
            codec,
            incoming: TokioMutex::new(rings.session_recv_rx),
            outgoing: TokioMutex::new(rings.session_send_tx),
            closed: rings.close_rx,
            _cleanup: UdpSessionCleanup {
                session_close: Some(close),
                shutdown: None,
                tasks: vec![send_task, shutdown_task],
                layer_guard,
            },
        }
    }

    pub(super) fn keep_layer_alive<T>(&mut self, layer_guard: T)
    where
        T: Send + Sync + 'static,
    {
        let mut guard = self._cleanup.layer_guard.lock().unwrap();
        // Accept may finish after shutdown. Synchronize with cleanup so a
        // closed session cannot retain a failed listener's socket.
        if !*self.closed.borrow() {
            *guard = Some(Box::new(layer_guard));
        }
    }

    pub(crate) fn into_tunnel_parts(self) -> UdpSessionTunnelParts {
        let Self {
            local_addr,
            peer_addr,
            kind,
            codec,
            incoming,
            outgoing,
            closed,
            _cleanup,
        } = self;
        UdpSessionTunnelParts {
            local_addr,
            peer_addr,
            kind,
            codec,
            session_recv_rx: incoming.into_inner(),
            session_send_tx: outgoing.into_inner(),
            closed,
            cleanup: _cleanup,
        }
    }
}

pub(crate) struct UdpSessionTunnelParts {
    pub(crate) local_addr: SocketAddr,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) kind: UdpSessionKind,
    pub(crate) codec: UdpSessionCodec,
    pub(crate) session_recv_rx: RingSocketReceiver<UdpSessionDatagram>,
    pub(crate) session_send_tx: RingSocketSender<UdpSessionOutbound>,
    pub(crate) closed: watch::Receiver<bool>,
    pub(crate) cleanup: UdpSessionCleanup,
}

#[async_trait]
impl UdpSessionSocket for UdpSession {
    fn kind(&self) -> UdpSessionKind {
        self.kind
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }

    async fn send(&self, data: &[u8]) -> std::io::Result<usize> {
        self.codec.validate_payload(data)?;
        let mut closed = self.closed.clone();
        if *closed.borrow() {
            return Err(udp_session_closed_error());
        }
        let (completion, sent) = oneshot::channel();
        let outbound = UdpSessionOutbound::Datagram {
            payload: BytesMut::from(data),
            completion,
        };
        tokio::select! {
            biased;
            _ = closed.changed() => return Err(udp_session_closed_error()),
            ret = async {
                let mut outgoing = self.outgoing.lock().await;
                outgoing.send(outbound).await
            } => ret.map_err(ring_socket_error_to_io)?,
        }

        tokio::select! {
            biased;
            ret = sent => ret.map_err(|_| udp_session_closed_error())?,
            _ = closed.changed() => Err(udp_session_closed_error()),
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.recv_with_meta(buf).await.map(|(len, _meta)| len)
    }

    async fn recv_with_meta(&self, buf: &mut [u8]) -> std::io::Result<(usize, UdpSessionRecvMeta)> {
        let mut closed = self.closed.clone();
        if *closed.borrow() {
            return Err(udp_session_closed_error());
        }
        let mut incoming = self.incoming.lock().await;
        let payload = tokio::select! {
            biased;
            _ = closed.changed() => return Err(udp_session_closed_error()),
            payload = incoming.next() => payload
                .ok_or_else(udp_session_closed_error)?
                .map_err(ring_socket_error_to_io)?,
        };
        let len = payload.payload().len().min(buf.len());
        buf[..len].copy_from_slice(&payload.payload()[..len]);
        Ok((
            len,
            UdpSessionRecvMeta {
                dst_ip: payload.dst_ip,
            },
        ))
    }
}

pub(super) struct UdpSessionRingParts {
    pub(super) session_recv_rx: RingSocketReceiver<UdpSessionDatagram>,
    pub(super) session_recv_tx: Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
    pub(super) session_send_tx: RingSocketSender<UdpSessionOutbound>,
    pub(super) session_send_rx: RingSocketReceiver<UdpSessionOutbound>,
    pub(super) close_tx: watch::Sender<bool>,
    pub(super) close_rx: watch::Receiver<bool>,
}

pub(super) fn create_udp_session_rings() -> UdpSessionRingParts {
    let (session_recv_rx_socket, session_recv_tx_socket) =
        RingSocket::pair(UDP_SESSION_QUEUE_CAPACITY);
    let (session_send_rx_socket, session_send_tx_socket) =
        RingSocket::pair(UDP_SESSION_QUEUE_CAPACITY);
    let (session_recv_rx, _unused_session_recv_tx) = session_recv_rx_socket.split();
    let (_unused_session_recv_peer_rx, session_recv_tx) = session_recv_tx_socket.split();
    let (session_send_rx, _unused_session_send_peer_tx) = session_send_rx_socket.split();
    let (_unused_session_send_rx, session_send_tx) = session_send_tx_socket.split();
    let (close_tx, close_rx) = watch::channel(false);
    UdpSessionRingParts {
        session_recv_rx,
        session_recv_tx: Arc::new(StdMutex::new(session_recv_tx)),
        session_send_tx,
        session_send_rx,
        close_tx,
        close_rx,
    }
}

pub(super) fn udp_session_registry_entry(rings: &UdpSessionRingParts) -> UdpSessionRegistryEntry {
    UdpSessionRegistryEntry {
        incoming: rings.session_recv_tx.clone(),
        close: rings.close_tx.clone(),
    }
}

pub(super) fn close_udp_session(sessions: &UdpSessionRegistry, key: UdpSessionKey) {
    if let Some((_, entry)) = sessions.remove(&key) {
        let _ = entry.close.send(true);
    }
}

pub(super) fn close_classified_udp_session(
    classified_sessions: &ClassifiedUdpSessionRegistry,
    key: ClassifiedUdpSessionKey,
) {
    if let Some((_, entry)) = classified_sessions.remove(&key) {
        let _ = entry.close.send(true);
    }
}

pub(super) fn close_all_udp_sessions(sessions: &UdpSessionRegistry) {
    let close_senders = sessions
        .iter()
        .map(|entry| entry.value().close.clone())
        .collect::<Vec<_>>();
    for close in close_senders {
        let _ = close.send(true);
    }
    sessions.clear();
}

pub(super) fn close_all_classified_udp_sessions(
    classified_sessions: &ClassifiedUdpSessionRegistry,
) {
    let close_senders = classified_sessions
        .iter()
        .map(|entry| entry.value().close.clone())
        .collect::<Vec<_>>();
    for close in close_senders {
        let _ = close.send(true);
    }
    classified_sessions.clear();
}

fn ring_socket_error_to_io(error: crate::socket::ring::RingSocketError) -> io::Error {
    let kind = match error {
        crate::socket::ring::RingSocketError::Closed => io::ErrorKind::UnexpectedEof,
        crate::socket::ring::RingSocketError::Full => io::ErrorKind::WouldBlock,
        crate::socket::ring::RingSocketError::AlreadySplit => io::ErrorKind::Other,
    };
    io::Error::new(kind, error.to_string())
}

fn udp_session_closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "udp session closed")
}

#[derive(Debug, Clone, Copy)]
pub(super) enum UdpSessionEnqueuePolicy {
    Lossy,
    Reliable,
}

async fn forward_udp_session_to_socket<S>(
    socket: Arc<S>,
    peer_addr: SocketAddr,
    local_src_ip: Option<IpAddr>,
    codec: UdpSessionCodec,
    mut outgoing: RingSocketReceiver<UdpSessionOutbound>,
    close: UdpSessionClose,
) where
    S: VirtualUdpSocket,
{
    let mut pacing = None;
    loop {
        let Some(outbound) = outgoing.next().await else {
            break;
        };
        let outbound = match outbound {
            Ok(outbound) => outbound,
            Err(err) => {
                tracing::debug!(?err, ?peer_addr, "udp session outgoing ring closed");
                close.close();
                break;
            }
        };
        let (datagram, completion) = match outbound {
            UdpSessionOutbound::StartPacing(budget) => {
                pacing = Some(PacedWriter {
                    pacer: UdpPacer::new(budget.rate_bps),
                    budget,
                });
                continue;
            }
            UdpSessionOutbound::Datagram {
                payload,
                completion,
            } => {
                let payload_len = payload.len();
                let datagram = match codec.encode(&payload) {
                    Ok(datagram) => datagram.freeze(),
                    Err(err) => {
                        tracing::debug!(
                            ?err,
                            ?peer_addr,
                            ?codec,
                            "udp session datagram encode error"
                        );
                        let _ = completion.send(Err(err));
                        close.close();
                        break;
                    }
                };
                (datagram, Some((completion, payload_len)))
            }
            UdpSessionOutbound::TunnelPacket(packet) => {
                let datagram = match codec.encode_tunnel_packet(packet) {
                    Ok(datagram) => datagram,
                    Err(err) => {
                        tracing::debug!(?err, ?peer_addr, ?codec, "udp tunnel packet encode error");
                        close.close();
                        break;
                    }
                };
                (datagram, None)
            }
        };
        let paced = if let Some(writer) = &mut pacing {
            let cost = writer.pacer.wait(datagram.len()).await;
            Some((writer, cost))
        } else {
            None
        };
        match send_to_with_pinned_source(socket.as_ref(), &datagram, peer_addr, local_src_ip).await
        {
            Ok(_) => {
                if let Some((writer, cost)) = paced {
                    writer.pacer.sent(datagram.len(), cost);
                    writer.budget.sent(datagram.len());
                }
                if let Some((completion, payload_len)) = completion {
                    let _ = completion.send(Ok(payload_len));
                }
            }
            Err(err) => {
                tracing::debug!(?err, ?peer_addr, "udp session send error");
                if let Some((completion, _)) = completion {
                    let _ = completion.send(Err(err));
                }
                close.close();
                break;
            }
        }
    }
}

async fn close_udp_session_on_shutdown(
    mut shutdown: watch::Receiver<bool>,
    close: UdpSessionClose,
    send_task: tokio::task::AbortHandle,
    layer_guard: Arc<StdMutex<Option<Box<dyn Send + Sync>>>>,
) {
    let mut closed = close.close.subscribe();
    if !*closed.borrow() {
        if *shutdown.borrow() {
            close.close();
        } else {
            tokio::select! {
                biased;
                _ = closed.changed() => {},
                _ = shutdown.changed() => {
                    if !*closed.borrow() {
                        close.close();
                    }
                },
            }
        }
    }
    send_task.abort();
    layer_guard.lock().unwrap().take();
}

pub(super) fn dispatch_payload_to_session(
    incoming: &Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
    payload: impl Into<UdpSessionDatagram>,
    policy: UdpSessionEnqueuePolicy,
) -> bool {
    let payload = payload.into();
    let result = {
        let mut incoming = incoming.lock().unwrap();
        match policy {
            UdpSessionEnqueuePolicy::Lossy => incoming.try_send(payload),
            UdpSessionEnqueuePolicy::Reliable => incoming.force_send(payload),
        }
    };
    match result {
        Ok(()) => true,
        Err(RingSocketSendError::Full(_)) => {
            tracing::trace!(?policy, "udp session data queue full");
            true
        }
        Err(RingSocketSendError::Closed(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closed_session_cleanup_preserves_replacement_with_same_key() {
        let sessions = Arc::new(DashMap::new());
        let key = UdpSessionKey::new("127.0.0.1:12001".parse().unwrap(), 1);
        let old = create_udp_session_rings();
        sessions.insert(key, udp_session_registry_entry(&old));
        let close = UdpSessionClose::easy_tier(key, old.close_tx.clone(), sessions.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let send_task = tokio::spawn(std::future::pending::<()>());
        let mut cleanup = Box::pin(close_udp_session_on_shutdown(
            shutdown_rx,
            close.clone(),
            send_task.abort_handle(),
            Arc::new(StdMutex::new(None)),
        ));
        assert!(futures::poll!(&mut cleanup).is_pending());
        close.close();
        let replacement = create_udp_session_rings();
        sessions.insert(key, udp_session_registry_entry(&replacement));
        shutdown_tx.send(true).unwrap();
        cleanup.await;
        assert!(sessions.contains_key(&key));
        assert!(!*replacement.close_rx.borrow());
    }

    impl UdpSessionClose {
        fn signal_only(close: watch::Sender<bool>) -> Self {
            Self {
                close,
                target: UdpSessionCloseTarget::SignalOnly,
            }
        }
    }

    impl UdpSession {
        pub(crate) fn identity_standalone<S>(
            socket: Arc<S>,
            peer_addr: SocketAddr,
            kind: UdpSessionKind,
        ) -> io::Result<Self>
        where
            S: VirtualUdpSocket,
        {
            let local_addr = socket.local_addr()?;
            let rings = create_udp_session_rings();
            let (shutdown_tx, _) = watch::channel(false);
            let close = UdpSessionClose::signal_only(rings.close_tx.clone());
            let recv_socket = socket.clone();
            let recv_task = tokio::spawn(forward_identity_socket_to_udp_session(
                recv_socket,
                peer_addr,
                rings.session_recv_tx.clone(),
                shutdown_tx.subscribe(),
                close.clone(),
            ));
            let mut session = Self::new(
                socket.clone(),
                local_addr,
                peer_addr,
                None,
                kind,
                UdpSessionCodec::Identity,
                rings,
                close,
                shutdown_tx.subscribe(),
            );
            session._cleanup.shutdown = Some(shutdown_tx);
            session._cleanup.tasks.push(recv_task);
            Ok(session)
        }
    }

    async fn forward_identity_socket_to_udp_session<S>(
        socket: Arc<S>,
        peer_addr: SocketAddr,
        incoming: Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
        mut shutdown: watch::Receiver<bool>,
        close: UdpSessionClose,
    ) where
        S: VirtualUdpSocket,
    {
        let mut buf = [0u8; 65535];
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    close.close();
                    break;
                }
                ret = socket.recv_from(&mut buf) => {
                    let (len, remote_addr) = match ret {
                        Ok(ret) => ret,
                        Err(err) => {
                            tracing::debug!(?err, ?peer_addr, "identity udp session recv error");
                            close.close();
                            break;
                        }
                    };
                    if remote_addr != peer_addr {
                        continue;
                    }
                    if !dispatch_payload_to_session(
                        &incoming,
                        BytesMut::from(&buf[..len]),
                        UdpSessionEnqueuePolicy::Reliable,
                    ) {
                        close.close();
                        break;
                    }
                }
            }
        }
    }
}
