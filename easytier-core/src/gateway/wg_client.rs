//! WireGuard client tunnel seam, status tracking, and IPv4 SNAT route bridge
//! for `easytier-core`.
//!
//! Native adapters (such as `easytier`'s `boringtun` tunnel) implement
//! [`WireGuardClientHost`] and exchange raw IPv4 packets through
//! [`WireGuardClientSession`]. [`WireGuardBridgeModule`] connects that session
//! to [`PeerManagerCore`]:
//!
//! 1. Advertises non-default `allowed_ips` into EasyTier's OSPF `proxy_cidrs`
//!    (separate from host-OS `proxy_networks` so `CoreProxyModule` never
//!    hijacks traffic).
//! 2. Publishes loop-safe local TUN routes on the bridge node itself.
//! 3. Intercepts outbound IPv4 packets matching `allowed_ips` from both remote
//!    peers and the local TUN, translates their source IP to the WireGuard
//!    local tunnel address (with TCP/UDP/ICMP port/ID mapping and TCP SYN MSS
//!    clamping), and forwards them into the WireGuard tunnel.
//! 4. Translates inbound replies back to the original EasyTier peer (or
//!    responds directly to ICMP Echo requests targeting the local tunnel IP)
//!    and routes them via [`PeerManagerCore`] with `no_proxy = true`.

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, RwLock as StdRwLock,
        atomic::{AtomicI64, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use atomic_shim::AtomicU64;
use cidr::Ipv4Cidr;
use parking_lot::{Mutex as ParkingMutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{
        runtime::CoreRuntimeConfigStore,
        wireguard_client::{
            ValidatedWireGuardClientConfig, WireGuardClientConfig, WireGuardEndpoint,
            validate_wireguard_clients,
        },
    },
    packet::{PacketType, ZCPacket},
    peers::{
        NicPacketFilter, PeerPacketFilter, PeerPacketFilterResult,
        peer_manager::{PeerManagerCore, PipelineRegistrationGuard},
    },
};

/// Default bounded channel capacity for raw IPv4 packets crossing the tunnel seam.
pub const DEFAULT_WG_CLIENT_PACKET_CHANNEL_CAPACITY: usize = 256;

const IPV4_MIN_HEADER_LEN: usize = 20;
const NO_HANDSHAKE_TS: i64 = -1;

/// Lifecycle state of a WireGuard client tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireGuardClientState {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

impl WireGuardClientState {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Disconnected => 0,
            Self::Connecting => 1,
            Self::Connected => 2,
            Self::Error => 3,
        }
    }

    const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Connecting,
            2 => Self::Connected,
            3 => Self::Error,
            _ => Self::Disconnected,
        }
    }
}

/// Point-in-time status snapshot for a WireGuard client tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardClientStatus {
    pub state: WireGuardClientState,
    pub endpoint: String,
    pub resolved_endpoint: Option<SocketAddr>,
    pub local_address: cidr::Ipv4Inet,
    pub public_key: String,
    pub peer_public_key: String,
    pub allowed_ips: Vec<Ipv4Cidr>,
    pub mtu: u16,
    pub persistent_keepalive: Option<u16>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub last_handshake_unix_secs: Option<i64>,
    pub last_handshake_age_secs: Option<u64>,
    pub last_error: Option<String>,
}

/// Point-in-time status snapshot for a WireGuard client bridge connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardBridgeStatus {
    pub name: String,
    pub tunnel: WireGuardClientStatus,
    pub advertised_cidrs: Vec<Ipv4Cidr>,
    pub local_tun_cidrs: Vec<Ipv4Cidr>,
}

/// Lock-free hot-path metrics and state tracker shared between a WireGuard
/// client tunnel implementation and its consumers.
pub struct WireGuardClientStatusTracker {
    endpoint: String,
    local_address: cidr::Ipv4Inet,
    public_key: String,
    peer_public_key: String,
    allowed_ips: Vec<Ipv4Cidr>,
    mtu: u16,
    persistent_keepalive: Option<u16>,
    state: AtomicU8,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    last_handshake_unix_secs: AtomicI64,
    resolved_endpoint: RwLock<Option<SocketAddr>>,
    last_error: RwLock<Option<String>>,
}

impl fmt::Debug for WireGuardClientStatusTracker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardClientStatusTracker")
            .field("state", &self.state())
            .field("endpoint", &self.endpoint)
            .field("resolved_endpoint", &*self.resolved_endpoint.read())
            .field("local_address", &self.local_address)
            .finish_non_exhaustive()
    }
}

impl WireGuardClientStatusTracker {
    pub fn new(config: &ValidatedWireGuardClientConfig) -> Arc<Self> {
        let initial_resolved = match config.endpoint {
            WireGuardEndpoint::SocketAddr(addr) => Some(addr),
            WireGuardEndpoint::HostPort { .. } => None,
        };
        Arc::new(Self {
            endpoint: config.endpoint_raw.clone(),
            local_address: config.address,
            public_key: config.public_key_base64(),
            peer_public_key: config.peer_public_key_base64(),
            allowed_ips: config.allowed_ips.clone(),
            mtu: config.mtu,
            persistent_keepalive: config.persistent_keepalive,
            state: AtomicU8::new(WireGuardClientState::Connecting.to_u8()),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            last_handshake_unix_secs: AtomicI64::new(NO_HANDSHAKE_TS),
            resolved_endpoint: RwLock::new(initial_resolved),
            last_error: RwLock::new(None),
        })
    }

    pub fn state(&self) -> WireGuardClientState {
        WireGuardClientState::from_u8(self.state.load(Ordering::Relaxed))
    }

    pub fn set_state(&self, state: WireGuardClientState) {
        self.state.store(state.to_u8(), Ordering::Relaxed);
        if state == WireGuardClientState::Connected {
            *self.last_error.write() = None;
        }
    }

    pub fn set_resolved_endpoint(&self, endpoint: Option<SocketAddr>) {
        *self.resolved_endpoint.write() = endpoint;
    }

    pub fn record_handshake_now(&self) {
        self.record_handshake_at(chrono::Utc::now().timestamp());
    }

    pub fn record_handshake_at(&self, unix_secs: i64) {
        self.last_handshake_unix_secs
            .store(unix_secs.max(0), Ordering::Relaxed);
    }

    pub fn record_tx(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rx(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_error(&self, error: Option<String>) {
        *self.last_error.write() = error;
    }

    pub fn snapshot(&self) -> WireGuardClientStatus {
        self.snapshot_at(chrono::Utc::now().timestamp())
    }

    pub(crate) fn snapshot_at(&self, now_unix_secs: i64) -> WireGuardClientStatus {
        let last_handshake = match self.last_handshake_unix_secs.load(Ordering::Relaxed) {
            ts if ts >= 0 => Some(ts),
            _ => None,
        };
        let last_handshake_age_secs =
            last_handshake.map(|ts| now_unix_secs.saturating_sub(ts).max(0) as u64);

        WireGuardClientStatus {
            state: self.state(),
            endpoint: self.endpoint.clone(),
            resolved_endpoint: *self.resolved_endpoint.read(),
            local_address: self.local_address,
            public_key: self.public_key.clone(),
            peer_public_key: self.peer_public_key.clone(),
            allowed_ips: self.allowed_ips.clone(),
            mtu: self.mtu,
            persistent_keepalive: self.persistent_keepalive,
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            last_handshake_unix_secs: last_handshake,
            last_handshake_age_secs,
            last_error: self.last_error.read().clone(),
        }
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Raw IPv4 packet I/O handle for a running WireGuard client tunnel.
///
/// Dropping this handle cancels the underlying tunnel task.
pub struct WireGuardClientSession {
    pub outbound: mpsc::Sender<Vec<u8>>,
    pub inbound: mpsc::Receiver<Vec<u8>>,
    status: Arc<WireGuardClientStatusTracker>,
    cancel: CancelOnDrop,
}

impl fmt::Debug for WireGuardClientSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardClientSession")
            .field("status", &self.status)
            .field("stopped", &self.is_stopped())
            .finish_non_exhaustive()
    }
}

impl WireGuardClientSession {
    pub fn new(
        outbound: mpsc::Sender<Vec<u8>>,
        inbound: mpsc::Receiver<Vec<u8>>,
        status: Arc<WireGuardClientStatusTracker>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            outbound,
            inbound,
            status,
            cancel: CancelOnDrop(cancel),
        }
    }

    pub fn status(&self) -> WireGuardClientStatus {
        self.status.snapshot()
    }

    pub fn stop(&self) {
        self.cancel.0.cancel();
    }

    pub fn is_stopped(&self) -> bool {
        self.cancel.0.is_cancelled()
    }
}

/// Host adapter seam implemented by native WireGuard client tunnel providers.
#[async_trait]
pub trait WireGuardClientHost: Send + Sync + 'static {
    /// Starts a WireGuard client tunnel for `config` and returns its packet
    /// I/O channels and lifecycle handle.
    async fn start(
        &self,
        config: ValidatedWireGuardClientConfig,
    ) -> anyhow::Result<WireGuardClientSession>;

    fn name(&self) -> &'static str {
        "wireguard-client"
    }
}

struct ActiveConnection {
    matcher: AllowedIpv4Matcher,
    snat: Arc<ParkingMutex<Ipv4SnatTable>>,
    outbound: mpsc::Sender<Vec<u8>>,
    tracker: Arc<WireGuardClientStatusTracker>,
}

struct RunningConnection {
    config: ValidatedWireGuardClientConfig,
    cancel: CancellationToken,
    _session_cancel: CancelOnDrop,
    active: Arc<ActiveConnection>,
    advertised_cidrs: Vec<Ipv4Cidr>,
    local_tun_cidrs: Vec<Ipv4Cidr>,
    tasks: JoinSet<()>,
}

impl RunningConnection {
    async fn stop(mut self) {
        self.cancel.cancel();
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

struct BridgeSnapshotEntry {
    name: String,
    tracker: Arc<WireGuardClientStatusTracker>,
    advertised_cidrs: Vec<Ipv4Cidr>,
    local_tun_cidrs: Vec<Ipv4Cidr>,
}

struct BridgeRuntime {
    connections: BTreeMap<String, RunningConnection>,
    peer_filter_guard: Option<PipelineRegistrationGuard>,
    nic_filter_guard: Option<PipelineRegistrationGuard>,
}

/// Core-owned multi-connection WireGuard client bridge runtime module.
pub struct WireGuardBridgeModule {
    operation: Mutex<()>,
    peer_manager: Arc<PeerManagerCore>,
    runtime_config: CoreRuntimeConfigStore,
    configs: StdRwLock<Vec<ValidatedWireGuardClientConfig>>,
    host: Option<Arc<dyn WireGuardClientHost>>,
    active_connections: Arc<RwLock<Vec<Arc<ActiveConnection>>>>,
    snapshot_state: StdRwLock<Vec<BridgeSnapshotEntry>>,
    runtime: Mutex<BridgeRuntime>,
}

impl WireGuardBridgeModule {
    pub fn new(
        peer_manager: Arc<PeerManagerCore>,
        runtime_config: CoreRuntimeConfigStore,
        configs: Vec<WireGuardClientConfig>,
        host: Option<Arc<dyn WireGuardClientHost>>,
    ) -> anyhow::Result<Arc<Self>> {
        let validated = validate_wireguard_clients(&configs)?;
        Ok(Arc::new(Self {
            operation: Mutex::new(()),
            peer_manager,
            runtime_config,
            configs: StdRwLock::new(validated),
            host,
            active_connections: Arc::new(RwLock::new(Vec::new())),
            snapshot_state: StdRwLock::new(Vec::new()),
            runtime: Mutex::new(BridgeRuntime {
                connections: BTreeMap::new(),
                peer_filter_guard: None,
                nic_filter_guard: None,
            }),
        }))
    }

    /// Returns point-in-time status snapshots for all running WireGuard client connections.
    pub fn statuses(&self) -> Vec<WireGuardBridgeStatus> {
        self.snapshot_state
            .read()
            .unwrap()
            .iter()
            .map(|entry| WireGuardBridgeStatus {
                name: entry.name.clone(),
                tunnel: entry.tracker.snapshot(),
                advertised_cidrs: entry.advertised_cidrs.clone(),
                local_tun_cidrs: entry.local_tun_cidrs.clone(),
            })
            .collect()
    }

    /// Starts all configured WireGuard client tunnels, installs shared packet
    /// filters, and advertises non-default `allowed_ips` across the mesh.
    pub async fn start(&self) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        let desired = self.configs.read().unwrap().clone();
        if desired.is_empty() {
            return Ok(());
        }
        self.reconcile_locked(desired).await
    }

    /// Replaces the configured WireGuard client set at runtime without
    /// restarting the EasyTier instance. Untouched connections keep their
    /// established handshakes and SNAT state intact.
    pub async fn update_configs(&self, configs: Vec<WireGuardClientConfig>) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        let validated = validate_wireguard_clients(&configs)?;
        if !validated.is_empty() && self.host.is_none() {
            anyhow::bail!("WireGuard client is configured but no host adapter exists");
        }
        let previous = self.configs.read().unwrap().clone();
        if let Err(error) = self.reconcile_locked(validated.clone()).await {
            let _ = self.reconcile_locked(previous).await;
            return Err(error);
        }
        *self.configs.write().unwrap() = validated;
        Ok(())
    }

    /// Stops all WireGuard client bridges, withdraws advertised routes, removes
    /// packet filters, and cancels underlying tunnel sessions.
    pub async fn stop(&self) {
        let _operation = self.operation.lock().await;
        self.stop_locked().await;
    }

    async fn reconcile_locked(
        &self,
        desired: Vec<ValidatedWireGuardClientConfig>,
    ) -> anyhow::Result<()> {
        if !desired.is_empty() && self.host.is_none() {
            anyhow::bail!("WireGuard client is configured but no host adapter exists");
        }

        let desired_map: BTreeMap<String, ValidatedWireGuardClientConfig> = desired
            .into_iter()
            .map(|cfg| (cfg.name.clone(), cfg))
            .collect();

        let mut runtime = self.runtime.lock().await;

        // 1. Stop removed or changed connections.
        let to_stop: Vec<String> = runtime
            .connections
            .iter()
            .filter_map(|(name, running)| match desired_map.get(name) {
                Some(next) if next == &running.config && !running.cancel.is_cancelled() => None,
                _ => Some(name.clone()),
            })
            .collect();
        for name in to_stop {
            if let Some(removed) = runtime.connections.remove(&name) {
                removed.stop().await;
            }
        }

        // 2. Start added or changed connections.
        for (name, config) in desired_map {
            if runtime.connections.contains_key(&name) {
                continue;
            }
            let started = self.start_connection(config).await?;
            runtime.connections.insert(name, started);
        }

        // 3. Ensure packet filters are installed iff at least one connection is active.
        if runtime.connections.is_empty() {
            if let Some(guard) = runtime.peer_filter_guard.take() {
                guard.close();
            }
            if let Some(guard) = runtime.nic_filter_guard.take() {
                guard.close();
            }
        } else if runtime.peer_filter_guard.is_none() {
            let filter = || {
                Box::new(WireGuardPacketFilter {
                    connections: self.active_connections.clone(),
                    peer_manager: self.peer_manager.clone(),
                    runtime_config: self.runtime_config.clone(),
                })
            };
            runtime.peer_filter_guard = Some(
                self.peer_manager
                    .add_managed_packet_process_pipeline(filter())
                    .await,
            );
            runtime.nic_filter_guard = Some(
                self.peer_manager
                    .add_managed_nic_packet_process_pipeline(filter())
                    .await,
            );
        }

        self.publish_runtime_state(&runtime);
        Ok(())
    }

    async fn start_connection(
        &self,
        config: ValidatedWireGuardClientConfig,
    ) -> anyhow::Result<RunningConnection> {
        let host = self.host.as_ref().ok_or_else(|| {
            anyhow::anyhow!("WireGuard client is configured but no host adapter exists")
        })?;
        let session = host.start(config.clone()).await?;
        let initial_resolved = session.status().resolved_endpoint;
        let WireGuardClientSession {
            outbound,
            mut inbound,
            status: tracker,
            cancel: session_cancel,
        } = session;

        let all_allowed = dedup_cidrs(&config.allowed_ips);
        // Never advertise 0.0.0.0/0 into OSPF proxy_cidrs: OSPF treats local
        // proxy CIDRs as supersets that suppress more-specific remote CIDRs,
        // and advertising a default route would hijack peers' internet traffic.
        let advertised_cidrs: Vec<Ipv4Cidr> = all_allowed
            .iter()
            .copied()
            .filter(|cidr| cidr.network_length() > 0)
            .collect();
        let local_tun_cidrs =
            compute_local_tun_cidrs(&all_allowed, &config.endpoint, initial_resolved);

        let wg_local_ip = config.local_ipv4();
        let mss_limit = config.mtu.saturating_sub(40).max(536);
        let matcher = AllowedIpv4Matcher {
            wg_local_ip,
            allowed_ips: all_allowed,
        };
        let snat = Arc::new(ParkingMutex::new(Ipv4SnatTable::new(
            wg_local_ip,
            mss_limit,
        )));
        let active = Arc::new(ActiveConnection {
            matcher,
            snat: snat.clone(),
            outbound: outbound.clone(),
            tracker: tracker.clone(),
        });

        let cancel = CancellationToken::new();
        let mut tasks = JoinSet::new();
        {
            let peer_manager = self.peer_manager.clone();
            let runtime_config = self.runtime_config.clone();
            let cancel = cancel.clone();
            let active_for_inbound = active.clone();
            tasks.spawn(async move {
                loop {
                    let mut pkt = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        pkt = inbound.recv() => match pkt {
                            Some(pkt) => pkt,
                            None => {
                                tracing::debug!("WireGuard client inbound channel closed");
                                break;
                            }
                        }
                    };

                    let Some((src_ip, _, _, total_len)) = parse_ipv4_meta(&pkt) else {
                        tracing::trace!("dropping invalid inbound WireGuard IPv4 packet");
                        continue;
                    };
                    if !active_for_inbound.matcher.allows_inbound_src(src_ip) {
                        tracing::trace!(
                            %src_ip,
                            "dropping inbound WireGuard packet outside allowed_ips"
                        );
                        continue;
                    }
                    pkt.truncate(total_len);

                    let dst_ip = match active_for_inbound
                        .snat
                        .lock()
                        .translate_inbound(&mut pkt, Instant::now())
                    {
                        InboundAction::ForwardToEasyTier(dst_ip) => dst_ip,
                        InboundAction::ReplyToTunnel => {
                            let _ = active_for_inbound.outbound.try_send(pkt);
                            continue;
                        }
                        InboundAction::Drop => {
                            tracing::trace!(
                                "dropping inbound WireGuard packet with no matching SNAT entry"
                            );
                            continue;
                        }
                    };

                    forward_to_easytier_peer(&peer_manager, &runtime_config, dst_ip, &pkt).await;
                }
            });
        }

        tracing::info!(
            name = %config.name,
            endpoint = %config.endpoint_raw,
            local_address = %config.address,
            ?advertised_cidrs,
            ?local_tun_cidrs,
            "WireGuard client bridge started"
        );

        Ok(RunningConnection {
            config,
            cancel,
            _session_cancel: session_cancel,
            active,
            advertised_cidrs,
            local_tun_cidrs,
            tasks,
        })
    }

    fn publish_runtime_state(&self, runtime: &BridgeRuntime) {
        let mut active_list = Vec::with_capacity(runtime.connections.len());
        let mut snapshots = Vec::with_capacity(runtime.connections.len());
        let mut advertised = Vec::new();
        let mut local_tun = Vec::new();

        for (name, conn) in &runtime.connections {
            active_list.push(conn.active.clone());
            snapshots.push(BridgeSnapshotEntry {
                name: name.clone(),
                tracker: conn.active.tracker.clone(),
                advertised_cidrs: conn.advertised_cidrs.clone(),
                local_tun_cidrs: conn.local_tun_cidrs.clone(),
            });
            for cidr in &conn.advertised_cidrs {
                if !advertised.contains(cidr) {
                    advertised.push(*cidr);
                }
            }
            for cidr in &conn.local_tun_cidrs {
                if !local_tun.contains(cidr) {
                    local_tun.push(*cidr);
                }
            }
        }

        *self.active_connections.write() = active_list;
        *self.snapshot_state.write().unwrap() = snapshots;
        self.runtime_config
            .set_wg_bridge_routes(advertised, local_tun);
    }

    async fn stop_locked(&self) {
        self.runtime_config
            .set_wg_bridge_routes(Vec::new(), Vec::new());
        self.active_connections.write().clear();
        self.snapshot_state.write().unwrap().clear();

        let mut runtime = self.runtime.lock().await;
        if let Some(guard) = runtime.peer_filter_guard.take() {
            guard.close();
        }
        if let Some(guard) = runtime.nic_filter_guard.take() {
            guard.close();
        }
        let connections = std::mem::take(&mut runtime.connections);
        for (_, conn) in connections {
            conn.stop().await;
        }
    }
}

struct AllowedIpv4Matcher {
    wg_local_ip: Ipv4Addr,
    allowed_ips: Vec<Ipv4Cidr>,
}

impl AllowedIpv4Matcher {
    fn longest_match_prefix_len(&self, dst_ip: Ipv4Addr) -> Option<u8> {
        if dst_ip == self.wg_local_ip {
            return None;
        }
        self.allowed_ips
            .iter()
            .filter(|cidr| cidr.contains(&dst_ip))
            .map(|cidr| cidr.network_length())
            .max()
    }

    fn allows_inbound_src(&self, src_ip: Ipv4Addr) -> bool {
        self.allowed_ips.iter().any(|cidr| cidr.contains(&src_ip))
    }
}

async fn forward_to_easytier_peer(
    peer_manager: &PeerManagerCore,
    runtime_config: &CoreRuntimeConfigStore,
    dst_ip: Ipv4Addr,
    pkt: &[u8],
) {
    let (dst_peers, _) = peer_manager.get_msg_dst_peer_ipv4(&dst_ip).await;
    if dst_peers.is_empty() {
        tracing::trace!(
            %dst_ip,
            "dropping WireGuard packet with no EasyTier route"
        );
        return;
    }

    let my_peer_id = peer_manager.my_peer_id();
    let latency_first = {
        let snap = runtime_config.snapshot();
        snap.peer.flags.latency_first && !snap.peer.flags.p2p_only
    };

    for dst_peer_id in dst_peers {
        let mut zc = ZCPacket::new_with_payload(pkt);
        zc.fill_peer_manager_hdr(my_peer_id, dst_peer_id, PacketType::Data as u8);
        if let Some(hdr) = zc.mut_peer_manager_header() {
            hdr.set_no_proxy(true);
            hdr.set_latency_first(latency_first);
        }
        if let Err(error) = peer_manager.send_msg_for_proxy(zc, dst_peer_id).await {
            tracing::debug!(
                ?error,
                dst_peer_id,
                "failed to forward WireGuard packet to EasyTier peer"
            );
        }
    }
}

struct WireGuardPacketFilter {
    connections: Arc<RwLock<Vec<Arc<ActiveConnection>>>>,
    peer_manager: Arc<PeerManagerCore>,
    runtime_config: CoreRuntimeConfigStore,
}

impl WireGuardPacketFilter {
    async fn forward_if_matched(&self, payload: &[u8]) -> bool {
        let Some((src_ip, dst_ip, ihl, total_len)) = parse_ipv4_meta(payload) else {
            return false;
        };

        let (local_match, best_route) = {
            let conns = self.connections.read();
            let local_match = conns
                .iter()
                .find(|conn| conn.matcher.wg_local_ip == dst_ip)
                .cloned();
            let best_route = if local_match.is_none() {
                conns
                    .iter()
                    .filter_map(|conn| {
                        conn.matcher
                            .longest_match_prefix_len(dst_ip)
                            .map(|prefix_len| (prefix_len, conn.clone()))
                    })
                    .max_by_key(|(prefix_len, _)| *prefix_len)
                    .map(|(_, conn)| conn)
            } else {
                None
            };
            (local_match, best_route)
        };

        if let Some(conn) = local_match {
            // Answer ICMP Echo Requests targeting our WireGuard local tunnel IP
            // only while that tunnel's handshake is Connected, giving EasyTier
            // nodes and the bridge host a reliable liveness check.
            if conn.tracker.state() == WireGuardClientState::Connected
                && payload[9] == 1
                && total_len >= ihl + 8
                && payload[ihl] == 8
            {
                let mut reply = payload[..total_len].to_vec();
                reply[12..16].copy_from_slice(&dst_ip.octets());
                reply[16..20].copy_from_slice(&src_ip.octets());
                reply[ihl] = 0; // Echo Reply
                recompute_ipv4_checksum(&mut reply[..ihl]);
                recompute_icmp_checksum(&mut reply[ihl..]);
                forward_to_easytier_peer(&self.peer_manager, &self.runtime_config, src_ip, &reply)
                    .await;
            }
            return true;
        }

        let Some(conn) = best_route else {
            return false;
        };
        let mut pkt = payload[..total_len].to_vec();
        if !conn
            .snat
            .lock()
            .translate_outbound(&mut pkt, Instant::now())
        {
            return true;
        }
        if let Err(error) = conn.outbound.try_send(pkt) {
            tracing::trace!(
                ?error,
                "dropping outbound WireGuard packet because tunnel channel is unavailable"
            );
        }
        true
    }
}

const SNAT_PORT_MIN: u16 = 32_768;
const SNAT_PORT_MAX: u16 = 61_000;
const SNAT_MAX_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SnatProto {
    Icmp,
    Tcp,
    Udp,
}

impl SnatProto {
    fn from_ip_proto(proto: u8) -> Option<Self> {
        match proto {
            1 => Some(Self::Icmp),
            6 => Some(Self::Tcp),
            17 => Some(Self::Udp),
            _ => None,
        }
    }

    fn timeout(self) -> Duration {
        match self {
            Self::Icmp => Duration::from_secs(30),
            Self::Udp => Duration::from_secs(120),
            Self::Tcp => Duration::from_secs(600),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SnatFlow {
    proto: SnatProto,
    src_ip: Ipv4Addr,
    src_id: u16,
}

#[derive(Debug, Clone, Copy)]
struct SnatEntry {
    orig: SnatFlow,
    last_seen: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundAction {
    ForwardToEasyTier(Ipv4Addr),
    ReplyToTunnel,
    Drop,
}

struct Ipv4SnatTable {
    wg_local_ip: Ipv4Addr,
    mss_limit: u16,
    next_id: u16,
    forward: HashMap<SnatFlow, u16>,
    reverse: HashMap<(SnatProto, u16), SnatEntry>,
}

impl Ipv4SnatTable {
    fn new(wg_local_ip: Ipv4Addr, mss_limit: u16) -> Self {
        Self {
            wg_local_ip,
            mss_limit,
            next_id: SNAT_PORT_MIN,
            forward: HashMap::new(),
            reverse: HashMap::new(),
        }
    }

    fn get_or_insert(&mut self, orig: SnatFlow, now: Instant) -> Option<u16> {
        if let Some(&mapped_id) = self.forward.get(&orig)
            && let Some(entry) = self.reverse.get_mut(&(orig.proto, mapped_id))
        {
            entry.last_seen = now;
            return Some(mapped_id);
        }

        if self.reverse.len() >= SNAT_MAX_ENTRIES {
            self.prune_expired(now);
            if self.reverse.len() >= SNAT_MAX_ENTRIES {
                self.evict_oldest();
            }
        }

        let span = usize::from(SNAT_PORT_MAX - SNAT_PORT_MIN) + 1;
        for _ in 0..span {
            let candidate = self.next_id;
            self.next_id = if candidate >= SNAT_PORT_MAX {
                SNAT_PORT_MIN
            } else {
                candidate + 1
            };
            if !self.reverse.contains_key(&(orig.proto, candidate)) {
                self.forward.insert(orig, candidate);
                self.reverse.insert(
                    (orig.proto, candidate),
                    SnatEntry {
                        orig,
                        last_seen: now,
                    },
                );
                return Some(candidate);
            }
        }
        None
    }

    fn lookup_reverse(
        &mut self,
        proto: SnatProto,
        mapped_id: u16,
        now: Instant,
    ) -> Option<SnatFlow> {
        let key = (proto, mapped_id);
        let entry = self.reverse.get_mut(&key)?;
        if now.saturating_duration_since(entry.last_seen) > proto.timeout() {
            let expired = self.reverse.remove(&key);
            if let Some(expired) = expired {
                self.forward.remove(&expired.orig);
            }
            return None;
        }
        entry.last_seen = now;
        Some(entry.orig)
    }

    fn prune_expired(&mut self, now: Instant) {
        let expired_keys: Vec<(SnatProto, u16)> = self
            .reverse
            .iter()
            .filter_map(|(&key, entry)| {
                (now.saturating_duration_since(entry.last_seen) > key.0.timeout()).then_some(key)
            })
            .collect();
        for key in expired_keys {
            if let Some(entry) = self.reverse.remove(&key) {
                self.forward.remove(&entry.orig);
            }
        }
    }

    fn evict_oldest(&mut self) {
        if let Some((&oldest_key, _)) = self.reverse.iter().min_by_key(|(_, e)| e.last_seen)
            && let Some(entry) = self.reverse.remove(&oldest_key)
        {
            self.forward.remove(&entry.orig);
        }
    }

    fn translate_outbound(&mut self, pkt: &mut [u8], now: Instant) -> bool {
        let Some((src_ip, dst_ip, ihl, total_len)) = parse_ipv4_meta(pkt) else {
            return false;
        };
        if src_ip == self.wg_local_ip {
            return true;
        }
        let pkt = &mut pkt[..total_len];
        let proto = pkt[9];
        match proto {
            6 => {
                if total_len < ihl + 20 {
                    return false;
                }
                let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let Some(mapped_port) = self.get_or_insert(
                    SnatFlow {
                        proto: SnatProto::Tcp,
                        src_ip,
                        src_id: src_port,
                    },
                    now,
                ) else {
                    return false;
                };
                pkt[12..16].copy_from_slice(&self.wg_local_ip.octets());
                pkt[ihl..ihl + 2].copy_from_slice(&mapped_port.to_be_bytes());
                clamp_tcp_syn_mss(&mut pkt[ihl..], self.mss_limit);
                recompute_ipv4_checksum(&mut pkt[..ihl]);
                recompute_l4_checksum(self.wg_local_ip, dst_ip, 6, &mut pkt[ihl..]);
                true
            }
            17 => {
                if total_len < ihl + 8 {
                    return false;
                }
                let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let Some(mapped_port) = self.get_or_insert(
                    SnatFlow {
                        proto: SnatProto::Udp,
                        src_ip,
                        src_id: src_port,
                    },
                    now,
                ) else {
                    return false;
                };
                pkt[12..16].copy_from_slice(&self.wg_local_ip.octets());
                pkt[ihl..ihl + 2].copy_from_slice(&mapped_port.to_be_bytes());
                recompute_ipv4_checksum(&mut pkt[..ihl]);
                if pkt[ihl + 6] != 0 || pkt[ihl + 7] != 0 {
                    recompute_l4_checksum(self.wg_local_ip, dst_ip, 17, &mut pkt[ihl..]);
                }
                true
            }
            1 => {
                if total_len < ihl + 8 || pkt[ihl] != 8 {
                    return false;
                }
                let echo_id = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
                let Some(mapped_id) = self.get_or_insert(
                    SnatFlow {
                        proto: SnatProto::Icmp,
                        src_ip,
                        src_id: echo_id,
                    },
                    now,
                ) else {
                    return false;
                };
                pkt[12..16].copy_from_slice(&self.wg_local_ip.octets());
                pkt[ihl + 4..ihl + 6].copy_from_slice(&mapped_id.to_be_bytes());
                recompute_ipv4_checksum(&mut pkt[..ihl]);
                recompute_icmp_checksum(&mut pkt[ihl..]);
                true
            }
            _ => false,
        }
    }

    fn translate_inbound(&mut self, pkt: &mut [u8], now: Instant) -> InboundAction {
        let Some((src_ip, dst_ip, ihl, total_len)) = parse_ipv4_meta(pkt) else {
            return InboundAction::Drop;
        };
        if dst_ip != self.wg_local_ip {
            // Direct L3 return packet (e.g. self-hosted WG server with EasyTier return route).
            return InboundAction::ForwardToEasyTier(dst_ip);
        }

        let pkt = &mut pkt[..total_len];
        match pkt[9] {
            6 => {
                if total_len < ihl + 20 {
                    return InboundAction::Drop;
                }
                let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let Some(orig) = self.lookup_reverse(SnatProto::Tcp, dst_port, now) else {
                    return InboundAction::Drop;
                };
                pkt[16..20].copy_from_slice(&orig.src_ip.octets());
                pkt[ihl + 2..ihl + 4].copy_from_slice(&orig.src_id.to_be_bytes());
                recompute_ipv4_checksum(&mut pkt[..ihl]);
                recompute_l4_checksum(src_ip, orig.src_ip, 6, &mut pkt[ihl..]);
                InboundAction::ForwardToEasyTier(orig.src_ip)
            }
            17 => {
                if total_len < ihl + 8 {
                    return InboundAction::Drop;
                }
                let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let Some(orig) = self.lookup_reverse(SnatProto::Udp, dst_port, now) else {
                    return InboundAction::Drop;
                };
                pkt[16..20].copy_from_slice(&orig.src_ip.octets());
                pkt[ihl + 2..ihl + 4].copy_from_slice(&orig.src_id.to_be_bytes());
                recompute_ipv4_checksum(&mut pkt[..ihl]);
                if pkt[ihl + 6] != 0 || pkt[ihl + 7] != 0 {
                    recompute_l4_checksum(src_ip, orig.src_ip, 17, &mut pkt[ihl..]);
                }
                InboundAction::ForwardToEasyTier(orig.src_ip)
            }
            1 => {
                if total_len < ihl + 8 {
                    return InboundAction::Drop;
                }
                match pkt[ihl] {
                    8 => {
                        // Direct ICMP Echo Request targeting our WireGuard local IP: reply in-place.
                        pkt[12..16].copy_from_slice(&dst_ip.octets());
                        pkt[16..20].copy_from_slice(&src_ip.octets());
                        pkt[ihl] = 0; // Echo Reply
                        recompute_ipv4_checksum(&mut pkt[..ihl]);
                        recompute_icmp_checksum(&mut pkt[ihl..]);
                        InboundAction::ReplyToTunnel
                    }
                    0 => {
                        let echo_id = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
                        let Some(orig) = self.lookup_reverse(SnatProto::Icmp, echo_id, now) else {
                            return InboundAction::Drop;
                        };
                        pkt[16..20].copy_from_slice(&orig.src_ip.octets());
                        pkt[ihl + 4..ihl + 6].copy_from_slice(&orig.src_id.to_be_bytes());
                        recompute_ipv4_checksum(&mut pkt[..ihl]);
                        recompute_icmp_checksum(&mut pkt[ihl..]);
                        InboundAction::ForwardToEasyTier(orig.src_ip)
                    }
                    3 | 11 | 12 => {
                        // ICMP error carrying an embedded original IPv4 header + 8 bytes of L4.
                        let inner_off = ihl + 8;
                        if total_len < inner_off + IPV4_MIN_HEADER_LEN {
                            return InboundAction::Drop;
                        }
                        let inner_ver = pkt[inner_off] >> 4;
                        let inner_ihl = usize::from(pkt[inner_off] & 0x0f) * 4;
                        if inner_ver != 4
                            || inner_ihl < IPV4_MIN_HEADER_LEN
                            || total_len < inner_off + inner_ihl + 8
                        {
                            return InboundAction::Drop;
                        }
                        let Some(inner_proto) = SnatProto::from_ip_proto(pkt[inner_off + 9]) else {
                            return InboundAction::Drop;
                        };
                        let inner_l4 = inner_off + inner_ihl;
                        let mapped_id = match inner_proto {
                            SnatProto::Tcp | SnatProto::Udp => {
                                u16::from_be_bytes([pkt[inner_l4], pkt[inner_l4 + 1]])
                            }
                            SnatProto::Icmp => {
                                u16::from_be_bytes([pkt[inner_l4 + 4], pkt[inner_l4 + 5]])
                            }
                        };
                        let Some(orig) = self.lookup_reverse(inner_proto, mapped_id, now) else {
                            return InboundAction::Drop;
                        };
                        pkt[16..20].copy_from_slice(&orig.src_ip.octets());
                        pkt[inner_off + 12..inner_off + 16].copy_from_slice(&orig.src_ip.octets());
                        match inner_proto {
                            SnatProto::Tcp | SnatProto::Udp => {
                                pkt[inner_l4..inner_l4 + 2]
                                    .copy_from_slice(&orig.src_id.to_be_bytes());
                            }
                            SnatProto::Icmp => {
                                pkt[inner_l4 + 4..inner_l4 + 6]
                                    .copy_from_slice(&orig.src_id.to_be_bytes());
                            }
                        }
                        recompute_ipv4_checksum(&mut pkt[inner_off..inner_off + inner_ihl]);
                        recompute_ipv4_checksum(&mut pkt[..ihl]);
                        recompute_icmp_checksum(&mut pkt[ihl..]);
                        InboundAction::ForwardToEasyTier(orig.src_ip)
                    }
                    _ => InboundAction::Drop,
                }
            }
            _ => InboundAction::Drop,
        }
    }
}

fn parse_ipv4_meta(payload: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, usize, usize)> {
    if payload.len() < IPV4_MIN_HEADER_LEN || (payload[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(payload[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > payload.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if total_len < ihl || total_len > payload.len() {
        return None;
    }
    Some((
        Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]),
        Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]),
        ihl,
        total_len,
    ))
}

fn clamp_tcp_syn_mss(tcp: &mut [u8], mss_limit: u16) {
    if tcp.len() < 20 || (tcp[13] & 0x02) == 0 {
        return;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset <= 20 || data_offset > tcp.len() {
        return;
    }
    let mut i = 20;
    while i < data_offset {
        match tcp[i] {
            0 => break,
            1 => i += 1,
            2 if i + 4 <= data_offset && tcp[i + 1] == 4 => {
                let current = u16::from_be_bytes([tcp[i + 2], tcp[i + 3]]);
                if current > mss_limit {
                    tcp[i + 2..i + 4].copy_from_slice(&mss_limit.to_be_bytes());
                }
                break;
            }
            _ => {
                if i + 1 >= data_offset {
                    break;
                }
                let len = usize::from(tcp[i + 1]);
                if len < 2 {
                    break;
                }
                i += len;
            }
        }
    }
}

fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&byte) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([byte, 0]));
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn recompute_ipv4_checksum(header: &mut [u8]) {
    header[10] = 0;
    header[11] = 0;
    let csum = finish_checksum(ones_complement_sum(0, header));
    header[10..12].copy_from_slice(&csum.to_be_bytes());
}

fn recompute_icmp_checksum(icmp: &mut [u8]) {
    icmp[2] = 0;
    icmp[3] = 0;
    let csum = finish_checksum(ones_complement_sum(0, icmp));
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
}

fn recompute_l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &mut [u8]) {
    let csum_offset = if proto == 6 { 16 } else { 6 };
    l4[csum_offset] = 0;
    l4[csum_offset + 1] = 0;
    let mut sum = 0u32;
    sum = ones_complement_sum(sum, &src.octets());
    sum = ones_complement_sum(sum, &dst.octets());
    sum += u32::from(proto);
    sum += l4.len() as u32;
    sum = ones_complement_sum(sum, l4);
    let mut csum = finish_checksum(sum);
    if proto == 17 && csum == 0 {
        csum = 0xffff;
    }
    l4[csum_offset..csum_offset + 2].copy_from_slice(&csum.to_be_bytes());
}

#[async_trait]
impl PeerPacketFilter for WireGuardPacketFilter {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let Some(hdr) = packet.peer_manager_header() else {
            return PeerPacketFilterResult::Pass(packet);
        };
        if hdr.packet_type != PacketType::Data as u8 || hdr.is_no_proxy() {
            return PeerPacketFilterResult::Pass(packet);
        }
        if self.forward_if_matched(packet.payload()).await {
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

#[async_trait]
impl NicPacketFilter for WireGuardPacketFilter {
    async fn try_process_packet_from_nic(&self, packet: ZCPacket) -> Option<ZCPacket> {
        if self.forward_if_matched(packet.payload()).await {
            None
        } else {
            Some(packet)
        }
    }
}

fn dedup_cidrs(cidrs: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    let mut out = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        if !out.contains(cidr) {
            out.push(*cidr);
        }
    }
    out
}

/// Computes the subset of `allowed_ips` safe to install on the bridge node's
/// own local TUN interface without creating a routing loop for the outer
/// WireGuard UDP endpoint.
pub(crate) fn compute_local_tun_cidrs(
    allowed_ips: &[Ipv4Cidr],
    endpoint: &WireGuardEndpoint,
    resolved_endpoint: Option<SocketAddr>,
) -> Vec<Ipv4Cidr> {
    let endpoint_ipv4 = resolved_endpoint
        .and_then(|addr| match addr {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
        .or_else(|| match endpoint {
            WireGuardEndpoint::SocketAddr(SocketAddr::V4(v4)) => Some(*v4.ip()),
            _ => None,
        });

    dedup_cidrs(allowed_ips)
        .into_iter()
        .filter(|cidr| {
            cidr.network_length() > 0 && endpoint_ipv4.is_none_or(|ip| !cidr.contains(&ip))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};

    use super::*;

    fn validated_sample() -> ValidatedWireGuardClientConfig {
        let client_secret = x25519_dalek::StaticSecret::from([4u8; 32]);
        let server_secret = x25519_dalek::StaticSecret::from([5u8; 32]);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);

        WireGuardClientConfig {
            name: String::new(),
            enabled: Some(true),
            private_key: BASE64_STANDARD.encode(client_secret.to_bytes()),
            address: "10.77.0.2/24".parse().unwrap(),
            peer_public_key: BASE64_STANDARD.encode(server_public.as_bytes()),
            preshared_key: None,
            endpoint: "203.0.113.5:51820".to_owned(),
            allowed_ips: vec!["10.77.0.1/32".parse().unwrap()],
            persistent_keepalive: Some(20),
            mtu: Some(1400),
        }
        .validate()
        .unwrap()
    }

    #[test]
    fn tracker_updates_state_metrics_and_handshake_age() {
        let config = validated_sample();
        let tracker = WireGuardClientStatusTracker::new(&config);

        let initial = tracker.snapshot_at(1_000);
        assert_eq!(initial.state, WireGuardClientState::Connecting);
        assert_eq!(
            initial.resolved_endpoint,
            Some("203.0.113.5:51820".parse().unwrap())
        );
        assert_eq!(initial.last_handshake_unix_secs, None);
        assert_eq!(initial.last_handshake_age_secs, None);

        tracker.set_error(Some("timeout".to_owned()));
        tracker.set_state(WireGuardClientState::Error);
        assert_eq!(
            tracker.snapshot_at(1_005).last_error.as_deref(),
            Some("timeout")
        );

        tracker.record_handshake_at(1_010);
        tracker.set_state(WireGuardClientState::Connected);
        tracker.record_tx(120);
        tracker.record_tx(80);
        tracker.record_rx(64);

        let connected = tracker.snapshot_at(1_025);
        assert_eq!(connected.state, WireGuardClientState::Connected);
        assert_eq!(connected.last_error, None);
        assert_eq!(connected.last_handshake_unix_secs, Some(1_010));
        assert_eq!(connected.last_handshake_age_secs, Some(15));
        assert_eq!(connected.tx_bytes, 200);
        assert_eq!(connected.tx_packets, 2);
        assert_eq!(connected.rx_bytes, 64);
        assert_eq!(connected.rx_packets, 1);
    }

    #[test]
    fn dropping_session_cancels_tunnel_token() {
        let config = validated_sample();
        let tracker = WireGuardClientStatusTracker::new(&config);
        let cancel = CancellationToken::new();
        let (tx, _rx_out) = mpsc::channel(4);
        let (_tx_in, rx) = mpsc::channel(4);

        let session = WireGuardClientSession::new(tx, rx, tracker, cancel.clone());
        assert!(!cancel.is_cancelled());
        drop(session);
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn local_tun_cidrs_skip_default_route_and_endpoint_subnet() {
        let allowed = vec![
            "0.0.0.0/0".parse().unwrap(),
            "10.8.0.1/32".parse().unwrap(),
            "192.168.50.0/24".parse().unwrap(),
            "198.51.100.0/24".parse().unwrap(),
            "10.8.0.1/32".parse().unwrap(),
        ];
        let endpoint = WireGuardEndpoint::HostPort {
            host: "wg.example.com".to_owned(),
            port: 51820,
        };
        let resolved = Some("198.51.100.10:51820".parse().unwrap());

        let local = compute_local_tun_cidrs(&allowed, &endpoint, resolved);
        assert_eq!(
            local,
            vec![
                "10.8.0.1/32".parse().unwrap(),
                "192.168.50.0/24".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn snat_translates_icmp_udp_tcp_mss_and_replies_to_local_ping() {
        let wg_ip = Ipv4Addr::new(100, 96, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 8, 8, 88);
        let remote_ip = Ipv4Addr::new(100, 96, 0, 4);
        let mut table = Ipv4SnatTable::new(wg_ip, 1240);
        let now = Instant::now();

        // 1. Outbound TCP SYN with MSS 1460 -> SNATed to wg_ip, MSS clamped to 1240.
        let mut tcp_syn = vec![0u8; 44];
        tcp_syn[0] = 0x45;
        tcp_syn[2..4].copy_from_slice(&44u16.to_be_bytes());
        tcp_syn[8] = 64;
        tcp_syn[9] = 6;
        tcp_syn[12..16].copy_from_slice(&peer_ip.octets());
        tcp_syn[16..20].copy_from_slice(&remote_ip.octets());
        tcp_syn[20..22].copy_from_slice(&50000u16.to_be_bytes());
        tcp_syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        tcp_syn[32] = 0x60; // 24-byte TCP header
        tcp_syn[33] = 0x02; // SYN
        tcp_syn[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS=1460
        recompute_ipv4_checksum(&mut tcp_syn[..20]);
        recompute_l4_checksum(peer_ip, remote_ip, 6, &mut tcp_syn[20..]);

        assert!(table.translate_outbound(&mut tcp_syn, now));
        assert_eq!(&tcp_syn[12..16], &wg_ip.octets());
        let mapped_port = u16::from_be_bytes([tcp_syn[20], tcp_syn[21]]);
        assert_eq!(u16::from_be_bytes([tcp_syn[42], tcp_syn[43]]), 1240);
        assert_eq!(finish_checksum(ones_complement_sum(0, &tcp_syn[..20])), 0);

        // Simulated TCP SYN-ACK back from remote_ip -> wg_ip:mapped_port.
        let mut tcp_reply = tcp_syn.clone();
        tcp_reply[12..16].copy_from_slice(&remote_ip.octets());
        tcp_reply[16..20].copy_from_slice(&wg_ip.octets());
        tcp_reply[20..22].copy_from_slice(&443u16.to_be_bytes());
        tcp_reply[22..24].copy_from_slice(&mapped_port.to_be_bytes());
        recompute_ipv4_checksum(&mut tcp_reply[..20]);
        recompute_l4_checksum(remote_ip, wg_ip, 6, &mut tcp_reply[20..]);

        assert_eq!(
            table.translate_inbound(&mut tcp_reply, now),
            InboundAction::ForwardToEasyTier(peer_ip)
        );
        assert_eq!(&tcp_reply[16..20], &peer_ip.octets());
        assert_eq!(u16::from_be_bytes([tcp_reply[22], tcp_reply[23]]), 50000);

        // 2. Direct ICMP Echo Request from remote_ip -> wg_ip gets in-place reply.
        let mut ping = vec![0u8; 28];
        ping[0] = 0x45;
        ping[2..4].copy_from_slice(&28u16.to_be_bytes());
        ping[8] = 64;
        ping[9] = 1;
        ping[12..16].copy_from_slice(&remote_ip.octets());
        ping[16..20].copy_from_slice(&wg_ip.octets());
        ping[20] = 8; // Echo Request
        ping[24..26].copy_from_slice(&42u16.to_be_bytes());
        recompute_ipv4_checksum(&mut ping[..20]);
        recompute_icmp_checksum(&mut ping[20..]);

        assert_eq!(
            table.translate_inbound(&mut ping, now),
            InboundAction::ReplyToTunnel
        );
        assert_eq!(&ping[12..16], &wg_ip.octets());
        assert_eq!(&ping[16..20], &remote_ip.octets());
        assert_eq!(ping[20], 0); // Echo Reply
        assert_eq!(finish_checksum(ones_complement_sum(0, &ping[..20])), 0);
        assert_eq!(finish_checksum(ones_complement_sum(0, &ping[20..])), 0);

        // 3. Direct L3 return packet (dst != wg_ip) passes straight to EasyTier.
        let mut direct = vec![0u8; 28];
        direct[0] = 0x45;
        direct[2..4].copy_from_slice(&28u16.to_be_bytes());
        direct[8] = 64;
        direct[9] = 1;
        direct[12..16].copy_from_slice(&remote_ip.octets());
        direct[16..20].copy_from_slice(&peer_ip.octets());
        assert_eq!(
            table.translate_inbound(&mut direct, now),
            InboundAction::ForwardToEasyTier(peer_ip)
        );
    }
}
