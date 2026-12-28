use std::time::{Duration, SystemTime};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::Context;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use quanta::Instant;
use serde::{Deserialize, Serialize};
use tokio::sync::{
    Mutex, RwLock,
    mpsc::{self, UnboundedReceiver, UnboundedSender},
};
use tokio::task::JoinSet;
use url::Url;

use crate::{
    config::{
        P2pPolicyFlags, PeerId, ProxyNetworkConfig,
        peers::{
            AclRuleConfig, HostRoutingPolicy, PeerGroupIdentity, PeerRuntimeConfig,
            PeerRuntimeSnapshot,
        },
        runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
        toml::ManagedCredentialConfig,
    },
    events::CoreEventSink,
    foundation::task::ExternalTaskSignal,
    host::packet::{HostPacket, HostPacketSender},
    packet::{
        CompressorAlgo, PacketType, ZCPacket,
        compressor::{Compressor as _, DefaultCompressor},
    },
    proto::common::{Flags, PeerFeatureFlag, StunInfo, Url as ProtoUrl},
    proto::core_peer::peer::{ListPublicIpv6InfoResponse, PeerConnInfo, Route as CoreRoute},
    tunnel::{
        Tunnel, TunnelError,
        encrypt::{
            Encryptor, NullCipher, create_encryptor, derive_key_128, derive_key_256,
            validate_algorithm,
        },
    },
};

use super::{
    BoxNicPacketFilter, BoxPeerPacketFilter, PacketRecvChanReceiver, PeerConnectionOrigin,
    PeerPacketFilter, PeerPacketFilterResult, PeerPacketIngress,
    acl::AclFilter,
    conn::{
        peer_conn::{PeerConn, PeerConnId},
        peer_map::{PeerMap, direct_peer_info},
        peer_session::{ADMISSION_TIMEOUT, PeerSessionStore},
    },
    context::{
        ArcPeerContext, CorePeerContext, CorePeerContextAdapters, NetworkIdentity, PeerContext,
        PeerPacketPolicy, PeerStunInfoSource,
    },
    credential_manager::{CredentialManager, CredentialStorage},
    error::Error,
    foreign_network::client::ForeignNetworkClient,
    foreign_network::{ForeignNetworkEntryInfo, ForeignNetworkManager, ForeignNetworkRpcRegistrar},
    peer_center::instance::PeerCenterPeerManagerTrait,
    peer_rpc::{PeerRpcManager, PeerRpcManagerTransport},
    public_ipv6::{CorePublicIpv6Runtime, PublicIpv6Runtime},
    recv_packet_envelope_from_chan,
    relay_peer_map::RelayPeerMap,
    route::{
        ArcRoute, DisabledRoute, ForeignNetworkRouteInfoMap, NextHopPolicy, Route, RouteInterface,
        peer_ospf_route::PeerRoute,
    },
    traffic_metrics::{
        InstanceLabelKind, LogicalTrafficMetrics, TrafficKind, TrafficMetricRecorder,
        route_peer_info_instance_id, traffic_kind,
    },
    util::shrink_dashmap,
};
use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager};
use crate::proto::peer_rpc::{
    ForeignNetworkRouteInfoEntry, ForeignNetworkRouteInfoKey, GetIpListResponse, PeerIdentityType,
    PeerInfoForGlobalMap, RouteForeignNetworkInfos, RouteForeignNetworkSummary,
};

#[derive(Debug, Clone)]
pub struct PeerSnapshot {
    pub peer_id: PeerId,
    pub default_conn_id: Option<PeerConnId>,
    pub directly_connected_conns: Vec<PeerConnId>,
    pub conns: Vec<PeerConnInfo>,
}

#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    pub peer_id: PeerId,
    pub ipv4_addr: Option<cidr::Ipv4Inet>,
    pub ipv6_addr: Option<cidr::Ipv6Inet>,
    pub proxy_networks: Vec<ProxyNetworkConfig>,
    pub hostname: String,
    pub stun_info: StunInfo,
    pub instance_id: uuid::Uuid,
    pub listeners: Vec<Url>,
    pub version: String,
    pub feature_flags: PeerFeatureFlag,
    pub ip_list: GetIpListResponse,
    pub public_ipv6_addr: Option<cidr::Ipv6Inet>,
    pub ipv6_public_addr_prefix: Option<cidr::Ipv6Inet>,
}

pub(super) struct RpcTransport {
    my_peer_id: PeerId,
    peers: Weak<PeerMap>,

    packet_recv: Mutex<UnboundedReceiver<ZCPacket>>,
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,

    encryptor: Arc<dyn Encryptor>,
    is_secure_mode_enabled: bool,
}

impl RpcTransport {
    pub fn new(
        my_peer_id: PeerId,
        peers: Weak<PeerMap>,
        encryptor: Arc<dyn Encryptor>,
        is_secure_mode_enabled: bool,
    ) -> Arc<Self> {
        let (peer_rpc_tspt_sender, peer_rpc_tspt_recv) = mpsc::unbounded_channel();
        Arc::new(Self {
            my_peer_id,
            peers,
            packet_recv: Mutex::new(peer_rpc_tspt_recv),
            peer_rpc_tspt_sender,
            encryptor,
            is_secure_mode_enabled,
        })
    }

    pub fn packet_sender(&self) -> UnboundedSender<ZCPacket> {
        self.peer_rpc_tspt_sender.clone()
    }
}

#[async_trait::async_trait]
impl PeerRpcManagerTransport for RpcTransport {
    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    async fn send(&self, mut msg: ZCPacket, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let peers = self
            .peers
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("peer map is gone"))?;
        // if dst is directly connected, it's must not public server, so skip its route info.
        // NOTE: if route info is not exchanged, this will return None. treat it as public server.
        let is_dst_peer_public_server = !peers.has_peer(dst_peer_id)
            && peers
                .get_route_peer_info(dst_peer_id)
                .await
                .and_then(|x| x.feature_flag.map(|x| x.is_public_server))
                .unwrap_or(true);
        if !is_dst_peer_public_server && !self.is_secure_mode_enabled {
            msg.try_for_each_packet_mut(|packet| self.encryptor.encrypt(packet))
                .with_context(|| "encrypt failed")?;
        }
        // send to self and this packet will be forwarded in peer_recv loop
        peers.send_msg_directly(msg, self.my_peer_id).await?;
        Ok(())
    }

    async fn recv(&self) -> anyhow::Result<ZCPacket> {
        if let Some(o) = self.packet_recv.lock().await.recv().await {
            Ok(o)
        } else {
            Err(anyhow::anyhow!("rpc transport is closed"))
        }
    }
}

pub(crate) fn get_next_hop_policy(is_latency_first: bool) -> NextHopPolicy {
    if is_latency_first {
        NextHopPolicy::LeastCost
    } else {
        NextHopPolicy::LeastHop
    }
}

pub(super) fn random_peer_id() -> PeerId {
    loop {
        let peer_id = rand::random();
        if peer_id != 0 {
            return peer_id;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteAlgoType {
    Ospf,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortablePeerManagerConfig {
    pub snapshot: PeerRuntimeSnapshot,
    pub route_algo: RouteAlgoType,
    pub exit_nodes: Vec<IpAddr>,
    /// Defaults inherited by peer contexts created for foreign networks.
    ///
    /// This is explicit because those contexts participate in the same
    /// handshake as the parent but do not inherit all parent policy flags.
    pub foreign_context_default_flags: Flags,
}

impl PortablePeerManagerConfig {
    pub fn new(mut runtime: PeerRuntimeConfig) -> Self {
        let policy = &runtime.core.peer_policy;
        let traffic = &runtime.core.traffic;
        let flags = Flags {
            enable_encryption: policy.encryption_required,
            encryption_algorithm: crate::config::EncryptionAlgorithm::default().to_string(),
            disable_p2p: !policy.p2p_enabled,
            relay_all_peer_rpc: policy.relay_peer_rpc,
            disable_relay_data: !policy.relay_data,
            latency_first: policy.latency_first,
            data_compress_algo: crate::proto::common::CompressionAlgoPb::None.into(),
            mtu: traffic.mtu.map(u32::from).unwrap_or_default(),
            instance_recv_bps_limit: traffic.instance_recv_bps_limit.unwrap_or_default(),
            foreign_relay_bps_limit: traffic.foreign_relay_bps_limit.unwrap_or_default(),
            ..Default::default()
        };
        runtime.feature_flags.disable_p2p = flags.disable_p2p;
        runtime.feature_flags.avoid_relay_data |= flags.disable_relay_data;
        let foreign_context_default_flags = flags.clone();
        Self {
            snapshot: PeerRuntimeSnapshot::new(runtime, flags),
            route_algo: RouteAlgoType::Ospf,
            exit_nodes: Vec::new(),
            foreign_context_default_flags,
        }
    }
}

fn matching_group_memberships(
    declarations: &[PeerGroupIdentity],
    configured_groups: &[String],
) -> Vec<PeerGroupIdentity> {
    let configured = configured_groups.iter().collect::<BTreeSet<_>>();
    declarations
        .iter()
        .filter(|declaration| configured.contains(&declaration.group_name))
        .cloned()
        .collect()
}

fn first_missing_group<'a>(
    memberships: &[PeerGroupIdentity],
    configured_groups: &'a [String],
) -> Option<&'a str> {
    let resolved = memberships
        .iter()
        .map(|membership| membership.group_name.as_str())
        .collect::<BTreeSet<_>>();
    configured_groups
        .iter()
        .map(String::as_str)
        .find(|group| !resolved.contains(group))
}

fn retain_runtime_owned_peer_state(
    current: &CoreInstanceRuntimeConfig,
    next: &mut CoreInstanceRuntimeConfig,
    peer_id: PeerId,
) {
    let next_peer = Arc::make_mut(&mut next.peer);
    next_peer.runtime.core.node.peer_id = Some(peer_id);
    next_peer.runtime.core.node.instance_id = current.peer.runtime.core.node.instance_id;
    next_peer.runtime.stun_info = current.peer.runtime.stun_info.clone();
    if current.services.dhcp_ipv4 && next.services.dhcp_ipv4 {
        next_peer.runtime.core.routes.ipv4 = current.peer.runtime.core.routes.ipv4.clone();
    }
    if current.services.dhcp_ipv6 && next.services.dhcp_ipv6 {
        next_peer.runtime.core.routes.ipv6 = current.peer.runtime.core.routes.ipv6.clone();
    }
}

fn validate_portable_routes(routes: &crate::config::RouteConfig) -> anyhow::Result<()> {
    if !routes.advertised_routes.is_empty() {
        anyhow::bail!("portable peer manager does not support advertised routes yet");
    }
    if !routes.foreign_networks.is_empty() {
        anyhow::bail!("portable peer manager does not support foreign networks yet");
    }
    if let Some(prefix) = &routes.ipv4
        && (!matches!(prefix.address, IpAddr::V4(_)) || prefix.prefix_len > 32)
    {
        anyhow::bail!("routes.ipv4 must contain a valid IPv4 prefix");
    }
    if let Some(prefix) = &routes.ipv6
        && (!matches!(prefix.address, IpAddr::V6(_)) || prefix.prefix_len > 128)
    {
        anyhow::bail!("routes.ipv6 must contain a valid IPv6 prefix");
    }
    for proxy in &routes.proxy_networks {
        for (field, prefix) in [
            ("real", Some(&proxy.real)),
            ("mapped", proxy.mapped.as_ref()),
        ] {
            let Some(prefix) = prefix else {
                continue;
            };
            let IpAddr::V4(address) = prefix.address else {
                anyhow::bail!("proxy network {field} prefix must be IPv4");
            };
            if cidr::Ipv4Cidr::new(address, prefix.prefix_len).is_err() {
                anyhow::bail!("proxy network {field} must be a valid IPv4 network prefix");
            }
        }
    }
    Ok(())
}

pub(crate) enum RouteAlgoInst {
    Ospf(Arc<PeerRoute>),
    None,
}

impl Clone for RouteAlgoInst {
    fn clone(&self) -> Self {
        match self {
            RouteAlgoInst::Ospf(route) => RouteAlgoInst::Ospf(route.clone()),
            RouteAlgoInst::None => RouteAlgoInst::None,
        }
    }
}

impl RouteAlgoInst {
    pub fn new(
        route_algo: RouteAlgoType,
        my_peer_id: PeerId,
        context: ArcPeerContext,
        public_ipv6_runtime: Arc<dyn PublicIpv6Runtime>,
        peer_rpc_mgr: Arc<super::peer_rpc::PeerRpcManager>,
    ) -> Self {
        match route_algo {
            RouteAlgoType::Ospf => RouteAlgoInst::Ospf(PeerRoute::new(
                my_peer_id,
                context,
                public_ipv6_runtime,
                peer_rpc_mgr,
            )),
            RouteAlgoType::None => RouteAlgoInst::None,
        }
    }

    pub fn ospf_route(&self) -> Option<Arc<PeerRoute>> {
        match self {
            RouteAlgoInst::Ospf(route) => Some(route.clone()),
            RouteAlgoInst::None => None,
        }
    }

    pub fn route_arc(&self) -> ArcRoute {
        match self {
            RouteAlgoInst::Ospf(route) => route.clone(),
            RouteAlgoInst::None => Arc::new(DisabledRoute),
        }
    }
}

fn network_secret_digest_is_empty(network: &NetworkIdentity) -> bool {
    network
        .network_secret_digest
        .as_ref()
        .is_none_or(|d| d.iter().all(|b| *b == 0))
}

pub(crate) async fn add_new_peer_conn(
    peer_map: &PeerMap,
    local_identity: &NetworkIdentity,
    local_secure_mode: bool,
    peer_conn: PeerConn,
) -> Result<PeerId, Error> {
    let peer_identity = peer_conn.get_network_identity();
    let conn_info = peer_conn.get_conn_info();
    let peer_secure_mode = !conn_info.noise_remote_static_pubkey.is_empty();

    if local_secure_mode != peer_secure_mode {
        return Err(Error::SecretKeyError(
            "same-network peers must use the same secure mode".to_string(),
        ));
    }

    // For credential nodes, network_secret_digest is either None or all-zeros
    // (all-zeros when received over the wire via handshake).
    let my_digest_empty = network_secret_digest_is_empty(local_identity);
    let peer_digest_empty = network_secret_digest_is_empty(&peer_identity);

    let identity_ok = if local_secure_mode && (my_digest_empty || peer_digest_empty) {
        // Secure mode compares credential peers by network name.
        local_identity.network_name == peer_identity.network_name
    } else {
        local_identity == &peer_identity
    };

    if !identity_ok {
        return Err(Error::SecretKeyError(
            "network identity not match".to_string(),
        ));
    }
    let peer_id = peer_conn.get_peer_id();
    peer_map.add_new_peer_conn(peer_conn).await?;
    Ok(peer_id)
}

pub(crate) async fn close_untrusted_credential_peers<F>(
    peer_map: &PeerMap,
    network_name: &str,
    mut is_pubkey_trusted: F,
) where
    F: FnMut(&[u8], &str) -> bool + Send,
{
    for peer_id in peer_map.list_peers() {
        if !matches!(
            peer_map.get_peer_identity_type(peer_id),
            Some(PeerIdentityType::Credential)
        ) {
            continue;
        }
        let Some(peer) = peer_map.get_peer_by_id(peer_id) else {
            continue;
        };
        let Some(pubkey) = peer.get_peer_public_key() else {
            continue;
        };

        if is_pubkey_trusted(&pubkey, network_name) {
            continue;
        }

        tracing::warn!(?peer_id, "closing untrusted credential peer");
        if let Err(e) = peer_map.close_peer(peer_id).await {
            tracing::warn!(?e, ?peer_id, "failed to close untrusted credential peer");
        }
    }
}

struct NicPacketProcessor {
    nic_channel: HostPacketSender,
}

#[async_trait::async_trait]
impl PeerPacketFilter for NicPacketProcessor {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let hdr = packet.peer_manager_header().unwrap();
        if hdr.packet_type == PacketType::Data as u8 && !hdr.is_not_send_to_tun() {
            if hdr.is_encrypted() || hdr.is_compressed() {
                tracing::warn!(
                    from_peer_id = hdr.from_peer_id.get(),
                    to_peer_id = hdr.to_peer_id.get(),
                    encrypted = hdr.is_encrypted(),
                    compressed = hdr.is_compressed(),
                    "dropping packet before nic because it is not fully decoded"
                );
                return PeerPacketFilterResult::Consumed;
            }
            tracing::trace!(?packet, "send packet to nic channel");
            if let Err(error) = self
                .nic_channel
                .try_send(HostPacket::from_core_packet(packet))
            {
                tracing::trace!(
                    ?error,
                    "dropping packet because nic channel cannot accept it"
                );
            }
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

struct PeerRpcPacketProcessor {
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,
}

#[async_trait::async_trait]
impl PeerPacketFilter for PeerRpcPacketProcessor {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let hdr = packet.peer_manager_header().unwrap();
        if hdr.packet_type == PacketType::TaRpc as u8
            || hdr.packet_type == PacketType::RpcReq as u8
            || hdr.packet_type == PacketType::RpcResp as u8
        {
            self.peer_rpc_tspt_sender.send(packet).unwrap();
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

#[derive(Clone)]
pub(crate) struct PeerPipelineEntry {
    active: Option<Arc<AtomicBool>>,
    filter: Arc<dyn PeerPacketFilter + Send + Sync>,
}

#[derive(Clone)]
pub(crate) struct NicPipelineEntry {
    active: Option<Arc<AtomicBool>>,
    filter: Arc<dyn super::NicPacketFilter + Send + Sync>,
}

type PeerPacketPipeline = Arc<ArcSwap<Vec<PeerPipelineEntry>>>;
type NicPacketPipeline = Arc<ArcSwap<Vec<NicPipelineEntry>>>;

impl PeerPipelineEntry {
    fn filter_if_active(&self) -> Option<&Arc<dyn PeerPacketFilter + Send + Sync>> {
        if self
            .active
            .as_ref()
            .is_some_and(|active| !active.load(Ordering::Acquire))
        {
            return None;
        }
        Some(&self.filter)
    }
}

impl NicPipelineEntry {
    fn filter_if_active(&self) -> Option<&Arc<dyn super::NicPacketFilter + Send + Sync>> {
        if self
            .active
            .as_ref()
            .is_some_and(|active| !active.load(Ordering::Acquire))
        {
            return None;
        }
        Some(&self.filter)
    }
}

#[derive(Clone)]
pub(crate) struct PipelineRegistrationGuard {
    active: Arc<AtomicBool>,
    unregister: Arc<dyn Fn() + Send + Sync>,
}

impl PipelineRegistrationGuard {
    pub fn close(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            (self.unregister)();
        }
    }
}

impl Drop for PipelineRegistrationGuard {
    fn drop(&mut self) {
        self.close();
    }
}

fn permanent_peer_pipeline_entry(filter: BoxPeerPacketFilter) -> PeerPipelineEntry {
    PeerPipelineEntry {
        active: None,
        filter: Arc::from(filter),
    }
}

fn permanent_nic_pipeline_entry(filter: BoxNicPacketFilter) -> NicPipelineEntry {
    NicPipelineEntry {
        active: None,
        filter: Arc::from(filter),
    }
}

fn managed_peer_pipeline_entry(
    filter: BoxPeerPacketFilter,
    pipeline: &PeerPacketPipeline,
) -> (PeerPipelineEntry, PipelineRegistrationGuard) {
    let active = Arc::new(AtomicBool::new(true));
    let weak_pipeline = Arc::downgrade(pipeline);
    let registration = active.clone();
    (
        PeerPipelineEntry {
            active: Some(active.clone()),
            filter: Arc::from(filter),
        },
        PipelineRegistrationGuard {
            active,
            unregister: Arc::new(move || {
                let Some(pipeline) = weak_pipeline.upgrade() else {
                    return;
                };
                pipeline.rcu(|current| {
                    Arc::new(
                        current
                            .iter()
                            .filter(|entry| {
                                entry
                                    .active
                                    .as_ref()
                                    .is_none_or(|active| !Arc::ptr_eq(active, &registration))
                            })
                            .cloned()
                            .collect(),
                    )
                });
            }),
        },
    )
}

#[cfg(any(feature = "proxy-packet", test))]
fn managed_nic_pipeline_entry(
    filter: BoxNicPacketFilter,
    pipeline: &NicPacketPipeline,
) -> (NicPipelineEntry, PipelineRegistrationGuard) {
    let active = Arc::new(AtomicBool::new(true));
    let weak_pipeline = Arc::downgrade(pipeline);
    let registration = active.clone();
    (
        NicPipelineEntry {
            active: Some(active.clone()),
            filter: Arc::from(filter),
        },
        PipelineRegistrationGuard {
            active,
            unregister: Arc::new(move || {
                let Some(pipeline) = weak_pipeline.upgrade() else {
                    return;
                };
                pipeline.rcu(|current| {
                    Arc::new(
                        current
                            .iter()
                            .filter(|entry| {
                                entry
                                    .active
                                    .as_ref()
                                    .is_none_or(|active| !Arc::ptr_eq(active, &registration))
                            })
                            .cloned()
                            .collect(),
                    )
                });
            }),
        },
    )
}

fn append_peer_pipeline(pipeline: &PeerPacketPipeline, entry: PeerPipelineEntry) {
    pipeline.rcu(|current| {
        let mut next = Vec::with_capacity(current.len() + 1);
        next.extend(
            current
                .iter()
                .filter(|entry| {
                    entry
                        .active
                        .as_ref()
                        .is_none_or(|active| active.load(Ordering::Acquire))
                })
                .cloned(),
        );
        next.push(entry.clone());
        Arc::new(next)
    });
}

fn append_nic_pipeline(pipeline: &NicPacketPipeline, entry: NicPipelineEntry) {
    pipeline.rcu(|current| {
        let mut next = Vec::with_capacity(current.len() + 1);
        next.extend(
            current
                .iter()
                .filter(|entry| {
                    entry
                        .active
                        .as_ref()
                        .is_none_or(|active| active.load(Ordering::Acquire))
                })
                .cloned(),
        );
        next.push(entry.clone());
        Arc::new(next)
    });
}

async fn init_packet_process_pipeline(
    peer_packet_process_pipeline: &PeerPacketPipeline,
    nic_channel: HostPacketSender,
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,
) {
    // for tun/tap ip/eth packet.
    append_peer_pipeline(
        peer_packet_process_pipeline,
        permanent_peer_pipeline_entry(Box::new(NicPacketProcessor { nic_channel })),
    );

    // for peer rpc packet
    append_peer_pipeline(
        peer_packet_process_pipeline,
        permanent_peer_pipeline_entry(Box::new(PeerRpcPacketProcessor {
            peer_rpc_tspt_sender,
        })),
    );
}

async fn add_route<T>(
    peer_packet_process_pipeline: &PeerPacketPipeline,
    peers: Arc<PeerMap>,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    my_peer_id: PeerId,
    route: Arc<T>,
) where
    T: Route + PeerPacketFilter + Send + Sync + 'static,
{
    // for route
    append_peer_pipeline(
        peer_packet_process_pipeline,
        permanent_peer_pipeline_entry(Box::new(route.clone())),
    );

    let _route_id = route
        .open(Box::new(PeerManagerRouteInterface {
            my_peer_id,
            peers: Arc::downgrade(&peers),
            foreign_network_client: Arc::downgrade(&foreign_network_client),
            foreign_network_manager: Arc::downgrade(&foreign_network_manager),
        }))
        .await
        .unwrap();

    let arc_route: ArcRoute = route;
    peers.add_route(arc_route).await;
}

pub(crate) struct PeerManagerTrafficCounters {
    pub self_tx_packets: CounterHandle,
    pub self_tx_bytes: CounterHandle,
    pub compress_tx_bytes_before: CounterHandle,
    pub compress_tx_bytes_after: CounterHandle,
}

pub struct PeerManagerCore {
    my_peer_id: PeerId,
    tasks: Mutex<JoinSet<()>>,
    packet_recv: Arc<Mutex<Option<PacketRecvChanReceiver>>>,
    peers: Arc<PeerMap>,
    peer_rpc_mgr: Arc<super::peer_rpc::PeerRpcManager>,
    peer_rpc_tspt: Arc<RpcTransport>,
    peer_packet_process_pipeline: PeerPacketPipeline,
    nic_packet_process_pipeline: NicPacketPipeline,
    nic_channel: HostPacketSender,
    route_algo_inst: RouteAlgoInst,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    relay_peer_map: Arc<RelayPeerMap>,
    peer_connection_admission: PeerConnectionAdmission,
    outbound_packet_router: PeerOutboundPacketRouter,
    recent_traffic: RecentTrafficTracker,
    peer_session_store: Arc<PeerSessionStore>,
    encryptor: Arc<dyn Encryptor + 'static>,
    data_compress_algo: CompressorAlgo,
    exit_nodes: Arc<RwLock<Vec<IpAddr>>>,
    acl_filter: Arc<AclFilter>,
    context: Arc<CorePeerContext>,
    runtime_config: CoreRuntimeConfigStore,
    runtime_config_update: Mutex<()>,
    is_secure_mode_enabled: bool,
    route: ArcRoute,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    network_name: String,
    counters: PeerManagerTrafficCounters,
}

fn check_resolved_remote_addr_not_from_virtual_network(
    context: &ArcPeerContext,
    resolved_remote_addr: Option<ProtoUrl>,
) -> Result<(), Error> {
    let Some(remote_addr) = resolved_remote_addr.map(Url::from) else {
        return Ok(());
    };
    let Some(ip) = remote_addr.host().and_then(|host| match host {
        url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        url::Host::Domain(host) => host.parse().ok(),
    }) else {
        return Ok(());
    };

    // If no-tun is enabled, the src ip of packet in virtual network is converted to loopback.
    // TCP/QUIC/KCP proxy listeners already filter those connections.
    if ip.is_loopback() || !context.is_ip_in_same_network(&ip) {
        return Ok(());
    }

    Err(anyhow::anyhow!(
        "tunnel src {} is from the same network (ignore this error please)",
        ip
    )
    .into())
}

impl PeerManagerCore {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        mut config: PortablePeerManagerConfig,
        managed_credentials: Vec<ManagedCredentialConfig>,
        runtime_config: CoreRuntimeConfigStore,
        stun_info_source: Arc<dyn PeerStunInfoSource>,
        nic_channel: HostPacketSender,
        public_ipv6_runtime: Arc<CorePublicIpv6Runtime>,
        events: Arc<dyn CoreEventSink>,
        credential_storage: Option<Arc<dyn CredentialStorage>>,
        foreign_rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
    ) -> anyhow::Result<Self> {
        let initial_acl = runtime_config.snapshot().services.acl.build()?;
        let runtime = &mut config.snapshot.runtime;
        let flags = &config.snapshot.flags;
        let network_name = runtime.network_identity.network_name.clone();
        if network_name.is_empty() {
            anyhow::bail!("network identity name cannot be empty");
        }
        match runtime.core.node.network_name.as_str() {
            "" => runtime.core.node.network_name = network_name.clone(),
            configured if configured != network_name => anyhow::bail!(
                "core node network name {configured:?} does not match identity {network_name:?}"
            ),
            _ => {}
        }
        validate_portable_routes(&runtime.core.routes)?;

        if let (Some(_), Some(expected_digest)) = (
            runtime.network_identity.network_secret.as_ref(),
            runtime.network_identity.network_secret_digest.as_ref(),
        ) {
            let mut identity = runtime.network_identity.clone();
            identity.network_secret_digest = None;
            let derived_digest = identity
                .secret_digest()
                .expect("identity with a secret should derive a digest");
            if &derived_digest != expected_digest {
                anyhow::bail!("network secret does not match the configured digest");
            }
        }
        if runtime.network_identity.network_secret.is_none()
            && runtime
                .network_identity
                .network_secret_digest
                .as_ref()
                .is_some_and(|digest| digest.iter().any(|byte| *byte != 0))
        {
            anyhow::bail!("digest-only local identity requires credential key capabilities");
        }
        let is_secure_mode_enabled = runtime
            .secure_mode
            .as_ref()
            .is_some_and(|secure| secure.enabled);
        let is_credential_peer = runtime.network_identity.network_secret.is_none();
        if is_credential_peer && !is_secure_mode_enabled {
            anyhow::bail!("credential peer identity requires secure mode and a local keypair");
        }
        runtime.feature_flags.is_credential_peer = is_credential_peer;
        if let Some(secure) = runtime.secure_mode.as_ref().filter(|secure| secure.enabled) {
            let private_key = secure.private_key()?;
            let public_key = secure.public_key()?;
            let derived_public = x25519_dalek::PublicKey::from(&private_key);
            if derived_public.as_bytes() != public_key.as_bytes() {
                anyhow::bail!("secure mode public key does not match its private key");
            }
        }
        let data_compress_algo = CompressorAlgo::try_from(flags.data_compress_algo())?;
        data_compress_algo.ensure_available()?;
        if tokio::runtime::Handle::try_current().is_err() {
            anyhow::bail!("portable peer manager construction requires an entered Tokio runtime");
        }

        // Peer IDs identify one live process incarnation. They are never
        // configuration: every new PeerManager gets a fresh runtime identity.
        let my_peer_id = random_peer_id();
        runtime.core.node.peer_id = Some(my_peer_id);
        let instance_id = runtime
            .core
            .node
            .instance_id
            .map(uuid::Uuid::from_bytes)
            .unwrap_or_else(uuid::Uuid::new_v4);
        runtime.core.node.instance_id = Some(*instance_id.as_bytes());

        let secret = runtime
            .network_identity
            .network_secret
            .as_deref()
            .unwrap_or_default();
        let encryptor: Arc<dyn Encryptor> = if flags.enable_encryption {
            validate_algorithm(&flags.encryption_algorithm)?;
            create_encryptor(
                &flags.encryption_algorithm,
                derive_key_128(secret),
                derive_key_256(secret),
            )
        } else {
            Arc::new(NullCipher)
        };
        runtime.feature_flags.disable_p2p = flags.disable_p2p;
        runtime.feature_flags.need_p2p = flags.need_p2p;
        runtime.feature_flags.avoid_relay_data |= flags.disable_relay_data;
        runtime_config.update_peer(Arc::new(config.snapshot.clone()));
        let public_ipv6_state = public_ipv6_runtime.clone();
        let public_ipv6_runtime: Arc<dyn PublicIpv6Runtime> = public_ipv6_runtime;
        let context = Arc::new(CorePeerContext::new(
            runtime_config,
            public_ipv6_state,
            CorePeerContextAdapters {
                stun_info_source: Some(stun_info_source),
                events,
                credential_storage,
            },
        ));
        context
            .credential_manager()
            .install_initial_managed_credentials(&managed_credentials)
            .map_err(anyhow::Error::msg)?;
        let peer_manager = Self::assemble(
            config.route_algo,
            my_peer_id,
            context,
            public_ipv6_runtime,
            nic_channel,
            encryptor,
            is_secure_mode_enabled,
            data_compress_algo,
            config.exit_nodes,
            config.foreign_context_default_flags,
            foreign_rpc_registrar,
        );
        peer_manager.reload_acl(initial_acl.as_ref());
        Ok(peer_manager)
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        route_algo: RouteAlgoType,
        my_peer_id: PeerId,
        core_context: Arc<CorePeerContext>,
        public_ipv6_runtime: Arc<dyn PublicIpv6Runtime>,
        nic_channel: HostPacketSender,
        encryptor: Arc<dyn Encryptor + 'static>,
        is_secure_mode_enabled: bool,
        data_compress_algo: CompressorAlgo,
        exit_nodes: Vec<IpAddr>,
        foreign_context_default_flags: Flags,
        foreign_rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
    ) -> Self {
        let stats_manager = core_context.stats_manager();
        let acl_filter = Arc::new(AclFilter::new());
        let context: ArcPeerContext = core_context.clone();
        let (packet_send, packet_recv) = super::create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(
            packet_send.clone(),
            context.clone(),
            my_peer_id,
        ));
        let peer_session_store = Arc::new(PeerSessionStore::new());

        let rpc_tspt = RpcTransport::new(
            my_peer_id,
            Arc::downgrade(&peers),
            encryptor.clone(),
            is_secure_mode_enabled,
        );
        let peer_rpc_mgr = Arc::new(super::peer_rpc::PeerRpcManager::new_with_stats_manager(
            rpc_tspt.clone(),
            stats_manager.clone(),
        ));

        let route_algo_inst = RouteAlgoInst::new(
            route_algo,
            my_peer_id,
            context.clone(),
            public_ipv6_runtime,
            peer_rpc_mgr.clone(),
        );

        let foreign_network_manager = Arc::new(ForeignNetworkManager::new(
            foreign_rpc_registrar,
            core_context.clone(),
            foreign_context_default_flags,
            peer_session_store.clone(),
            packet_send.clone(),
            Arc::downgrade(&peers),
        ));
        let foreign_network_client = Arc::new(ForeignNetworkClient::new(
            context.clone(),
            packet_send,
            my_peer_id,
        ));

        let network_name = context.network_name();
        let traffic_tx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficBytesTx,
            MetricName::TrafficPacketsTx,
            MetricName::TrafficBytesTxByInstance,
            MetricName::TrafficPacketsTxByInstance,
            InstanceLabelKind::To,
        ));
        let traffic_control_tx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficControlBytesTx,
            MetricName::TrafficControlPacketsTx,
            MetricName::TrafficControlBytesTxByInstance,
            MetricName::TrafficControlPacketsTxByInstance,
            InstanceLabelKind::To,
        ));
        let self_tx_counters = PeerManagerTrafficCounters {
            self_tx_packets: stats_manager.get_counter(
                MetricName::TrafficPacketsSelfTx,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            self_tx_bytes: stats_manager.get_counter(
                MetricName::TrafficBytesSelfTx,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            compress_tx_bytes_before: stats_manager.get_counter(
                MetricName::CompressionBytesTxBefore,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            compress_tx_bytes_after: stats_manager.get_counter(
                MetricName::CompressionBytesTxAfter,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
        };
        let traffic_rx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficBytesRx,
            MetricName::TrafficPacketsRx,
            MetricName::TrafficBytesRxByInstance,
            MetricName::TrafficPacketsRxByInstance,
            InstanceLabelKind::From,
        ));
        let traffic_control_rx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficControlBytesRx,
            MetricName::TrafficControlPacketsRx,
            MetricName::TrafficControlBytesRxByInstance,
            MetricName::TrafficControlPacketsRxByInstance,
            InstanceLabelKind::From,
        ));
        let route_algo_inst_for_metrics = route_algo_inst.clone();
        let traffic_metrics = Arc::new(TrafficMetricRecorder::new(
            my_peer_id,
            traffic_tx_metrics,
            traffic_control_tx_metrics,
            traffic_rx_metrics,
            traffic_control_rx_metrics,
            move |peer_id| {
                let route_algo_inst = route_algo_inst_for_metrics.clone();
                async move {
                    match route_algo_inst.ospf_route() {
                        Some(route) => route
                            .get_peer_info(peer_id)
                            .await
                            .as_ref()
                            .and_then(route_peer_info_instance_id),
                        None => None,
                    }
                }
            },
        ));
        let peer_packet_process_pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let nic_packet_process_pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let exit_nodes = Arc::new(RwLock::new(exit_nodes));
        let relay_peer_map = super::relay_peer_map::new_relay_peer_map(
            peers.clone(),
            Some(foreign_network_client.clone()),
            context.clone(),
            my_peer_id,
            peer_session_store.clone(),
        );
        let recent_traffic = RecentTrafficTracker::new(my_peer_id);
        let peer_connection_admission = PeerConnectionAdmission::new(
            my_peer_id,
            context.clone(),
            peers.clone(),
            foreign_network_client.clone(),
            foreign_network_manager.clone(),
            peer_session_store.clone(),
            recent_traffic.clone(),
        );
        let route = route_algo_inst.route_arc();
        let outbound_packet_router = PeerOutboundPacketRouter::new(
            my_peer_id,
            context.clone(),
            peers.clone(),
            route.clone(),
            foreign_network_client.clone(),
            relay_peer_map.clone(),
            nic_packet_process_pipeline.clone(),
            encryptor.clone(),
            data_compress_algo,
            exit_nodes.clone(),
            recent_traffic.clone(),
            traffic_metrics.clone(),
            acl_filter.clone(),
            is_secure_mode_enabled,
            self_tx_counters.self_tx_packets.clone(),
            self_tx_counters.self_tx_bytes.clone(),
            self_tx_counters.compress_tx_bytes_before.clone(),
            self_tx_counters.compress_tx_bytes_after.clone(),
        );

        Self {
            my_peer_id,
            tasks: Mutex::new(JoinSet::new()),
            packet_recv: Arc::new(Mutex::new(Some(packet_recv))),
            peers,
            peer_rpc_mgr,
            peer_rpc_tspt: rpc_tspt,
            peer_packet_process_pipeline,
            nic_packet_process_pipeline,
            nic_channel,
            route_algo_inst,
            foreign_network_client,
            foreign_network_manager,
            relay_peer_map,
            peer_connection_admission,
            outbound_packet_router,
            recent_traffic,
            peer_session_store,
            encryptor,
            data_compress_algo,
            exit_nodes,
            acl_filter,
            runtime_config: core_context.runtime_config_store(),
            runtime_config_update: Mutex::new(()),
            context: core_context,
            is_secure_mode_enabled,
            route,
            traffic_metrics,
            network_name,
            counters: self_tx_counters,
        }
    }

    pub fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    pub(crate) fn credential_manager(&self) -> Arc<CredentialManager> {
        self.context.credential_manager()
    }

    pub(crate) fn register_ephemeral_credential(
        &self,
        public_key: [u8; 32],
        groups: Vec<String>,
    ) -> anyhow::Result<uuid::Uuid> {
        let credential_id = self
            .credential_manager()
            .register_ephemeral_credential(public_key, groups)
            .map_err(anyhow::Error::msg)?;
        self.notify_credential_changed();
        Ok(credential_id)
    }

    pub(crate) async fn update_ephemeral_credential_groups(
        &self,
        credential_id: uuid::Uuid,
        groups: Vec<String>,
    ) -> Option<bool> {
        let changed = self
            .credential_manager()
            .update_ephemeral_credential_groups(credential_id, groups)?;
        if changed {
            self.notify_credential_changed();
            self.route.refresh_acl_groups().await;
        }
        Some(changed)
    }

    pub(crate) fn revoke_ephemeral_credential(&self, credential_id: uuid::Uuid) -> bool {
        let revoked = self
            .credential_manager()
            .revoke_ephemeral_credential(credential_id);
        if revoked {
            self.notify_credential_changed();
        }
        revoked
    }

    pub(crate) async fn revoke_ephemeral_credential_and_refresh(
        &self,
        credential_id: uuid::Uuid,
    ) -> bool {
        let revoked = self.revoke_ephemeral_credential(credential_id);
        if revoked {
            self.route.refresh_acl_groups().await;
        }
        revoked
    }

    pub fn stats_manager(&self) -> Arc<StatsManager> {
        self.context.stats_manager()
    }

    pub fn can_manage_credentials(&self) -> bool {
        self.context.network_identity().network_secret.is_some()
    }

    pub(crate) fn set_avoid_relay_data_preference(&self, avoid_relay_data: bool) {
        self.context
            .set_avoid_relay_data_preference(avoid_relay_data);
    }

    pub fn notify_credential_changed(&self) {
        self.context.issue_credential_changed();
    }

    pub async fn list_peer_snapshots(&self) -> Vec<PeerSnapshot> {
        let foreign_peer_map = self.foreign_network_client.get_peer_map();
        let mut peers = self.peers.list_peers();
        peers.extend(foreign_peer_map.list_peers());

        let mut snapshots = Vec::with_capacity(peers.len());
        for peer_id in peers {
            let conns = if let Some(conns) = self.peers.list_peer_conns(peer_id).await {
                conns
            } else {
                foreign_peer_map
                    .list_peer_conns(peer_id)
                    .await
                    .unwrap_or_default()
            };
            snapshots.push(PeerSnapshot {
                peer_id,
                default_conn_id: self.peers.get_peer_default_conn_id(peer_id).await,
                directly_connected_conns: self
                    .peers
                    .get_directly_connections_by_peer_id(peer_id)
                    .into_iter()
                    .collect(),
                conns,
            });
        }
        snapshots
    }

    pub(crate) fn instance_id(&self) -> uuid::Uuid {
        self.context.instance_id()
    }

    pub(crate) async fn node_snapshot(&self, listeners: Vec<Url>) -> NodeSnapshot {
        NodeSnapshot {
            peer_id: self.my_peer_id,
            ipv4_addr: self.context.ipv4(),
            ipv6_addr: self.context.ipv6(),
            proxy_networks: self.context.proxy_networks(),
            hostname: self.context.hostname(),
            stun_info: self.context.stun_info(),
            instance_id: self.context.instance_id(),
            listeners,
            version: self.context.easytier_version(),
            feature_flags: self.context.feature_flags(),
            ip_list: GetIpListResponse::default(),
            public_ipv6_addr: self.get_route().get_my_public_ipv6_addr().await,
            ipv6_public_addr_prefix: self.context.advertised_ipv6_public_addr_prefix().map(
                |prefix| {
                    cidr::Ipv6Inet::new(prefix.first_address(), prefix.network_length()).unwrap()
                },
            ),
        }
    }

    pub async fn list_route_snapshots(&self) -> Vec<CoreRoute> {
        self.get_route().list_routes().await
    }

    pub async fn list_public_ipv6_routes(&self) -> BTreeSet<cidr::Ipv6Inet> {
        self.get_route().list_public_ipv6_routes().await
    }

    pub async fn public_ipv6_addr(&self) -> Option<cidr::Ipv6Inet> {
        self.get_route().get_my_public_ipv6_addr().await
    }

    pub async fn dump_route(&self) -> String {
        self.get_route().dump().await
    }

    pub async fn local_public_ipv6_info(&self) -> ListPublicIpv6InfoResponse {
        self.get_route().get_local_public_ipv6_info().await
    }

    pub async fn foreign_network_route_infos(&self) -> RouteForeignNetworkInfos {
        self.get_route().list_foreign_network_info().await
    }

    /// Whether the foreign network peer map can route back to `peer_id`.
    #[doc(hidden)]
    pub async fn foreign_network_has_gateway(
        &self,
        network_name: &str,
        peer_id: PeerId,
    ) -> Option<bool> {
        self.foreign_network_manager
            .has_gateway_for_peer(network_name, peer_id)
            .await
    }

    pub async fn list_foreign_network_infos(
        &self,
        include_trusted_keys: bool,
    ) -> std::collections::HashMap<String, ForeignNetworkEntryInfo> {
        self.foreign_network_manager
            .list_foreign_network_infos(include_trusted_keys)
            .await
    }

    pub async fn foreign_network_route_summary(&self) -> RouteForeignNetworkSummary {
        self.get_route().get_foreign_network_summary().await
    }

    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.acl_filter.get_stats()
    }

    /// Bytes charged by the foreign network forward limiter, if configured.
    #[doc(hidden)]
    pub fn foreign_forward_metered_bytes(&self, network_name: &str) -> Option<u64> {
        self.context
            .foreign_forward_limiter(network_name)
            .map(|limiter| limiter.metered_bytes())
    }

    /// Bytes charged by the instance-wide receive limiter, if configured.
    #[doc(hidden)]
    pub fn instance_recv_metered_bytes(&self) -> Option<u64> {
        self.context
            .recv_limiter("", false)
            .map(|limiter| limiter.metered_bytes())
    }

    pub fn acl_filter(&self) -> Arc<AclFilter> {
        self.acl_filter.clone()
    }

    pub(crate) async fn update_runtime_config(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Arc<CoreInstanceRuntimeConfig>> {
        self.update_runtime_config_with(config, || ())
            .await
            .map(|(published, ())| published)
    }

    pub(crate) async fn update_runtime_config_with<T>(
        &self,
        config: CoreInstanceRuntimeConfig,
        before_publish: impl FnOnce() -> T,
    ) -> anyhow::Result<(Arc<CoreInstanceRuntimeConfig>, T)> {
        let _update = self.runtime_config_update.lock().await;
        let current = self.runtime_config.snapshot();
        let refresh_acl_groups = current.peer.peer_group_memberships
            != config.peer.peer_group_memberships
            || current.peer.acl_group_declarations != config.peer.acl_group_declarations;
        let reload_acl = current.services.acl != config.services.acl;
        let next_acl = reload_acl.then(|| config.services.acl.clone());
        let next_built_acl = next_acl.as_ref().map(AclRuleConfig::build).transpose()?;

        // Commit prepared host resources only after all fallible validation,
        // with no cancellation point before publishing their configuration.
        let committed = before_publish();
        self.set_avoid_relay_data_preference(config.peer.avoid_relay_data_preference);
        let published = self
            .runtime_config
            .replace_with_current(config, |current, next| {
                retain_runtime_owned_peer_state(current, next, self.my_peer_id);
            });
        self.context
            .update_recv_limit(&current.peer, &published.peer);
        if let Some(acl) = next_built_acl.as_ref() {
            self.reload_acl(acl.as_ref());
        }
        if refresh_acl_groups {
            self.route.refresh_acl_groups().await;
        }
        Ok((published, committed))
    }

    /// Keeps this manager's ACL rules and group assignments aligned with a
    /// network policy source. The subscription is owned by this manager and is
    /// stopped with its other runtime tasks.
    pub(crate) async fn follow_network_policy(
        self: &Arc<Self>,
        source: CoreRuntimeConfigStore,
        configured_groups: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut peer_changes = source.subscribe_peer_runtime_changes();
        let mut service_changes = source.subscribe_service_runtime_changes();
        let configured_groups: Arc<[String]> = configured_groups.into();
        self.apply_network_policy(&source, &configured_groups)
            .await?;

        let peer_manager = Arc::downgrade(self);
        self.tasks.lock().await.spawn(async move {
            loop {
                let changed = tokio::select! {
                    changed = peer_changes.changed() => changed,
                    changed = service_changes.changed() => changed,
                };
                if changed.is_err() {
                    return;
                }
                let _ = peer_changes.borrow_and_update();
                let _ = service_changes.borrow_and_update();
                let Some(peer_manager) = peer_manager.upgrade() else {
                    return;
                };
                if let Err(error) = peer_manager
                    .apply_network_policy(&source, &configured_groups)
                    .await
                {
                    tracing::warn!(
                        ?error,
                        peer_id = peer_manager.my_peer_id,
                        "failed to apply peer manager network policy"
                    );
                }
            }
        });
        Ok(())
    }

    async fn apply_network_policy(
        &self,
        source: &CoreRuntimeConfigStore,
        configured_groups: &[String],
    ) -> anyhow::Result<()> {
        let source = source.snapshot();
        let credential_peer = self.context.feature_flags().is_credential_peer;
        let acl = if credential_peer {
            source.services.acl.for_credential_peer()
        } else {
            source.services.acl.clone()
        };
        let (declarations, memberships, missing_group) = if credential_peer {
            (Vec::new(), Vec::new(), None)
        } else {
            let declarations = source.peer.acl_group_declarations.clone();
            let memberships = matching_group_memberships(&declarations, configured_groups);
            let missing_group = first_missing_group(&memberships, configured_groups);
            (declarations, memberships, missing_group)
        };
        let current = self.runtime_config.snapshot();
        if current.services.acl == acl
            && current.peer.acl_group_declarations == declarations
            && current.peer.peer_group_memberships == memberships
        {
            return Ok(());
        }

        let mut next = current.as_ref().clone();
        next.services.acl = acl;
        let peer = Arc::make_mut(&mut next.peer);
        peer.acl_group_declarations = declarations;
        peer.peer_group_memberships = memberships;
        self.update_runtime_config(next).await?;
        if let Some(group) = missing_group {
            tracing::warn!(
                peer_id = self.my_peer_id,
                group,
                "configured peer ACL group is no longer declared"
            );
        }
        Ok(())
    }

    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    pub(super) fn peer_context(&self) -> &CorePeerContext {
        &self.context
    }

    pub(crate) fn dns_route_identity(&self) -> (String, Option<crate::proto::common::Ipv4Inet>) {
        (self.context.hostname(), self.context.ipv4().map(Into::into))
    }

    pub fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        let flags = self.context.flags();
        P2pPolicyFlags {
            disable_udp_hole_punching: flags.disable_udp_hole_punching,
            disable_sym_hole_punching: flags.disable_sym_hole_punching,
            disable_upnp: flags.disable_upnp,
            lazy_p2p: flags.lazy_p2p,
            disable_p2p: flags.disable_p2p,
            need_p2p: flags.need_p2p,
        }
    }

    pub fn tcp_hole_punching_disabled(&self) -> bool {
        self.context.flags().disable_tcp_hole_punching
    }

    pub fn get_peer_map(&self) -> Arc<PeerMap> {
        self.peers.clone()
    }

    pub fn get_relay_peer_map(&self) -> Arc<RelayPeerMap> {
        self.relay_peer_map.clone()
    }

    pub fn get_peer_rpc_mgr(&self) -> Arc<super::peer_rpc::PeerRpcManager> {
        self.peer_rpc_mgr.clone()
    }

    pub fn get_peer_session_store(&self) -> Arc<PeerSessionStore> {
        self.peer_session_store.clone()
    }
    pub(crate) fn get_nic_channel(&self) -> HostPacketSender {
        self.nic_channel.clone()
    }

    pub(crate) fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.context.is_ip_local_virtual_ip(ip)
    }

    pub fn get_foreign_network_client(&self) -> Arc<ForeignNetworkClient> {
        self.foreign_network_client.clone()
    }

    pub async fn is_easytier_managed_ipv6(&self, ip: &std::net::Ipv6Addr) -> bool {
        if self.context.is_ip_local_ipv6(ip) {
            return true;
        }
        self.route
            .list_public_ipv6_routes()
            .await
            .iter()
            .any(|route| route.address() == *ip)
    }

    pub fn traffic_metrics(&self) -> Arc<TrafficMetricRecorder> {
        self.traffic_metrics.clone()
    }

    pub fn get_route(&self) -> ArcRoute {
        self.route.clone()
    }

    pub(crate) async fn withdraw_routes_before_stop(&self) -> bool {
        let Some(route) = self.route_algo_inst.ospf_route() else {
            return true;
        };
        route.withdraw_self_conn_info().await
    }

    pub fn mark_recent_traffic(&self, dst_peer_id: PeerId) {
        let flags = self.context.flags();
        self.recent_traffic
            .mark(dst_peer_id, flags.disable_p2p, flags.lazy_p2p, |peer_id| {
                self.has_directly_connected_conn(peer_id)
            });
    }

    pub fn has_recent_traffic(&self, peer_id: PeerId, now: Instant) -> bool {
        self.recent_traffic.has(peer_id, now, |peer_id| {
            self.has_directly_connected_conn(peer_id)
        })
    }

    pub fn clear_recent_traffic(&self, peer_id: PeerId) {
        self.recent_traffic.clear(peer_id);
    }

    pub fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.recent_traffic.p2p_demand_notify()
    }

    pub fn gc_recent_traffic(&self) {
        self.recent_traffic.gc(Instant::now(), |peer_id| {
            self.has_directly_connected_conn(peer_id)
        });
    }

    pub fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool {
        if let Some(peer) = self.peers.get_peer_by_id(peer_id) {
            peer.has_directly_connected_conn()
        } else {
            self.foreign_network_client.get_peer_map().has_peer(peer_id)
        }
    }

    pub async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, PeerConnectionOrigin::Manual, None)
            .await
    }

    pub(crate) async fn add_client_tunnel_with_peer_id_hint(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
        peer_id_hint: Option<PeerId>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.peer_connection_admission
            .add_client_tunnel_with_peer_id_hint(tunnel, origin, peer_id_hint)
            .await
    }

    pub(crate) async fn add_attached_ring_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, PeerConnectionOrigin::Attached, None)
            .await
    }

    pub async fn add_tunnel_as_server(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
        self.add_tunnel_as_server_with_origin(tunnel, PeerConnectionOrigin::Listener)
            .await
            .map(|_| ())
    }

    pub(crate) async fn add_tunnel_as_server_with_origin(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.peer_connection_admission
            .add_tunnel_as_server_with_origin(tunnel, origin)
            .await
    }

    pub(crate) async fn add_attached_ring_tunnel_as_server(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_tunnel_as_server_with_origin(tunnel, PeerConnectionOrigin::Attached)
            .await
    }

    pub async fn add_packet_process_pipeline(&self, pipeline: BoxPeerPacketFilter) {
        // newest pipeline will be executed first
        append_peer_pipeline(
            &self.peer_packet_process_pipeline,
            permanent_peer_pipeline_entry(pipeline),
        );
    }

    pub async fn add_nic_packet_process_pipeline(&self, pipeline: BoxNicPacketFilter) {
        // newest pipeline will be executed first
        append_nic_pipeline(
            &self.nic_packet_process_pipeline,
            permanent_nic_pipeline_entry(pipeline),
        );
    }

    pub(crate) async fn add_managed_packet_process_pipeline(
        &self,
        pipeline: BoxPeerPacketFilter,
    ) -> PipelineRegistrationGuard {
        let (entry, guard) =
            managed_peer_pipeline_entry(pipeline, &self.peer_packet_process_pipeline);
        append_peer_pipeline(&self.peer_packet_process_pipeline, entry);
        guard
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) async fn add_managed_nic_packet_process_pipeline(
        &self,
        pipeline: BoxNicPacketFilter,
    ) -> PipelineRegistrationGuard {
        let (entry, guard) =
            managed_nic_pipeline_entry(pipeline, &self.nic_packet_process_pipeline);
        append_nic_pipeline(&self.nic_packet_process_pipeline, entry);
        guard
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn local_packet_sender(&self) -> super::PacketRecvChan {
        self.peers.local_packet_sender()
    }

    pub async fn add_route<T>(&self, route: Arc<T>)
    where
        T: Route + PeerPacketFilter + Send + Sync + 'static,
    {
        add_route(
            &self.peer_packet_process_pipeline,
            self.peers.clone(),
            self.foreign_network_client.clone(),
            self.foreign_network_manager.clone(),
            self.my_peer_id,
            route,
        )
        .await;
    }

    pub async fn remove_nic_packet_process_pipeline(&self, id: String) -> Result<(), Error> {
        let snapshot = self.nic_packet_process_pipeline.load_full();
        let Some(target) = snapshot
            .iter()
            .find(|entry| {
                entry
                    .filter_if_active()
                    .is_some_and(|filter| filter.id() == id)
            })
            .map(|entry| entry.filter.clone())
        else {
            return Err(Error::NotFound);
        };
        self.nic_packet_process_pipeline.rcu(|current| {
            Arc::new(
                current
                    .iter()
                    .filter(|entry| !Arc::ptr_eq(&entry.filter, &target))
                    .cloned()
                    .collect(),
            )
        });
        Ok(())
    }

    pub async fn send_msg_for_proxy(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        self.outbound_packet_router
            .send_msg_for_proxy(msg, dst_peer_id)
            .await
    }

    pub async fn get_msg_dst_peer(&self, addr: &IpAddr) -> (Vec<PeerId>, bool) {
        self.outbound_packet_router.get_msg_dst_peer(addr).await
    }

    pub async fn get_msg_dst_peer_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (Vec<PeerId>, bool) {
        self.outbound_packet_router
            .get_msg_dst_peer_ipv4(ipv4_addr)
            .await
    }

    pub async fn get_msg_dst_peer_ipv6(&self, ipv6_addr: &Ipv6Addr) -> (Vec<PeerId>, bool) {
        self.outbound_packet_router
            .get_msg_dst_peer_ipv6(ipv6_addr)
            .await
    }

    pub async fn send_msg_by_ip(
        &self,
        msg: ZCPacket,
        ip_addr: IpAddr,
        not_send_to_self: bool,
    ) -> Result<(), Error> {
        self.outbound_packet_router
            .send_msg_by_ip(msg, ip_addr, not_send_to_self)
            .await
    }

    pub async fn check_allow_kcp_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.outbound_packet_router
            .check_allow_kcp_to_dst(dst_ip)
            .await
    }

    pub async fn check_allow_quic_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.outbound_packet_router
            .check_allow_quic_to_dst(dst_ip)
            .await
    }

    pub async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        *self.exit_nodes.write().await = exit_nodes;
    }

    /// Shares the network's current exit nodes, including later updates, while
    /// keeping this peer's route lookup and packet identity independent.
    pub(super) fn inherit_exit_nodes(&mut self, network: &Self) {
        self.exit_nodes = network.exit_nodes.clone();
        self.outbound_packet_router.exit_nodes = self.exit_nodes.clone();
    }

    fn reload_acl(&self, acl: Option<&crate::proto::acl::Acl>) {
        self.acl_filter.reload_rules(acl);
    }

    pub async fn wait(&self) {
        while !self.tasks.lock().await.is_empty() {
            crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    pub(crate) async fn stop(&self) {
        let mut tasks = {
            let mut task_slot = self.tasks.lock().await;
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.foreign_network_manager.stop().await;
        self.route.close().await;
        self.peer_rpc_mgr.stop().await;
        self.context.stop().await;
        self.context.stats_manager().stop_cleanup_task().await;
        self.acl_filter.stop_cleanup_task().await;
    }

    pub(crate) async fn clear_resources(&self) {
        self.stop().await;
        self.foreign_network_client.stop();
        self.peers.clear_resources().await;
        self.foreign_network_client
            .get_peer_map()
            .clear_resources()
            .await;
        self.peer_packet_process_pipeline
            .store(Arc::new(Vec::new()));
        self.nic_packet_process_pipeline.store(Arc::new(Vec::new()));

        self.peer_rpc_mgr.rpc_server().registry().unregister_all();
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), Error> {
        close_peer_conn(
            self.peers.as_ref(),
            &self.foreign_network_client,
            &self.foreign_network_manager,
            peer_id,
            conn_id,
        )
        .await
    }

    async fn start_peer_recv(&self) {
        let packet_recv = self.packet_recv.lock().await.take().unwrap();
        let is_credential_node =
            self.context.network_identity().network_secret.is_none() && self.is_secure_mode_enabled;
        let router = PeerPacketRouter::new(
            packet_recv,
            self.my_peer_id,
            self.peers.clone(),
            self.peer_packet_process_pipeline.clone(),
            self.foreign_network_client.clone(),
            self.relay_peer_map.clone(),
            self.foreign_network_manager.clone(),
            self.encryptor.clone(),
            self.data_compress_algo,
            self.acl_filter.clone(),
            self.context.clone(),
            self.is_secure_mode_enabled,
            self.route.clone(),
            is_credential_node,
            self.traffic_metrics.clone(),
            self.context.stats_manager(),
            self.network_name.clone(),
            self.counters.self_tx_packets.clone(),
            self.counters.self_tx_bytes.clone(),
            self.counters.compress_tx_bytes_before.clone(),
            self.counters.compress_tx_bytes_after.clone(),
        );

        self.tasks.lock().await.spawn(router.run());
    }

    pub(crate) async fn run(&self) -> Result<(), Error> {
        self.context.stats_manager().start_cleanup_task();

        if let Some(route) = self.route_algo_inst.ospf_route() {
            self.add_route(route).await;
        }

        init_packet_process_pipeline(
            &self.peer_packet_process_pipeline,
            self.nic_channel.clone(),
            self.peer_rpc_tspt.packet_sender(),
        )
        .await;
        self.peer_rpc_mgr.run();

        self.start_peer_recv().await;
        PeerMaintenanceTasks::new(
            self.peers.clone(),
            self.relay_peer_map.clone(),
            self.recent_traffic.clone(),
            self.foreign_network_client.clone(),
            self.peer_session_store.clone(),
            self.context.clone(),
            self.traffic_metrics.clone(),
        )
        .spawn_into(&self.tasks)
        .await;

        self.foreign_network_client.run().await;

        Ok(())
    }
}

#[async_trait::async_trait]
impl PeerCenterPeerManagerTrait for PeerManagerCore {
    async fn list_peers(&self) -> PeerInfoForGlobalMap {
        direct_peer_info(&[
            self.get_peer_map(),
            self.get_foreign_network_client().get_peer_map(),
        ])
        .await
    }

    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id()
    }

    fn network_name(&self) -> String {
        self.network_name().to_owned()
    }

    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager> {
        Arc::downgrade(&self.get_peer_rpc_mgr())
    }

    async fn list_routes(&self) -> Vec<CoreRoute> {
        self.get_route().list_routes().await
    }
}

pub(crate) async fn close_peer_conn(
    peers: &PeerMap,
    foreign_network_client: &ForeignNetworkClient,
    foreign_network_manager: &ForeignNetworkManager,
    peer_id: PeerId,
    conn_id: &PeerConnId,
) -> Result<(), Error> {
    let ret = peers.close_peer_conn(peer_id, conn_id).await;
    tracing::info!("close_peer_conn in peer map: {:?}", ret);
    if ret.is_ok() || !matches!(ret.as_ref().unwrap_err(), Error::NotFound) {
        return ret;
    }

    let ret = foreign_network_client
        .get_peer_map()
        .close_peer_conn(peer_id, conn_id)
        .await;
    tracing::info!("close_peer_conn in foreign network client: {:?}", ret);
    if ret.is_ok() || !matches!(ret.as_ref().unwrap_err(), Error::NotFound) {
        return ret;
    }

    let ret = foreign_network_manager
        .close_peer_conn(peer_id, conn_id)
        .await;
    tracing::info!("close_peer_conn in foreign network manager done: {:?}", ret);
    ret
}

pub(crate) struct PeerConnectionAdmission {
    my_peer_id: PeerId,
    context: ArcPeerContext,
    peers: Arc<PeerMap>,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    peer_session_store: Arc<PeerSessionStore>,
    recent_traffic: RecentTrafficTracker,
    reserved_my_peer_id_map: DashMap<String, (PeerId, usize)>,
}

struct ReservedPeerId<'a> {
    admission: &'a PeerConnectionAdmission,
    network: String,
}

impl Drop for ReservedPeerId<'_> {
    fn drop(&mut self) {
        let reservations = &self.admission.reserved_my_peer_id_map;
        reservations.remove_if_mut(&self.network, |_, (_, count)| {
            *count -= 1;
            *count == 0
        });
        shrink_dashmap(reservations, None);
    }
}

impl PeerConnectionAdmission {
    fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        peers: Arc<PeerMap>,
        foreign_network_client: Arc<ForeignNetworkClient>,
        foreign_network_manager: Arc<ForeignNetworkManager>,
        peer_session_store: Arc<PeerSessionStore>,
        recent_traffic: RecentTrafficTracker,
    ) -> Self {
        Self {
            my_peer_id,
            context,
            peers,
            foreign_network_client,
            foreign_network_manager,
            peer_session_store,
            recent_traffic,
            reserved_my_peer_id_map: DashMap::new(),
        }
    }

    pub async fn add_client_tunnel_with_peer_id_hint(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
        peer_id_hint: Option<PeerId>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        crate::foundation::time::timeout(
            ADMISSION_TIMEOUT,
            self.admit_client(tunnel, origin, peer_id_hint),
        )
        .await?
    }

    async fn is_shared_node(&self, peer_id: Option<PeerId>) -> bool {
        let Some(peer_id) = peer_id else {
            return false;
        };
        let route_info = self.peers.get_route_peer_info(peer_id).await;
        route_info
            .and_then(|info| info.feature_flag)
            .is_some_and(|flags| flags.is_public_server && !flags.is_credential_peer)
    }

    async fn admit_client(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
        peer_id_hint: Option<PeerId>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        let mut peer = PeerConn::new_with_peer_id_hint_and_origin(
            self.my_peer_id,
            self.context.clone(),
            tunnel,
            peer_id_hint,
            self.peer_session_store.clone(),
            origin,
        );
        // A server in another network is a shared node, which may tell us the routes of
        // our network although nothing proves its identity. That's up to the user for a
        // configured server. For a peer from the route table, the route has to say so.
        peer.set_local_network_only(match origin {
            PeerConnectionOrigin::Direct => !self.is_shared_node(peer_id_hint).await,
            PeerConnectionOrigin::TcpHolePunch | PeerConnectionOrigin::UdpHolePunch => true,
            _ => false,
        });
        peer.do_handshake_as_client().await?;
        let conn_id = peer.get_conn_id();
        let peer_id = peer.get_peer_id();
        let local_identity = self.context.network_identity();
        let is_local_network =
            peer.get_network_identity().network_name == local_identity.network_name;
        if origin == PeerConnectionOrigin::Attached && !is_local_network {
            return Err(Error::SecretKeyError(
                "attached ring peer must belong to the local network".to_string(),
            ));
        }
        if is_local_network {
            let local_secure_mode = self
                .context
                .secure_mode()
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false);
            let peer_id = add_new_peer_conn(
                self.peers.as_ref(),
                &local_identity,
                local_secure_mode,
                peer,
            )
            .await?;
            self.recent_traffic.clear(peer_id);
        } else {
            self.foreign_network_client.add_new_peer_conn(peer).await?;
        }
        Ok((peer_id, conn_id))
    }

    #[tracing::instrument(ret, skip(self, tunnel))]
    async fn add_tunnel_as_server_with_origin(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> Result<(PeerId, PeerConnId), Error> {
        crate::foundation::time::timeout(ADMISSION_TIMEOUT, self.admit_server(tunnel, origin))
            .await?
    }

    async fn admit_server(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> Result<(PeerId, PeerConnId), Error> {
        tracing::info!("add tunnel as server start");
        let resolved_remote_addr = tunnel.info().and_then(|info| info.resolved_remote_addr);
        check_resolved_remote_addr_not_from_virtual_network(&self.context, resolved_remote_addr)?;

        let mut conn = PeerConn::new_with_peer_id_hint_and_origin(
            self.my_peer_id,
            self.context.clone(),
            tunnel,
            None,
            self.peer_session_store.clone(),
            origin,
        );
        let mut reservation = None;
        conn.do_handshake_as_server_ext(|peer, network_name: &str| {
            if network_name == self.context.network_identity().network_name {
                return Ok(());
            }
            if origin == PeerConnectionOrigin::Attached {
                return Err(Error::SecretKeyError(
                    "attached ring peer must belong to the local network".to_string(),
                ));
            }
            if let Some((peer_id, context)) = self
                .foreign_network_manager
                .handshake_context(network_name)?
            {
                peer.set_peer_id(peer_id);
                peer.set_foreign_context(context);
            } else {
                let mut reserved = self
                    .reserved_my_peer_id_map
                    .entry(network_name.to_owned())
                    .or_insert_with(|| (random_peer_id(), 0));
                reserved.1 += 1;
                peer.set_peer_id(reserved.0);
                reservation = Some(ReservedPeerId {
                    admission: self,
                    network: network_name.to_owned(),
                });
            }
            Ok(())
        })
        .await?;

        let peer_identity = conn.get_network_identity();
        let peer_network_name = peer_identity.network_name.clone();
        let local_identity = self.context.network_identity();
        let is_local_network = peer_network_name == local_identity.network_name;
        if origin == PeerConnectionOrigin::Attached && !is_local_network {
            return Err(Error::SecretKeyError(
                "attached ring peer must belong to the local network".to_string(),
            ));
        }
        let peer_id = conn.get_peer_id();
        let conn_id = conn.get_conn_id();
        let trusted_foreign_credential =
            matches!(conn.get_peer_identity_type(), PeerIdentityType::Credential)
                && self
                    .foreign_network_manager
                    .is_existing_credential_pubkey_trusted(
                        &peer_network_name,
                        &conn.get_conn_info().noise_remote_static_pubkey,
                    );
        let foreign_network_allowed =
            conn.matches_local_network_secret() || trusted_foreign_credential;

        if !is_local_network && self.context.flags().private_mode && !foreign_network_allowed {
            return Err(Error::SecretKeyError(
                "private mode is turned on, foreign network secret mismatch".to_string(),
            ));
        }

        let add_peer_ret = if is_local_network {
            let local_secure_mode = self
                .context
                .secure_mode()
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false);
            match add_new_peer_conn(
                self.peers.as_ref(),
                &local_identity,
                local_secure_mode,
                conn,
            )
            .await
            {
                Ok(peer_id) => {
                    self.recent_traffic.clear(peer_id);
                    Ok(())
                }
                Err(err) => Err(err),
            }
        } else {
            self.foreign_network_manager.add_peer_conn(conn).await
        };

        add_peer_ret?;
        drop(reservation);

        tracing::info!("add tunnel as server done");
        Ok((peer_id, conn_id))
    }
}

// Keep lazy-p2p demand alive across the 5s task rescan interval and a full on-demand
// connect attempt, without retaining extra per-task state in the hot path.
pub(crate) const RECENT_HAVE_TRAFFIC_TTL: Duration = Duration::from_secs(30);

pub(crate) fn should_mark_recent_traffic_for_fanout(total_dst_peers: usize) -> bool {
    total_dst_peers <= 1
}

fn gc_recent_traffic_entries<F>(
    recent_have_traffic: &DashMap<PeerId, Instant>,
    now: Instant,
    mut has_directly_connected_conn: F,
) where
    F: FnMut(PeerId) -> bool,
{
    let mut to_remove = Vec::new();
    for entry in recent_have_traffic.iter() {
        let peer_id = *entry.key();
        let expired = now.saturating_duration_since(*entry.value()) > RECENT_HAVE_TRAFFIC_TTL;
        if expired || has_directly_connected_conn(peer_id) {
            to_remove.push(peer_id);
        }
    }

    if !to_remove.is_empty() {
        for peer_id in to_remove {
            recent_have_traffic.remove(&peer_id);
        }
        shrink_dashmap(recent_have_traffic, None);
    }
}

#[derive(Clone)]
pub(crate) struct RecentTrafficTracker {
    my_peer_id: PeerId,
    recent_have_traffic: Arc<DashMap<PeerId, Instant>>,
    p2p_demand_notify: Arc<ExternalTaskSignal>,
}

impl RecentTrafficTracker {
    pub fn new(my_peer_id: PeerId) -> Self {
        Self {
            my_peer_id,
            recent_have_traffic: Arc::new(DashMap::new()),
            p2p_demand_notify: Arc::new(ExternalTaskSignal::new()),
        }
    }

    pub fn mark<F>(
        &self,
        dst_peer_id: PeerId,
        disable_p2p: bool,
        lazy_p2p: bool,
        mut has_directly_connected_conn: F,
    ) where
        F: FnMut(PeerId) -> bool,
    {
        if dst_peer_id == self.my_peer_id {
            return;
        }

        if disable_p2p || !lazy_p2p || has_directly_connected_conn(dst_peer_id) {
            return;
        }

        let now = Instant::now();
        if let Some(mut last_seen) = self.recent_have_traffic.get_mut(&dst_peer_id) {
            let should_notify = now.saturating_duration_since(*last_seen) > RECENT_HAVE_TRAFFIC_TTL;
            *last_seen = now;
            if !should_notify {
                return;
            }
        } else {
            self.recent_have_traffic.insert(dst_peer_id, now);
        }
        self.p2p_demand_notify.notify();
    }

    pub fn has<F>(&self, peer_id: PeerId, now: Instant, mut has_directly_connected_conn: F) -> bool
    where
        F: FnMut(PeerId) -> bool,
    {
        if has_directly_connected_conn(peer_id) {
            return false;
        }

        self.recent_have_traffic
            .get(&peer_id)
            .map(|last_seen| now.saturating_duration_since(*last_seen) <= RECENT_HAVE_TRAFFIC_TTL)
            .unwrap_or(false)
    }

    pub fn clear(&self, peer_id: PeerId) {
        self.recent_have_traffic.remove(&peer_id);
    }

    pub fn gc<F>(&self, now: Instant, has_directly_connected_conn: F)
    where
        F: FnMut(PeerId) -> bool,
    {
        gc_recent_traffic_entries(
            self.recent_have_traffic.as_ref(),
            now,
            has_directly_connected_conn,
        );
    }

    pub fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.p2p_demand_notify.clone()
    }
}

pub(crate) struct PeerMaintenanceTasks {
    peer_map: Arc<PeerMap>,
    relay_peer_map: Arc<RelayPeerMap>,
    recent_traffic: RecentTrafficTracker,
    foreign_network_client: Arc<ForeignNetworkClient>,
    peer_session_store: Arc<PeerSessionStore>,
    context: ArcPeerContext,
    traffic_metrics: Arc<TrafficMetricRecorder>,
}

impl PeerMaintenanceTasks {
    pub fn new(
        peer_map: Arc<PeerMap>,
        relay_peer_map: Arc<RelayPeerMap>,
        recent_traffic: RecentTrafficTracker,
        foreign_network_client: Arc<ForeignNetworkClient>,
        peer_session_store: Arc<PeerSessionStore>,
        context: ArcPeerContext,
        traffic_metrics: Arc<TrafficMetricRecorder>,
    ) -> Self {
        Self {
            peer_map,
            relay_peer_map,
            recent_traffic,
            foreign_network_client,
            peer_session_store,
            context,
            traffic_metrics,
        }
    }

    pub async fn spawn_into(self, tasks: &Mutex<JoinSet<()>>) {
        self.spawn_clean_peer_without_conn_routine(tasks).await;
        self.spawn_relay_session_gc_routine(tasks).await;
        self.spawn_recent_traffic_gc_routine(tasks).await;
        self.spawn_peer_session_gc_routine(tasks).await;
        self.spawn_credential_gc_routine(tasks).await;
        self.spawn_traffic_metrics_gc_routine(tasks).await;
    }

    async fn spawn_clean_peer_without_conn_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let peer_map = self.peer_map.clone();
        tasks.lock().await.spawn(async move {
            loop {
                peer_map.clean_peer_without_conn().await;
                crate::foundation::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        });
    }

    async fn spawn_relay_session_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let relay_peer_map = self.relay_peer_map.clone();
        tasks.lock().await.spawn(async move {
            loop {
                relay_peer_map.evict_idle_sessions(std::time::Duration::from_secs(60));
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    async fn spawn_recent_traffic_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let recent_traffic = self.recent_traffic.clone();
        let peers = self.peer_map.clone();
        let foreign_network_client = self.foreign_network_client.clone();
        tasks.lock().await.spawn(async move {
            loop {
                recent_traffic.gc(Instant::now(), |peer_id| {
                    if let Some(peer) = peers.get_peer_by_id(peer_id) {
                        peer.has_directly_connected_conn()
                    } else {
                        foreign_network_client.get_peer_map().has_peer(peer_id)
                    }
                });
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    async fn spawn_peer_session_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let peer_session_store = self.peer_session_store.clone();
        tasks.lock().await.spawn(async move {
            loop {
                crate::foundation::time::sleep(std::time::Duration::from_secs(60)).await;
                peer_session_store.evict_unused_sessions();
            }
        });
    }

    async fn spawn_credential_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let context = self.context.clone();
        let peer_map = self.peer_map.clone();
        tasks.lock().await.spawn(async move {
            loop {
                if context.network_identity().network_secret.is_some() {
                    if context.remove_expired_credentials() {
                        context.issue_credential_changed();
                    }

                    let network_name = context.network_name();
                    close_untrusted_credential_peers(
                        peer_map.as_ref(),
                        &network_name,
                        |pubkey, network_name| context.is_pubkey_trusted(pubkey, network_name),
                    )
                    .await;
                }
                crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    async fn spawn_traffic_metrics_gc_routine(&self, tasks: &Mutex<JoinSet<()>>) {
        let Some(mut event_receiver) = self.context.subscribe_peer_events() else {
            return;
        };
        let context = self.context.clone();
        let traffic_metrics = self.traffic_metrics.clone();
        tasks.lock().await.spawn(async move {
            loop {
                match event_receiver.recv().await {
                    Ok(super::context::PeerContextEvent::PeerRemoved(peer_id)) => {
                        traffic_metrics.remove_peer(peer_id);
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            skipped,
                            "traffic metrics GC receiver lagged; clearing peer cache to avoid stale metric attribution"
                        );
                        traffic_metrics.clear_peer_cache();
                        let Some(new_receiver) = context.subscribe_peer_events() else {
                            break;
                        };
                        event_receiver = new_receiver;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
}

pub(crate) async fn try_compress_and_encrypt(
    compress_algo: CompressorAlgo,
    encryptor: &Arc<dyn Encryptor + 'static>,
    msg: &mut ZCPacket,
    secure_mode_enabled: bool,
) -> Result<(), Error> {
    let compressor = DefaultCompressor {};
    compressor
        .compress(msg, compress_algo)
        .await
        .with_context(|| "compress failed")?;
    if !secure_mode_enabled {
        encryptor.encrypt(msg).with_context(|| "encrypt failed")?;
    }
    Ok(())
}

struct PeerOutboundPacketRouterCounters {
    self_tx_packets: CounterHandle,
    self_tx_bytes: CounterHandle,
    compress_tx_bytes_before: CounterHandle,
    compress_tx_bytes_after: CounterHandle,
}

pub(crate) struct PeerOutboundPacketRouter {
    my_peer_id: PeerId,
    context: ArcPeerContext,
    host_routing: HostRoutingPolicy,
    peers: Arc<PeerMap>,
    route: ArcRoute,
    foreign_network_client: Arc<ForeignNetworkClient>,
    relay_peer_map: Arc<RelayPeerMap>,
    nic_packet_process_pipeline: NicPacketPipeline,
    encryptor: Arc<dyn Encryptor>,
    data_compress_algo: CompressorAlgo,
    exit_nodes: Arc<RwLock<Vec<IpAddr>>>,
    recent_traffic: RecentTrafficTracker,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    acl_filter: Arc<AclFilter>,
    is_secure_mode_enabled: bool,
    counters: PeerOutboundPacketRouterCounters,
}

impl PeerOutboundPacketRouter {
    #[allow(clippy::too_many_arguments)]
    fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        peers: Arc<PeerMap>,
        route: ArcRoute,
        foreign_network_client: Arc<ForeignNetworkClient>,
        relay_peer_map: Arc<RelayPeerMap>,
        nic_packet_process_pipeline: NicPacketPipeline,
        encryptor: Arc<dyn Encryptor>,
        data_compress_algo: CompressorAlgo,
        exit_nodes: Arc<RwLock<Vec<IpAddr>>>,
        recent_traffic: RecentTrafficTracker,
        traffic_metrics: Arc<TrafficMetricRecorder>,
        acl_filter: Arc<AclFilter>,
        is_secure_mode_enabled: bool,
        self_tx_packets: CounterHandle,
        self_tx_bytes: CounterHandle,
        compress_tx_bytes_before: CounterHandle,
        compress_tx_bytes_after: CounterHandle,
    ) -> Self {
        let host_routing = context.host_routing_policy();
        Self {
            my_peer_id,
            context,
            host_routing,
            peers,
            route,
            foreign_network_client,
            relay_peer_map,
            nic_packet_process_pipeline,
            encryptor,
            data_compress_algo,
            exit_nodes,
            recent_traffic,
            traffic_metrics,
            acl_filter,
            is_secure_mode_enabled,
            counters: PeerOutboundPacketRouterCounters {
                self_tx_packets,
                self_tx_bytes,
                compress_tx_bytes_before,
                compress_tx_bytes_after,
            },
        }
    }

    fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool {
        if let Some(peer) = self.peers.get_peer_by_id(peer_id) {
            peer.has_directly_connected_conn()
        } else {
            self.foreign_network_client.get_peer_map().has_peer(peer_id)
        }
    }

    fn mark_recent_traffic_with_policy(
        &self,
        dst_peer_id: PeerId,
        packet_policy: PeerPacketPolicy,
    ) {
        self.recent_traffic.mark(
            dst_peer_id,
            packet_policy.disable_p2p,
            packet_policy.lazy_p2p,
            |peer_id| self.has_directly_connected_conn(peer_id),
        );
    }

    async fn run_nic_packet_process_pipeline(&self, mut data: ZCPacket) -> Option<ZCPacket> {
        // Enforce ACL for outbound (NIC-originated) packets. If ACL denies, stop processing.
        if !self.acl_filter.process_packet_with_acl(
            &data,
            false,
            None,
            |_| false,
            self.route.as_ref(),
        ) {
            return None;
        }

        let pipelines = self.nic_packet_process_pipeline.load_full();
        for pipeline in pipelines.iter().rev() {
            if let Some(filter) = pipeline.filter_if_active() {
                data = filter.try_process_packet_from_nic(data).await?;
            }
        }

        Some(data)
    }

    fn check_p2p_only_before_send(
        &self,
        dst_peer_id: PeerId,
        packet_policy: PeerPacketPolicy,
    ) -> Result<(), Error> {
        if packet_policy.p2p_only && !self.peers.has_peer(dst_peer_id) {
            return Err(Error::RouteError(None));
        }
        Ok(())
    }

    async fn check_allow_wrapped_proxy_to_dst(
        &self,
        dst_ip: &IpAddr,
        dst_allows_input: impl Fn(crate::proto::common::PeerFeatureFlag) -> bool,
        next_hop_disables_relay: impl Fn(crate::proto::common::PeerFeatureFlag) -> bool,
    ) -> bool {
        let Some(dst_peer_id) = self.route.get_peer_id_by_ip(dst_ip).await else {
            return false;
        };
        let Some(peer_info) = self.route.get_peer_info(dst_peer_id).await else {
            return false;
        };

        if !peer_info
            .feature_flag
            .map(dst_allows_input)
            .unwrap_or(false)
        {
            return false;
        }

        let next_hop_policy = get_next_hop_policy(self.context.flags().latency_first);
        let Some(next_hop_id) = self
            .route
            .get_next_hop_with_policy(dst_peer_id, next_hop_policy)
            .await
        else {
            return false;
        };

        if next_hop_id == dst_peer_id {
            return true;
        }

        let Some(next_hop_info) = self.route.get_peer_info(next_hop_id).await else {
            return false;
        };

        !next_hop_info
            .feature_flag
            .map(next_hop_disables_relay)
            .unwrap_or(false)
    }

    pub async fn check_allow_kcp_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.check_allow_wrapped_proxy_to_dst(
            dst_ip,
            |feature_flag| feature_flag.kcp_input,
            |feature_flag| feature_flag.no_relay_kcp,
        )
        .await
    }

    pub async fn check_allow_quic_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.check_allow_wrapped_proxy_to_dst(
            dst_ip,
            |feature_flag| feature_flag.quic_input,
            |feature_flag| feature_flag.no_relay_quic,
        )
        .await
    }

    pub async fn send_msg_for_proxy(
        &self,
        mut msg: ZCPacket,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        let packet_policy = self.context.packet_policy();
        self.mark_recent_traffic_with_policy(dst_peer_id, packet_policy);
        self.check_p2p_only_before_send(dst_peer_id, packet_policy)?;

        if msg.peer_manager_header().unwrap().packet_type == PacketType::Data as u8 {
            msg.flow_hash = crate::packet::flow::parse_flow_hash(&msg);
        }

        self.counters
            .compress_tx_bytes_before
            .add(msg.buf_len() as u64);

        try_compress_and_encrypt(
            self.data_compress_algo,
            &self.encryptor,
            &mut msg,
            self.is_secure_mode_enabled,
        )
        .await?;

        self.counters
            .compress_tx_bytes_after
            .add(msg.buf_len() as u64);

        let msg_len = msg.buf_len() as u64;
        let result = send_msg_internal(
            self.peers.as_ref(),
            &self.foreign_network_client,
            &self.relay_peer_map,
            Some(&self.traffic_metrics),
            msg,
            dst_peer_id,
            packet_policy.p2p_only,
        )
        .await;
        if result.is_ok() {
            self.counters.self_tx_bytes.add(msg_len);
            self.counters.self_tx_packets.inc();
        }
        result
    }

    pub async fn get_msg_dst_peer(&self, addr: &IpAddr) -> (Vec<PeerId>, bool) {
        match addr {
            IpAddr::V4(ipv4_addr) => self.get_msg_dst_peer_ipv4(ipv4_addr).await,
            IpAddr::V6(ipv6_addr) => self.get_msg_dst_peer_ipv6(ipv6_addr).await,
        }
    }

    fn is_all_peers_broadcast_ipv4(&self, ipv4_addr: &Ipv4Addr) -> bool {
        ipv4_addr.is_broadcast()
            || ipv4_addr.is_multicast()
            || self.context.ipv4().is_some_and(|local| {
                local.network_length() < 31 && *ipv4_addr == local.last_address()
            })
    }

    fn is_all_peers_broadcast_ipv6(&self, ipv6_addr: &Ipv6Addr) -> bool {
        ipv6_addr.is_multicast()
            || self.context.ipv6().is_some_and(|local| {
                local.network_length() < 127 && *ipv6_addr == local.last_address()
            })
    }

    fn select_ipv4_broadcast_peers<'a>(
        routes: impl IntoIterator<Item = &'a CoreRoute>,
        my_peer_id: PeerId,
    ) -> Vec<PeerId> {
        routes
            .into_iter()
            .filter_map(|route| {
                (route.peer_id != my_peer_id && route.ipv4_addr.is_some()).then_some(route.peer_id)
            })
            .collect()
    }

    pub async fn get_msg_dst_peer_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (Vec<PeerId>, bool) {
        let mut is_exit_node = false;
        let mut dst_peers = vec![];
        if self.is_all_peers_broadcast_ipv4(ipv4_addr) {
            dst_peers.extend(Self::select_ipv4_broadcast_peers(
                &self.peers.list_route_infos().await,
                self.my_peer_id,
            ));
        } else if let Some(peer_id) = self.peers.get_peer_id_by_ipv4(ipv4_addr).await {
            dst_peers.push(peer_id);
        } else if !self
            .context
            .is_ip_in_same_network(&std::net::IpAddr::V4(*ipv4_addr))
        {
            for exit_node in self.exit_nodes.read().await.iter() {
                let IpAddr::V4(exit_node) = exit_node else {
                    continue;
                };
                if let Some(peer_id) = self.peers.get_peer_id_by_ipv4(exit_node).await {
                    dst_peers.push(peer_id);
                    is_exit_node = true;
                    break;
                }
            }
        }
        if self.host_routing.local_exit_node_fallback
            && dst_peers.is_empty()
            && !self
                .context
                .is_ip_in_same_network(&std::net::IpAddr::V4(*ipv4_addr))
        {
            tracing::trace!(
                %ipv4_addr,
                "no peer route for external IPv4; use local exit-node fallback"
            );
            dst_peers.push(self.my_peer_id);
            is_exit_node = true;
        }
        (dst_peers, is_exit_node)
    }

    pub async fn get_msg_dst_peer_ipv6(&self, ipv6_addr: &Ipv6Addr) -> (Vec<PeerId>, bool) {
        let mut is_exit_node = false;
        let mut dst_peers = vec![];
        if self.is_all_peers_broadcast_ipv6(ipv6_addr) {
            for route in self.peers.list_route_infos().await {
                if route
                    .feature_flag
                    .and_then(|flags| flags.overlay_owner_peer_id)
                    .is_none()
                {
                    dst_peers.push(route.peer_id);
                }
            }
        } else if let Some(peer_id) = self.peers.get_peer_id_by_ipv6(ipv6_addr).await {
            dst_peers.push(peer_id);
        } else if !ipv6_addr.is_unicast_link_local()
            && let Some(peer_id) = self.route.get_public_ipv6_gateway_peer_id().await
        {
            dst_peers.push(peer_id);
        } else if !ipv6_addr.is_unicast_link_local() {
            // NOTE: never route link local address to exit node.
            for exit_node in self.exit_nodes.read().await.iter() {
                let IpAddr::V6(exit_node) = exit_node else {
                    continue;
                };
                if let Some(peer_id) = self.peers.get_peer_id_by_ipv6(exit_node).await {
                    dst_peers.push(peer_id);
                    is_exit_node = true;
                    break;
                }
            }
        }

        (dst_peers, is_exit_node)
    }

    pub async fn send_msg_by_ip(
        &self,
        mut msg: ZCPacket,
        mut ip_addr: IpAddr,
        not_send_to_self: bool,
    ) -> Result<(), Error> {
        tracing::trace!(
            "do send_msg in peer manager, msg: {:?}, ip_addr: {}",
            msg,
            ip_addr
        );

        msg.fill_peer_manager_hdr(self.my_peer_id, 0, PacketType::Data as u8);
        let filters_registered = !self.nic_packet_process_pipeline.load().is_empty();
        let Some(mut msg) = self.run_nic_packet_process_pipeline(msg).await else {
            return Ok(());
        };

        if filters_registered
            && let Ok(meta) = crate::instance::packet_io::parse_ip_packet(msg.payload())
            && meta.destination != ip_addr
        {
            tracing::trace!(
                original_dst = %ip_addr,
                new_dst = %meta.destination,
                "destination rewritten by nic packet filter"
            );
            ip_addr = meta.destination;
        }

        msg.flow_hash = crate::packet::flow::parse_flow_hash(&msg);

        let packet_policy = self.context.packet_policy();
        let cur_to_peer_id = msg.peer_manager_header().unwrap().to_peer_id.into();
        if cur_to_peer_id != 0 {
            self.mark_recent_traffic_with_policy(cur_to_peer_id, packet_policy);
            return send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_network_client,
                &self.relay_peer_map,
                Some(&self.traffic_metrics),
                msg,
                cur_to_peer_id,
                packet_policy.p2p_only,
            )
            .await;
        }

        let (dst_peers, is_exit_node) = match ip_addr {
            IpAddr::V4(ipv4_addr) => self.get_msg_dst_peer_ipv4(&ipv4_addr).await,
            IpAddr::V6(ipv6_addr) => self.get_msg_dst_peer_ipv6(&ipv6_addr).await,
        };

        if dst_peers.is_empty() {
            tracing::info!("no peer id for ip: {}", ip_addr);
            return Ok(());
        }

        self.counters
            .compress_tx_bytes_before
            .add(msg.buf_len() as u64);

        try_compress_and_encrypt(
            self.data_compress_algo,
            &self.encryptor,
            &mut msg,
            self.is_secure_mode_enabled,
        )
        .await?;

        self.counters
            .compress_tx_bytes_after
            .add(msg.buf_len() as u64);

        msg.mut_peer_manager_header()
            .unwrap()
            .set_latency_first(packet_policy.latency_first)
            .set_exit_node(is_exit_node);

        let mut errs: Vec<Error> = vec![];
        let mut msg = Some(msg);
        let total_dst_peers = dst_peers.len();
        let should_mark_recent_traffic = should_mark_recent_traffic_for_fanout(total_dst_peers);
        for (i, peer_id) in dst_peers.iter().enumerate() {
            if should_mark_recent_traffic {
                self.mark_recent_traffic_with_policy(*peer_id, packet_policy);
            }
            if let Err(e) = self.check_p2p_only_before_send(*peer_id, packet_policy) {
                errs.push(e);
                continue;
            }

            let mut msg = if i == total_dst_peers - 1 {
                msg.take().unwrap()
            } else {
                msg.clone().unwrap()
            };

            let hdr = msg.mut_peer_manager_header().unwrap();
            hdr.to_peer_id.set(*peer_id);

            if !self.host_routing.local_exit_node_fallback
                && not_send_to_self
                && *peer_id == self.my_peer_id
                && !self.context.is_ip_local_virtual_ip(&ip_addr)
            {
                // Keep the loop-prevention flags for proxy-induced self-delivery where
                // the destination is not this node's own EasyTier-managed IP.
                hdr.set_not_send_to_tun(true);
                hdr.set_no_proxy(true);
            }

            self.counters.self_tx_bytes.add(msg.buf_len() as u64);
            self.counters.self_tx_packets.inc();

            if let Err(e) = send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_network_client,
                &self.relay_peer_map,
                Some(&self.traffic_metrics),
                msg,
                *peer_id,
                packet_policy.p2p_only,
            )
            .await
            {
                errs.push(e);
            }
        }

        tracing::trace!(?dst_peers, "do send_msg in peer manager done");

        if errs.is_empty() {
            Ok(())
        } else {
            tracing::error!(?errs, "send_msg has error");
            if errs
                .iter()
                .all(|error| matches!(error, Error::Tunnel(TunnelError::BufferFull)))
            {
                // Keep congestion distinguishable from fatal send failures,
                // including when a fanout packet encounters multiple full queues.
                Err(TunnelError::BufferFull.into())
            } else {
                Err(anyhow::anyhow!("send_msg has error: {:?}", errs).into())
            }
        }
    }
}

struct PeerPacketRouterCounters {
    self_tx_packets: CounterHandle,
    self_tx_bytes: CounterHandle,
    self_rx_packets: CounterHandle,
    self_rx_bytes: CounterHandle,
    forward_data_tx_packets: CounterHandle,
    forward_data_tx_bytes: CounterHandle,
    forward_control_tx_packets: CounterHandle,
    forward_control_tx_bytes: CounterHandle,
    compress_tx_bytes_before: CounterHandle,
    compress_tx_bytes_after: CounterHandle,
    compress_rx_bytes_before: CounterHandle,
    compress_rx_bytes_after: CounterHandle,
}

pub(crate) struct PeerPacketRouter {
    packet_recv: PacketRecvChanReceiver,
    my_peer_id: PeerId,
    peers: Arc<PeerMap>,
    peer_packet_process_pipeline: PeerPacketPipeline,
    foreign_client: Arc<ForeignNetworkClient>,
    relay_peer_map: Arc<RelayPeerMap>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    encryptor: Arc<dyn Encryptor>,
    compress_algo: CompressorAlgo,
    acl_filter: Arc<AclFilter>,
    context: ArcPeerContext,
    secure_mode_enabled: bool,
    route: ArcRoute,
    is_credential_node: bool,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    stats_mgr: Arc<StatsManager>,
    counters: PeerPacketRouterCounters,
}

impl PeerPacketRouter {
    #[allow(clippy::too_many_arguments)]
    fn new(
        packet_recv: PacketRecvChanReceiver,
        my_peer_id: PeerId,
        peers: Arc<PeerMap>,
        peer_packet_process_pipeline: PeerPacketPipeline,
        foreign_client: Arc<ForeignNetworkClient>,
        relay_peer_map: Arc<RelayPeerMap>,
        foreign_network_manager: Arc<ForeignNetworkManager>,
        encryptor: Arc<dyn Encryptor>,
        compress_algo: CompressorAlgo,
        acl_filter: Arc<AclFilter>,
        context: ArcPeerContext,
        secure_mode_enabled: bool,
        route: ArcRoute,
        is_credential_node: bool,
        traffic_metrics: Arc<TrafficMetricRecorder>,
        stats_mgr: Arc<StatsManager>,
        network_name: String,
        self_tx_packets: CounterHandle,
        self_tx_bytes: CounterHandle,
        compress_tx_bytes_before: CounterHandle,
        compress_tx_bytes_after: CounterHandle,
    ) -> Self {
        let label_set = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        Self {
            packet_recv,
            my_peer_id,
            peers,
            peer_packet_process_pipeline,
            foreign_client,
            relay_peer_map,
            foreign_network_manager,
            encryptor,
            compress_algo,
            acl_filter,
            context,
            secure_mode_enabled,
            route,
            is_credential_node,
            traffic_metrics,
            stats_mgr: stats_mgr.clone(),
            counters: PeerPacketRouterCounters {
                self_tx_packets,
                self_tx_bytes,
                self_rx_bytes: stats_mgr
                    .get_counter(MetricName::TrafficBytesSelfRx, label_set.clone()),
                self_rx_packets: stats_mgr
                    .get_counter(MetricName::TrafficPacketsSelfRx, label_set.clone()),
                forward_data_tx_bytes: stats_mgr
                    .get_counter(MetricName::TrafficBytesForwarded, label_set.clone()),
                forward_data_tx_packets: stats_mgr
                    .get_counter(MetricName::TrafficPacketsForwarded, label_set.clone()),
                forward_control_tx_bytes: stats_mgr
                    .get_counter(MetricName::TrafficControlBytesForwarded, label_set.clone()),
                forward_control_tx_packets: stats_mgr.get_counter(
                    MetricName::TrafficControlPacketsForwarded,
                    label_set.clone(),
                ),
                compress_tx_bytes_before,
                compress_tx_bytes_after,
                compress_rx_bytes_before: stats_mgr
                    .get_counter(MetricName::CompressionBytesRxBefore, label_set.clone()),
                compress_rx_bytes_after: stats_mgr
                    .get_counter(MetricName::CompressionBytesRxAfter, label_set),
            },
        }
    }

    pub async fn run(mut self) {
        tracing::trace!("start_peer_recv");
        while let Ok(envelope) = recv_packet_envelope_from_chan(&mut self.packet_recv).await {
            let (ret, ingress) = envelope.into_parts();
            let disable_relay_data = self.context.disable_relay_data();
            // Foreign envelopes can relay data even when addressed to us.
            let drop_foreign_relay_data = disable_relay_data
                && !ingress.is_attached()
                && ret.peer_manager_header().is_some_and(|header| {
                    header.packet_type == PacketType::ForeignNetworkPacket as u8
                        && is_relay_data_zc_packet(&ret)
                        && !self.peers.has_direct_attached_peer(header.to_peer_id.get())
                });
            let Err(ret) = try_handle_foreign_network_packet(
                ret,
                self.my_peer_id,
                &self.peers,
                &self.foreign_network_manager,
                self.stats_mgr.as_ref(),
                drop_foreign_relay_data,
                ingress,
            )
            .await
            else {
                continue;
            };

            self.handle_packet(ret, disable_relay_data, ingress).await;
        }
        panic!("done_peer_recv");
    }

    async fn handle_packet(
        &self,
        mut ret: ZCPacket,
        disable_relay_data: bool,
        ingress: PeerPacketIngress,
    ) {
        let buf_len = ret.batch_buf_len();
        let drop_relay_data = should_drop_relay_data(
            disable_relay_data,
            &ret,
            self.my_peer_id,
            ingress,
            |peer_id| self.peers.has_direct_attached_peer(peer_id),
        );
        let Some(hdr) = ret.mut_peer_manager_header() else {
            tracing::warn!(?ret, "invalid packet, skip");
            return;
        };

        tracing::trace!(?hdr, "peer recv a packet...");
        let from_peer_id = hdr.from_peer_id.get();
        let to_peer_id = hdr.to_peer_id.get();
        let packet_type = hdr.packet_type;
        if !ingress.accepts_sender(hdr, self.my_peer_id) {
            tracing::debug!(
                ?from_peer_id,
                ?to_peer_id,
                packet_type,
                ?ingress,
                "drop packet that isn't authenticated as its sender"
            );
            return;
        }

        // A shared node has no address in our network, so it only relays the data of others.
        // Without the network secret, we may take an admin node for a shared node.
        if !self.is_credential_node
            && ingress.is_shared_node(from_peer_id)
            && traffic_kind(packet_type) == TrafficKind::Data
        {
            tracing::debug!(
                ?from_peer_id,
                ?to_peer_id,
                packet_type,
                "drop data that comes from a shared node itself"
            );
            return;
        }

        if to_peer_id != self.my_peer_id {
            if drop_relay_data {
                let ingress_connection = ingress.peer_connection();
                tracing::debug!(
                    ?from_peer_id,
                    ?to_peer_id,
                    packet_type,
                    ?ingress_connection,
                    "drop forwarded relay data while relay data is disabled"
                );
                return;
            }

            // Step 10b: credential nodes don't forward handshake packets
            if self.is_credential_node
                && (packet_type == PacketType::HandShake as u8
                    || packet_type == PacketType::NoiseHandshakeMsg1 as u8
                    || packet_type == PacketType::NoiseHandshakeMsg2 as u8
                    || packet_type == PacketType::NoiseHandshakeMsg3 as u8)
            {
                tracing::debug!("credential node dropping forwarded handshake packet");
                return;
            }

            if !advance_forward_counter(&mut ret) {
                return;
            }

            if from_peer_id == self.my_peer_id {
                self.counters.compress_tx_bytes_before.add(buf_len as u64);

                if packet_type == PacketType::Data as u8
                    || packet_type == PacketType::KcpSrc as u8
                    || packet_type == PacketType::KcpDst as u8
                {
                    let _ = try_compress_and_encrypt(
                        self.compress_algo,
                        &self.encryptor,
                        &mut ret,
                        self.secure_mode_enabled,
                    )
                    .await;
                }

                self.counters
                    .compress_tx_bytes_after
                    .add(ret.batch_buf_len() as u64);
                self.counters.self_tx_bytes.add(ret.batch_buf_len() as u64);
                self.counters.self_tx_packets.add(ret.batch_len() as u64);
            } else {
                match traffic_kind(packet_type) {
                    TrafficKind::Data => {
                        self.counters.forward_data_tx_bytes.add(buf_len as u64);
                        self.counters
                            .forward_data_tx_packets
                            .add(ret.batch_len() as u64);
                    }
                    TrafficKind::Control => {
                        self.counters.forward_control_tx_bytes.add(buf_len as u64);
                        self.counters
                            .forward_control_tx_packets
                            .add(ret.batch_len() as u64);
                    }
                }
            }

            tracing::trace!(?to_peer_id, my_peer_id = ?self.my_peer_id, "need forward");
            let tx_metrics = if from_peer_id == self.my_peer_id {
                Some(&self.traffic_metrics)
            } else {
                None
            };
            let ret = send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_client,
                &self.relay_peer_map,
                tx_metrics,
                ret,
                to_peer_id,
                false,
            )
            .await;
            if ret.is_err() {
                tracing::error!(?ret, ?to_peer_id, ?from_peer_id, "forward packet error");
            }
        } else {
            if self.is_unexpected_plain_text(&ret, ingress) {
                tracing::debug!(?from_peer_id, packet_type, "drop unencrypted data");
                return;
            }
            for packet in ret.into_batch() {
                self.handle_local_packet(packet).await;
            }
        }
    }

    /// Whether a packet should have been encrypted if it came from its sender.
    ///
    /// Versions before 2.5 don't encrypt some of the data that they send for proxies, so
    /// accept unencrypted data from them. A peer with a proof of the network secret in its
    /// route info is newer than that.
    fn is_unexpected_plain_text(&self, packet: &ZCPacket, ingress: PeerPacketIngress) -> bool {
        let header = packet.peer_manager_header().unwrap();
        !self.secure_mode_enabled
            && !header.is_encrypted()
            && traffic_kind(header.packet_type) == TrafficKind::Data
            && ingress != PeerPacketIngress::Local
            && !ingress.is_attached()
            && self.context.flags().enable_encryption
            && self.route.has_secret_proof(header.from_peer_id.get())
    }

    async fn handle_local_packet(&self, mut ret: ZCPacket) {
        let buf_len = ret.buf_len();
        let header = ret.peer_manager_header().unwrap();
        let packet_type = header.packet_type;
        let from_peer_id = header.from_peer_id.get();
        let is_encrypted = header.is_encrypted();
        if packet_type == PacketType::RelayHandshake as u8
            || packet_type == PacketType::RelayHandshakeAck as u8
        {
            let _ = self.relay_peer_map.handle_handshake_packet(ret).await;
            return;
        }
        if !self.secure_mode_enabled {
            if let Err(e) = self.encryptor.decrypt(&mut ret) {
                tracing::error!(?e, "decrypt failed");
                return;
            }
        } else if is_encrypted {
            match self.relay_peer_map.decrypt_if_needed(&mut ret).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!("secure session not found");
                    return;
                }
                Err(e) => {
                    tracing::error!(?e, "secure decrypt failed");
                    return;
                }
            }
        }

        self.counters.self_rx_bytes.add(buf_len as u64);
        self.counters.self_rx_packets.inc();
        self.traffic_metrics
            .record_rx(from_peer_id, packet_type, buf_len as u64)
            .await;
        self.counters.compress_rx_bytes_before.add(buf_len as u64);

        let compressor = DefaultCompressor {};
        if let Err(e) = compressor.decompress(&mut ret).await {
            tracing::error!(?e, "decompress failed");
            return;
        }

        self.counters
            .compress_rx_bytes_after
            .add(ret.buf_len() as u64);

        if !self.acl_filter.process_packet_with_acl(
            &ret,
            true,
            self.context.ipv4().map(|x| x.address()),
            |dst| self.context.is_ip_local_ipv6(&dst),
            self.route.as_ref(),
        ) {
            return;
        }

        tracing::trace!(?ret, "try_process_packet_from_peer");
        let pipelines = self.peer_packet_process_pipeline.load_full();
        process_peer_packet(&pipelines, ret).await;
    }
}

pub(super) fn advance_forward_counter(packet: &mut ZCPacket) -> bool {
    let Some(hdr) = packet.mut_peer_manager_header() else {
        return false;
    };
    if hdr.forward_counter > 7 {
        tracing::warn!(?hdr, "forward counter exceed, drop packet");
        return false;
    }
    let forward_counter = hdr.forward_counter + 1;
    let latency_first = hdr.forward_counter <= 2 && hdr.is_latency_first();
    packet.for_each_packet_mut(|packet| {
        let header = packet.mut_peer_manager_header().unwrap();
        header.forward_counter = forward_counter;
        header.set_latency_first(latency_first);
    });
    true
}

async fn process_peer_packet(pipelines: &[PeerPipelineEntry], packet: ZCPacket) {
    let mut first = Some((packet, pipelines.len()));
    // The ordinary single-packet path does not allocate this queue.
    let mut pending = Vec::new();
    'packets: while let Some((mut packet, next)) = first.take().or_else(|| pending.pop()) {
        for (index, pipeline) in pipelines[..next].iter().enumerate().rev() {
            let Some(filter) = pipeline.filter_if_active() else {
                continue;
            };
            match filter.try_process_packet_from_peer(packet).await {
                PeerPacketFilterResult::Consumed => continue 'packets,
                PeerPacketFilterResult::Pass(next) => packet = next,
                PeerPacketFilterResult::PassBatch(packets) => {
                    // Resume each packet after the filter that produced it.
                    pending.extend(packets.into_iter().rev().map(|packet| (packet, index)));
                    continue 'packets;
                }
            }
        }
        tracing::error!(?packet, "unhandled packet");
    }
}

pub(crate) fn is_relay_data_packet(packet_type: u8) -> bool {
    super::traffic_metrics::is_relay_data_packet_type(packet_type)
}

pub(crate) fn is_relay_data_zc_packet(packet: &ZCPacket) -> bool {
    let Some(hdr) = packet.peer_manager_header() else {
        return false;
    };

    if hdr.packet_type == PacketType::ForeignNetworkPacket as u8 {
        let inner_packet_type = packet.foreign_network_inner_packet_type();
        if inner_packet_type.is_none() {
            tracing::warn!(
                ?hdr,
                "foreign network packet has unparseable inner peer manager header"
            );
        }
        return inner_packet_type.is_none_or(is_relay_data_packet);
    }

    is_relay_data_packet(hdr.packet_type)
}

fn should_drop_relay_data(
    disable_relay_data: bool,
    packet: &ZCPacket,
    my_peer_id: PeerId,
    ingress: PeerPacketIngress,
    destination_is_attached: impl FnOnce(PeerId) -> bool,
) -> bool {
    disable_relay_data
        && !ingress.is_attached()
        && packet.peer_manager_header().is_some_and(|header| {
            let destination = header.to_peer_id.get();
            destination != my_peer_id
                && is_relay_data_zc_packet(packet)
                && !destination_is_attached(destination)
        })
}

pub(crate) async fn try_handle_foreign_network_packet(
    mut packet: ZCPacket,
    my_peer_id: PeerId,
    peer_map: &PeerMap,
    foreign_network_manager: &ForeignNetworkManager,
    stats_manager: &StatsManager,
    drop_relay_data: bool,
    ingress: PeerPacketIngress,
) -> Result<(), ZCPacket> {
    let pm_header = packet.peer_manager_header().unwrap();
    if pm_header.packet_type != PacketType::ForeignNetworkPacket as u8 {
        return Err(packet);
    }

    let from_peer_id = pm_header.from_peer_id.get();
    let to_peer_id = pm_header.to_peer_id.get();

    // We can't independently verify the sender inside an envelope, so we trust
    // the directly connected shared node to have checked it. Reject credential
    // connections even if one is accidentally added to the backbone.
    if ingress.is_credential() {
        tracing::debug!(
            ?from_peer_id,
            ?to_peer_id,
            "drop foreign network packet from a credential peer"
        );
        return Ok(());
    }

    if drop_relay_data {
        tracing::debug!(
            ?from_peer_id,
            ?to_peer_id,
            inner_packet_type = ?packet.foreign_network_inner_packet_type(),
            "drop foreign network relay data while relay data is disabled"
        );
        return Ok(());
    }

    let Some((foreign_network_name, foreign_peer_id)) =
        packet.foreign_network_hdr().and_then(|foreign_hdr| {
            let network_name = foreign_hdr.get_network_name(packet.payload())?;
            Some((network_name, foreign_hdr.get_dst_peer_id()))
        })
    else {
        tracing::debug!(
            ?from_peer_id,
            ?to_peer_id,
            "drop malformed foreign network packet"
        );
        return Ok(());
    };

    let foreign_network_my_peer_id =
        foreign_network_manager.get_network_peer_id(&foreign_network_name);

    let buf_len = packet.batch_buf_len();
    let packet_count = packet.batch_len() as u64;
    let label_set =
        LabelSet::new().with_label_type(LabelType::NetworkName(foreign_network_name.clone()));
    let add_counter = move |bytes_metric, packets_metric| {
        stats_manager
            .get_counter(bytes_metric, label_set.clone())
            .add(buf_len as u64);
        stats_manager
            .get_counter(packets_metric, label_set)
            .add(packet_count);
    };

    // NOTICE: the to peer id is modified by the src from foreign network my peer id to the origin my peer id
    if to_peer_id == my_peer_id {
        // packet sent from other peer to me, extract the inner packet and forward it
        let Some(inner_packet) = packet.foreign_network_packet() else {
            tracing::debug!(
                ?from_peer_id,
                ?foreign_network_name,
                "drop foreign network packet without a valid inner packet"
            );
            return Ok(());
        };
        add_counter(
            MetricName::TrafficBytesForeignForwardRx,
            MetricName::TrafficPacketsForeignForwardRx,
        );
        if let Err(e) = foreign_network_manager
            .forward_foreign_network_packet(&foreign_network_name, foreign_peer_id, inner_packet)
            .await
        {
            tracing::debug!(
                ?e,
                ?foreign_network_name,
                ?foreign_peer_id,
                "foreign network mgr send_msg_to_peer failed"
            );
        }
        Ok(())
    } else if Some(from_peer_id) == foreign_network_my_peer_id {
        // to_peer_id is my peer id for the foreign network, need to convert to the origin my_peer_id of dst
        let Some(to_peer_id) = peer_map
            .get_origin_my_peer_id(&foreign_network_name, to_peer_id)
            .await
        else {
            tracing::debug!(
                ?foreign_network_name,
                ?to_peer_id,
                "cannot find origin my peer id for foreign network."
            );
            return Err(packet);
        };

        add_counter(
            MetricName::TrafficBytesForeignForwardTx,
            MetricName::TrafficPacketsForeignForwardTx,
        );

        // modify the to_peer id from foreign network my peer id to the origin my peer id
        packet.for_each_packet_mut(|packet| {
            packet
                .mut_peer_manager_header()
                .unwrap()
                .to_peer_id
                .set(to_peer_id);
        });

        // Our trust model excludes credential relays from the shared backbone
        // on every hop. Foreign envelopes therefore use ordinary routes without
        // a separate routing table to bypass credential peers.
        if let Err(e) = peer_map
            .send_msg(packet, to_peer_id, NextHopPolicy::LeastHop)
            .await
        {
            tracing::debug!(
                ?e,
                ?to_peer_id,
                "send_msg_directly failed when forward local generated foreign network packet"
            );
        }
        Ok(())
    } else {
        // target is not me, forward it. try get origin peer id
        add_counter(
            MetricName::TrafficBytesForeignForwardForwarded,
            MetricName::TrafficPacketsForeignForwardForwarded,
        );
        Err(packet)
    }
}

struct PeerManagerRouteInterface {
    my_peer_id: PeerId,
    peers: Weak<PeerMap>,
    foreign_network_client: Weak<ForeignNetworkClient>,
    foreign_network_manager: Weak<ForeignNetworkManager>,
}

#[async_trait::async_trait]
impl RouteInterface for PeerManagerRouteInterface {
    async fn list_peers(&self) -> Vec<PeerId> {
        let Some(foreign_client) = self.foreign_network_client.upgrade() else {
            return vec![];
        };

        let Some(peer_map) = self.peers.upgrade() else {
            return vec![];
        };

        let mut peers = foreign_client.list_public_peers().await;
        peers.extend(peer_map.list_peers_with_conn().await);
        peers
    }

    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    async fn close_peer(&self, peer_id: PeerId) {
        if let Some(peer_map) = self.peers.upgrade() {
            let _ = peer_map.close_peer(peer_id).await;
        }

        if let Some(foreign_client) = self.foreign_network_client.upgrade() {
            let _ = foreign_client.get_peer_map().close_peer(peer_id).await;
        }
    }

    async fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        let public_key = self.peers.upgrade()?.get_peer_public_key(peer_id);
        public_key.or_else(|| {
            let foreign_client = self.foreign_network_client.upgrade()?;
            foreign_client.get_peer_map().get_peer_public_key(peer_id)
        })
    }

    async fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
        let identity_type = self.peers.upgrade()?.get_peer_identity_type(peer_id);
        identity_type.or_else(|| {
            // A shared node that relays our network is a neighbor too.
            let foreign_client = self.foreign_network_client.upgrade()?;
            foreign_client
                .get_peer_map()
                .get_peer_identity_type(peer_id)
        })
    }

    async fn list_foreign_networks(&self) -> ForeignNetworkRouteInfoMap {
        let ret = ForeignNetworkRouteInfoMap::new();
        let Some(foreign_network_manager) = self.foreign_network_manager.upgrade() else {
            return ret;
        };

        let networks = foreign_network_manager
            .list_foreign_network_route_infos()
            .await;
        for info in networks {
            if info.peer_ids.is_empty() {
                continue;
            }

            let last_update = foreign_network_manager
                .get_foreign_network_last_update(&info.network_name)
                .unwrap_or(SystemTime::now());
            ret.insert(
                ForeignNetworkRouteInfoKey {
                    peer_id: self.my_peer_id,
                    network_name: info.network_name,
                },
                ForeignNetworkRouteInfoEntry {
                    foreign_peer_ids: info.peer_ids,
                    last_update: Some(last_update.into()),
                    version: 0,
                    network_secret_digest: info.network_secret_digest,
                    my_peer_id_for_this_network: info.my_peer_id_for_this_network,
                },
            );
        }
        ret
    }
}

pub(crate) async fn send_msg_internal(
    peers: &PeerMap,
    foreign_network_client: &Arc<ForeignNetworkClient>,
    relay_peer_map: &Arc<RelayPeerMap>,
    direct_tx_metrics: Option<&Arc<TrafficMetricRecorder>>,
    msg: ZCPacket,
    dst_peer_id: PeerId,
    p2p_only: bool,
) -> Result<(), Error> {
    let is_latency_first = msg.peer_manager_header().unwrap().is_latency_first();
    let packet_type = msg.peer_manager_header().unwrap().packet_type;
    let policy = get_next_hop_policy(is_latency_first);
    let msg_len = msg.batch_buf_len() as u64;
    let packet_count = msg.batch_len() as u64;
    let latency_first_gateway = if is_latency_first {
        peers
            .get_gateway_peer_id(dst_peer_id, policy.clone())
            .await
            .filter(|gateway| *gateway != dst_peer_id)
    } else {
        None
    };
    let send_result = async {
        if let Some(gateway) = latency_first_gateway
            && (peers.has_peer(gateway) || foreign_network_client.has_next_hop(gateway))
        {
            return relay_peer_map.send_msg(msg, dst_peer_id, policy).await;
        }
        let msg = if let Some(peer) = peers.get_peer_by_id(dst_peer_id) {
            match peer.try_send_msg(msg).await? {
                None => return Ok(()),
                Some(_) if p2p_only => {
                    return Err(Error::PeerNoConnectionError(dst_peer_id));
                }
                Some(msg) => msg,
            }
        } else {
            msg
        };
        if peers.is_self(dst_peer_id) {
            peers.send_msg_directly(msg, dst_peer_id).await
        } else if foreign_network_client.has_next_hop(dst_peer_id) {
            foreign_network_client.send_msg(msg, dst_peer_id).await
        } else if let Some(gateway) = peers.get_gateway_peer_id(dst_peer_id, policy.clone()).await {
            if peers.has_peer(gateway) || foreign_network_client.has_next_hop(gateway) {
                relay_peer_map.send_msg(msg, dst_peer_id, policy).await
            } else {
                tracing::warn!(
                    ?gateway,
                    ?dst_peer_id,
                    "cannot send msg to peer through gateway"
                );
                Err(Error::RouteError(None))
            }
        } else if foreign_network_client.has_next_hop(dst_peer_id) {
            // check foreign network again. so in happy path we can avoid extra check
            foreign_network_client.send_msg(msg, dst_peer_id).await
        } else {
            tracing::debug!(?dst_peer_id, "no gateway for peer");
            Err(Error::RouteError(None))
        }
    }
    .await;

    if send_result.is_ok()
        && let Some(metrics) = direct_tx_metrics
    {
        metrics
            .record_tx_batch(dst_peer_id, packet_type, msg_len, packet_count)
            .await;
    }

    send_result
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use dashmap::DashMap;
    use quanta::Instant;
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;
    use crate::{
        config::runtime::CoreRuntimeConfig,
        config::{CoreConfig, IpPrefix, NetworkIdentity, NodeConfig, ProxyNetworkConfig},
        host::packet::{HostPacketSender, host_packet_channel},
        peers::context::{PeerContext, PeerEvent},
        proto::common::{PeerFeatureFlag, StunInfo},
    };

    impl PeerManagerCore {
        pub(crate) fn new_portable_for_test(
            config: PortablePeerManagerConfig,
            nic_channel: HostPacketSender,
        ) -> anyhow::Result<Self> {
            let runtime_config = CoreRuntimeConfigStore::new(
                CoreRuntimeConfig::default(),
                Arc::new(config.snapshot.clone()),
            );
            let public_ipv6_runtime =
                CorePublicIpv6Runtime::new(runtime_config.clone(), Arc::new(()), Arc::new(()));
            let stun_info_source = Arc::new(RuntimeConfigStunInfoSource(runtime_config.clone()));
            Self::new(
                config,
                Vec::new(),
                runtime_config,
                stun_info_source,
                nic_channel,
                public_ipv6_runtime,
                Arc::new(()),
                None,
                Arc::new(()),
            )
        }
    }

    #[tokio::test]
    async fn packet_batches_resume_at_next_filter_in_order() {
        struct Filter {
            stage: u8,
            seen: Arc<std::sync::Mutex<Vec<(u8, u8)>>>,
        }
        #[async_trait::async_trait]
        impl PeerPacketFilter for Filter {
            async fn try_process_packet_from_peer(
                &self,
                packet: ZCPacket,
            ) -> PeerPacketFilterResult {
                self.seen
                    .lock()
                    .unwrap()
                    .push((self.stage, packet.payload()[0]));
                match self.stage {
                    0 => PeerPacketFilterResult::Consumed,
                    1 | 2 => {
                        let mut extra = packet.clone();
                        extra.mut_payload()[0] += if self.stage == 1 { 10 } else { 1 };
                        PeerPacketFilterResult::PassBatch(vec![packet, extra])
                    }
                    _ => PeerPacketFilterResult::Pass(packet),
                }
            }
        }
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pipelines = (0..4)
            .map(|stage| {
                permanent_peer_pipeline_entry(Box::new(Filter {
                    stage,
                    seen: seen.clone(),
                }))
            })
            .collect::<Vec<_>>();
        process_peer_packet(&pipelines, ZCPacket::new_with_payload(&[0])).await;
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                (3, 0),
                (2, 0),
                (1, 0),
                (0, 0),
                (0, 10),
                (1, 1),
                (0, 1),
                (0, 11),
            ]
        );
    }

    struct RuntimeConfigStunInfoSource(CoreRuntimeConfigStore);

    impl PeerStunInfoSource for RuntimeConfigStunInfoSource {
        fn stun_info(&self) -> StunInfo {
            self.0.snapshot().peer.runtime.stun_info.clone()
        }
    }

    struct SameNetworkContext {
        contains_every_address: bool,
    }

    impl PeerContext for SameNetworkContext {
        fn network_identity(&self) -> NetworkIdentity {
            NetworkIdentity {
                network_name: "test".to_string(),
                network_secret: None,
                network_secret_digest: None,
            }
        }

        fn is_ip_in_same_network(&self, ip: &IpAddr) -> bool {
            self.contains_every_address
                || matches!(ip, IpAddr::V4(ip) if ip.octets()[0..2] == [10, 144])
        }
    }

    #[derive(Default)]
    struct CountingPeerEventSink(AtomicUsize);

    impl crate::events::CoreEventSink for CountingPeerEventSink {
        fn emit(&self, _event: crate::events::CoreEvent) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct DropCountingNicFilter(Arc<AtomicUsize>);

    impl Drop for DropCountingNicFilter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[async_trait::async_trait]
    impl super::super::NicPacketFilter for DropCountingNicFilter {
        async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket> {
            Some(data)
        }
    }

    #[tokio::test]
    async fn full_host_packet_queue_does_not_block_peer_packet_processing() {
        let (nic_channel, mut nic_receiver) = mpsc::channel(1);
        nic_channel
            .send(HostPacket::copy_from_payload(b"queued"))
            .await
            .unwrap();
        let processor = NicPacketProcessor { nic_channel };
        let mut packet = ZCPacket::new_with_payload(b"next");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);

        let result = tokio::time::timeout(
            Duration::from_millis(100),
            processor.try_process_packet_from_peer(packet),
        )
        .await;

        assert!(result.is_ok(), "a full host queue blocked the peer router");
        assert!(matches!(result.unwrap(), PeerPacketFilterResult::Consumed));
        assert_eq!(nic_receiver.try_recv().unwrap().payload(), b"queued");
    }

    #[test]
    fn managed_nic_pipeline_removal_preserves_in_flight_snapshot() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (entry, registration) =
            managed_nic_pipeline_entry(Box::new(DropCountingNicFilter(drops.clone())), &pipeline);
        append_nic_pipeline(&pipeline, entry);
        let reader = pipeline.load_full();

        registration.close();

        assert!(pipeline.load().is_empty());
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        drop(reader);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn managed_pipeline_guard_releases_filter_without_a_runtime() {
        let drops = Arc::new(AtomicUsize::new(0));
        let pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (entry, registration) =
            managed_nic_pipeline_entry(Box::new(DropCountingNicFilter(drops.clone())), &pipeline);
        append_nic_pipeline(&pipeline, entry);

        drop(registration);

        assert!(pipeline.load().is_empty());
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    fn portable_runtime_config(network_name: &str) -> PeerRuntimeConfig {
        PeerRuntimeConfig {
            core: CoreConfig {
                node: NodeConfig {
                    peer_id: None,
                    network_name: network_name.to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            },
            network_identity: NetworkIdentity {
                network_name: network_name.to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            },
            stun_info: StunInfo::default(),
            feature_flags: PeerFeatureFlag::default(),
            secure_mode: None,
            host_routing: HostRoutingPolicy::default(),
        }
    }

    fn credential_secure_mode() -> crate::proto::common::SecureModeConfig {
        let private = StaticSecret::from([7; 32]);
        let public = PublicKey::from(&private);
        crate::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
        }
    }

    fn build_portable_for_test(runtime: PeerRuntimeConfig) -> anyhow::Result<PeerManagerCore> {
        build_portable_config_for_test(PortablePeerManagerConfig::new(runtime))
    }

    fn build_portable_config_for_test(
        config: PortablePeerManagerConfig,
    ) -> anyhow::Result<PeerManagerCore> {
        let (packet_tx, _packet_rx) = host_packet_channel();
        PeerManagerCore::new_portable_for_test(config, packet_tx)
    }

    #[tokio::test]
    async fn portable_peer_manager_builds_and_stops_from_normalized_config() {
        let runtime = portable_runtime_config("portable-net");
        let core = build_portable_for_test(runtime).unwrap();

        assert_eq!(core.context.network_name(), "portable-net");
        assert_ne!(core.context.instance_id(), uuid::Uuid::nil());
        assert_eq!(core.data_compress_algo, CompressorAlgo::None);
        assert!(core.list_foreign_network_infos(false).await.is_empty());

        core.run().await.unwrap();
        let route = core.route_algo_inst.ospf_route().unwrap();
        assert!(route.task_count() > 0);
        assert!(!core.stats_manager().cleanup_task_is_stopped());
        assert!(!core.acl_filter.cleanup_task_is_stopped());
        core.clear_resources().await;
        assert_eq!(route.task_count(), 0);
        assert!(core.stats_manager().cleanup_task_is_stopped());
        assert!(core.acl_filter.cleanup_task_is_stopped());
        assert!(core.foreign_network_manager.is_stopped_for_test().await);
        assert!(
            !core
                .foreign_network_manager
                .admission_is_open_for_test()
                .await
        );
    }
    #[tokio::test]
    async fn runtime_updates_retain_manager_owned_peer_identity() {
        let core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let current = core.runtime_config.snapshot();
        let expected_peer_id = core.my_peer_id();
        let expected_instance_id = current.peer.runtime.core.node.instance_id;
        let mut next = current.as_ref().clone();
        let next_peer = Arc::make_mut(&mut next.peer);
        next_peer.runtime.core.node.peer_id = Some(expected_peer_id.wrapping_add(1));
        next_peer.runtime.core.node.instance_id = Some([1; 16]);
        let submitted = next.peer.clone();

        let published = core.update_runtime_config(next).await.unwrap();

        assert_eq!(
            published.peer.runtime.core.node.peer_id,
            Some(expected_peer_id)
        );
        assert_eq!(
            published.peer.runtime.core.node.instance_id,
            expected_instance_id
        );
        assert_eq!(
            submitted.runtime.core.node.peer_id,
            Some(expected_peer_id.wrapping_add(1))
        );
        assert_eq!(submitted.runtime.core.node.instance_id, Some([1; 16]));
        core.clear_resources().await;
    }

    #[cfg(not(feature = "zstd"))]
    #[tokio::test]
    async fn portable_peer_manager_rejects_requested_unavailable_zstd() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        config.snapshot.flags.data_compress_algo =
            crate::proto::common::CompressionAlgoPb::Zstd.into();

        let error = build_portable_config_for_test(config).err().unwrap();

        assert_eq!(
            error.to_string(),
            "compression algorithm is unavailable in this build: ZstdDefault"
        );
    }

    #[cfg(not(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    )))]
    #[tokio::test]
    async fn portable_peer_manager_rejects_requested_unavailable_aes() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        config.snapshot.flags.enable_encryption = true;
        config.snapshot.flags.encryption_algorithm = "aes-gcm".to_owned();

        let error = build_portable_config_for_test(config).err().unwrap();

        assert_eq!(
            error.to_string(),
            "encryption algorithm is unavailable in this build: aes-gcm"
        );
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_unknown_encryption_algorithm() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        config.snapshot.flags.enable_encryption = true;
        config.snapshot.flags.encryption_algorithm = "rot13".to_owned();

        let error = build_portable_config_for_test(config).err().unwrap();

        assert_eq!(error.to_string(), "invalid encryption algorithm: rot13");
    }

    #[tokio::test]
    async fn unknown_ipv6_has_no_peer_destination() {
        let core = build_portable_for_test(portable_runtime_config("ipv6-net")).unwrap();
        let unknown = "fd00::2".parse().unwrap();

        let (peers, is_self) = core.get_msg_dst_peer_ipv6(&unknown).await;

        assert!(peers.is_empty());
        assert!(!is_self);
    }

    #[cfg(feature = "aes-gcm")]
    #[tokio::test]
    async fn proxy_ip_responses_get_flow_keys_without_classifying_fragments_or_wrapped_data() {
        struct CaptureProxyPackets(mpsc::UnboundedSender<ZCPacket>);

        #[async_trait::async_trait]
        impl PeerPacketFilter for CaptureProxyPackets {
            async fn try_process_packet_from_peer(
                &self,
                packet: ZCPacket,
            ) -> PeerPacketFilterResult {
                let packet_type = packet.peer_manager_header().unwrap().packet_type;
                if [
                    PacketType::Data,
                    PacketType::KcpSrc,
                    PacketType::KcpDst,
                    PacketType::QuicSrc,
                    PacketType::QuicDst,
                ]
                .iter()
                .any(|kind| *kind as u8 == packet_type)
                {
                    self.0.send(packet).unwrap();
                    PeerPacketFilterResult::Consumed
                } else {
                    PeerPacketFilterResult::Pass(packet)
                }
            }
        }

        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("proxy-flow-key"));
        config.snapshot.flags.enable_encryption = true;
        config.snapshot.flags.encryption_algorithm = "aes-gcm".to_owned();
        let core = build_portable_config_for_test(config).unwrap();
        core.run().await.unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        core.add_packet_process_pipeline(Box::new(CaptureProxyPackets(tx)))
            .await;

        let expected = crate::packet::FlowKey {
            src: ([10, 0, 0, 1], 1234).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        };
        for (packet_type, fragment_flags, key) in [
            (PacketType::Data, 0u16, Some(expected)),
            (PacketType::Data, 0x2000, None),
            (PacketType::Data, 1, None),
            (PacketType::KcpSrc, 0, None),
            (PacketType::KcpDst, 0, None),
            (PacketType::QuicSrc, 0, None),
            (PacketType::QuicDst, 0, None),
        ] {
            // Wrapped payloads deliberately resemble IP to check the packet-type guard.
            let mut bytes = vec![0u8; 28];
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
            bytes[6..8].copy_from_slice(&fragment_flags.to_be_bytes());
            bytes[8] = 64;
            bytes[9] = 17;
            bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
            bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
            bytes[22..24].copy_from_slice(&5000u16.to_be_bytes());
            bytes[24..26].copy_from_slice(&8u16.to_be_bytes());
            set_packet_destination(&mut bytes, expected.dst.ip());
            let mut packet = ZCPacket::new_with_payload(&bytes);
            packet.fill_peer_manager_hdr(core.my_peer_id(), core.my_peer_id(), packet_type as u8);
            packet.mut_peer_manager_header().unwrap().set_no_proxy(true);
            assert!(packet.flow_hash.is_none());
            core.send_msg_for_proxy(packet, core.my_peer_id())
                .await
                .unwrap();
            let received = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                received.flow_hash,
                key.map(Into::into),
                "{packet_type:?}/{fragment_flags}"
            );
            assert_eq!(received.payload(), bytes);
        }
        core.clear_resources().await;
    }

    fn set_packet_destination(packet: &mut [u8], destination: IpAddr) {
        match destination {
            IpAddr::V4(destination) => {
                assert_eq!(packet[0] >> 4, 4);
                packet[16..20].copy_from_slice(&destination.octets());
                packet[10..12].fill(0);
                let mut checksum: u32 = packet[..20]
                    .chunks_exact(2)
                    .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
                    .sum();
                while checksum >> 16 != 0 {
                    checksum = (checksum & 0xffff) + (checksum >> 16);
                }
                packet[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
            }
            IpAddr::V6(destination) => {
                assert_eq!(packet[0] >> 4, 6);
                packet[24..40].copy_from_slice(&destination.octets());
            }
        }
    }

    struct DestinationRewriteNicFilter(IpAddr);

    #[async_trait::async_trait]
    impl super::super::NicPacketFilter for DestinationRewriteNicFilter {
        async fn try_process_packet_from_nic(&self, mut packet: ZCPacket) -> Option<ZCPacket> {
            // Leave to_peer_id unset: the router must use the rewritten IP header.
            assert_eq!(packet.peer_manager_header().unwrap().to_peer_id.get(), 0);
            set_packet_destination(packet.mut_payload(), self.0);
            Some(packet)
        }
    }

    async fn check_nic_filter_destination_routing(addresses: [IpAddr; 4]) {
        let [source, original, rewritten, unrouted] = addresses;
        let mut peers = Vec::new();
        let mut receivers = Vec::new();
        for address in [source, original, rewritten] {
            let mut runtime = portable_runtime_config("nic-filter-routing");
            if address.is_ipv4() {
                runtime.core.routes.ipv4 = Some(IpPrefix::new(address, 24).unwrap());
            } else {
                runtime.core.routes.ipv6 = Some(IpPrefix::new(address, 64).unwrap());
            }
            let (sender, receiver) = host_packet_channel();
            let peer = PeerManagerCore::new_portable_for_test(
                PortablePeerManagerConfig::new(runtime),
                sender,
            )
            .unwrap();
            peer.run().await.unwrap();
            peers.push(peer);
            receivers.push(receiver);
        }
        let sender = &peers[0];
        for peer in &peers[1..] {
            let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
            let (client_result, server_result) = tokio::join!(
                sender.add_client_tunnel(client),
                peer.add_tunnel_as_server(server),
            );
            client_result.unwrap();
            server_result.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if sender.get_msg_dst_peer(&original).await == (vec![peers[1].my_peer_id()], false)
                    && sender.get_msg_dst_peer(&rewritten).await
                        == (vec![peers[2].my_peer_id()], false)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both destination routes must be ready before sending");
        assert_eq!(
            sender.get_msg_dst_peer(&unrouted).await,
            (Vec::new(), false)
        );
        sender
            .add_nic_packet_process_pipeline(Box::new(DestinationRewriteNicFilter(rewritten)))
            .await;

        // Exercise both misdelivery to an existing peer and silent loss for an
        // address with no route. Send once per case, without retrying data packets.
        for destination in [original, unrouted] {
            let mut payload = match source {
                IpAddr::V4(source) => {
                    let mut payload = vec![0u8; 20];
                    payload[0] = 0x45;
                    payload[2..4].copy_from_slice(&20u16.to_be_bytes());
                    payload[8] = 64;
                    payload[9] = 253; // Experimental protocol; no transport header.
                    payload[12..16].copy_from_slice(&source.octets());
                    payload
                }
                IpAddr::V6(source) => {
                    let mut payload = vec![0u8; 40];
                    payload[0] = 0x60;
                    payload[6] = 59; // No next header.
                    payload[7] = 64;
                    payload[8..24].copy_from_slice(&source.octets());
                    payload
                }
            };
            set_packet_destination(&mut payload, destination);
            sender
                .send_msg_by_ip(ZCPacket::new_with_payload(&payload), destination, false)
                .await
                .unwrap();

            let packet = tokio::time::timeout(Duration::from_secs(5), receivers[2].recv())
                .await
                .expect("rewritten destination peer did not receive the packet")
                .unwrap()
                .into_core_packet();
            set_packet_destination(&mut payload, rewritten);
            assert_eq!(packet.payload(), payload);
            let header = packet.peer_manager_header().unwrap();
            assert_eq!(header.from_peer_id.get(), sender.my_peer_id());
            assert_eq!(header.to_peer_id.get(), peers[2].my_peer_id());
            assert!(
                tokio::time::timeout(Duration::from_millis(100), receivers[1].recv())
                    .await
                    .is_err(),
                "packet reached the old destination"
            );
        }

        for peer in &peers {
            peer.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn nic_filter_rewritten_ipv4_destination_controls_routing() {
        check_nic_filter_destination_routing([
            "10.82.0.1".parse().unwrap(),
            "10.82.0.2".parse().unwrap(),
            "10.82.0.3".parse().unwrap(),
            "10.82.0.99".parse().unwrap(),
        ])
        .await;
    }

    #[tokio::test]
    async fn nic_filter_rewritten_ipv6_destination_controls_routing() {
        check_nic_filter_destination_routing([
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            "fd00::3".parse().unwrap(),
            "fd00::99".parse().unwrap(),
        ])
        .await;
    }

    #[tokio::test]
    async fn nic_filter_routes_remote_ipv6_subnet_last_address_as_unicast() {
        check_nic_filter_destination_routing([
            "fd00:1::1".parse().unwrap(),
            "fd00:1::2".parse().unwrap(),
            "fd00:2::ffff:ffff:ffff:ffff".parse().unwrap(),
            "fd00:1::99".parse().unwrap(),
        ])
        .await;
    }

    #[tokio::test]
    async fn foreign_network_stop_waits_for_inflight_admission() {
        let core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let manager = core.foreign_network_manager.clone();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let admission_manager = manager.clone();
        let admission_entered = entered.clone();
        let admission_release = release.clone();
        let admission = tokio::spawn(async move {
            admission_manager
                .hold_admission_for_test(admission_entered, admission_release)
                .await
        });
        entered.notified().await;

        let stop_manager = manager.clone();
        let stop = tokio::spawn(async move { stop_manager.stop().await });
        tokio::task::yield_now().await;
        assert!(!stop.is_finished());

        release.notify_waiters();
        admission.await.unwrap().unwrap();
        stop.await.unwrap();
        assert!(manager.is_stopped_for_test().await);
        assert!(!manager.admission_is_open_for_test().await);

        core.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_manager_uses_host_context_adapters() {
        let config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        let runtime_config = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(config.snapshot.clone()),
        );
        let public_ipv6_runtime =
            CorePublicIpv6Runtime::new(runtime_config.clone(), Arc::new(()), Arc::new(()));
        let events = Arc::new(CountingPeerEventSink::default());
        let (packet_tx, _packet_rx) = host_packet_channel();

        let core = PeerManagerCore::new(
            config,
            Vec::new(),
            runtime_config,
            Arc::new(()),
            packet_tx,
            public_ipv6_runtime,
            events.clone(),
            None,
            Arc::new(()),
        )
        .unwrap();

        core.context.issue_event(PeerEvent::PeerAdded(99));
        assert_eq!(events.0.load(Ordering::Relaxed), 1);
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_assembly_preserves_submitted_acl_groups() {
        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        let acl = crate::proto::acl::Acl {
            acl_v1: Some(crate::proto::acl::AclV1 {
                chains: Vec::new(),
                group: Some(crate::proto::acl::GroupInfo {
                    declares: vec![crate::proto::acl::GroupIdentity {
                        group_name: "ops".to_owned(),
                        group_secret: "ops-secret".to_owned(),
                    }],
                    members: vec!["ops".to_owned()],
                }),
            }),
        };
        config.snapshot.set_acl_groups(Some(&acl));
        let (packet_tx, _packet_rx) = host_packet_channel();

        let core = PeerManagerCore::new_portable_for_test(config, packet_tx).unwrap();

        let groups = core.context.peer_groups(86);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group_name, "ops");
        assert!(groups[0].verify("ops-secret", 86));
        assert_eq!(core.context.acl_group_declarations()[0].group_name, "ops");
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn credential_peer_policy_sync_excludes_group_material() {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.network_identity.network_secret = None;
        runtime.network_identity.network_secret_digest = None;
        runtime.secure_mode = Some(credential_secure_mode());
        let core = Arc::new(build_portable_for_test(runtime).unwrap());

        let acl = crate::proto::acl::Acl {
            acl_v1: Some(crate::proto::acl::AclV1 {
                chains: Vec::new(),
                group: Some(crate::proto::acl::GroupInfo {
                    declares: vec![crate::proto::acl::GroupIdentity {
                        group_name: "ops".to_owned(),
                        group_secret: "ops-secret".to_owned(),
                    }],
                    members: vec!["ops".to_owned()],
                }),
            }),
        };
        let mut services = CoreRuntimeConfig::default();
        services.acl.acl = Some(acl.clone());
        let mut source_peer = core.runtime_config.snapshot().peer.as_ref().clone();
        source_peer.set_acl_groups(Some(&acl));
        let source = CoreRuntimeConfigStore::new(services, Arc::new(source_peer));

        core.follow_network_policy(source.clone(), vec!["ops".to_owned()])
            .await
            .unwrap();

        let applied = core.runtime_config.snapshot();
        assert!(applied.peer.acl_group_declarations.is_empty());
        assert!(applied.peer.peer_group_memberships.is_empty());
        assert!(
            applied
                .services
                .acl
                .acl
                .as_ref()
                .unwrap()
                .acl_v1
                .as_ref()
                .unwrap()
                .group
                .is_none()
        );

        source.update_services(|services| {
            services.acl.tcp_whitelist = vec!["22".to_owned()];
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let applied = core.runtime_config.snapshot();
                if applied.services.acl.tcp_whitelist == ["22"] {
                    assert!(
                        applied
                            .services
                            .acl
                            .acl
                            .as_ref()
                            .unwrap()
                            .acl_v1
                            .as_ref()
                            .unwrap()
                            .group
                            .is_none()
                    );
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn node_snapshot_exposes_normalized_runtime_state() {
        let instance_id = uuid::Uuid::from_u128(0x00112233445566778899aabbccddeeff);
        let mut runtime = portable_runtime_config("portable-net");
        runtime.core.node.instance_id = Some(*instance_id.as_bytes());
        runtime.core.node.hostname = Some("portable-node".to_owned());
        runtime.core.routes.ipv4 = Some(IpPrefix::new("10.20.0.91".parse().unwrap(), 16).unwrap());
        runtime.core.routes.proxy_networks = vec![ProxyNetworkConfig {
            real: IpPrefix::new("10.40.0.0".parse().unwrap(), 16).unwrap(),
            mapped: Some(IpPrefix::new("10.50.0.0".parse().unwrap(), 16).unwrap()),
        }];
        runtime.stun_info.public_ip = vec!["192.0.2.91".to_owned()];
        let core = build_portable_for_test(runtime).unwrap();
        let listener = Url::parse("tcp://0.0.0.0:11010").unwrap();

        let snapshot = core.node_snapshot(vec![listener.clone()]).await;

        assert_eq!(snapshot.peer_id, core.my_peer_id());
        assert_eq!(snapshot.instance_id, instance_id);
        assert_eq!(snapshot.hostname, "portable-node");
        assert_eq!(snapshot.ipv4_addr, Some("10.20.0.91/16".parse().unwrap()));
        assert_eq!(snapshot.proxy_networks.len(), 1);
        assert_eq!(snapshot.listeners, vec![listener]);
        assert_eq!(snapshot.stun_info.public_ip, vec!["192.0.2.91"]);
        assert_eq!(snapshot.version, env!("CARGO_PKG_VERSION"));
        assert!(snapshot.public_ipv6_addr.is_none());
        assert!(snapshot.ipv6_public_addr_prefix.is_none());

        let dns_identity = core.dns_route_identity();
        assert_eq!(
            dns_identity,
            (
                "portable-node".to_owned(),
                Some("10.20.0.91/16".parse::<cidr::Ipv4Inet>().unwrap().into()),
            )
        );
    }

    #[tokio::test]
    async fn portable_peer_manager_auth_uses_managed_credentials() {
        let admin_a = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let admin_b = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let generated = admin_a.credential_manager().generate_credential(
            vec!["guest".to_owned()],
            false,
            Vec::new(),
            Duration::from_secs(3600),
        );
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public_key = PublicKey::from(&StaticSecret::from(private_bytes));

        assert!(
            admin_a
                .context
                .is_pubkey_trusted(public_key.as_bytes(), "portable-net")
        );
        assert!(
            !admin_a
                .context
                .is_pubkey_trusted(public_key.as_bytes(), "other")
        );
        let trusted = admin_a.context.trusted_credential_pubkeys("secret");
        assert_eq!(trusted.len(), 1);

        let propagated_key = trusted[0].credential.as_ref().unwrap().pubkey.clone();
        admin_b.context.update_trusted_keys(
            std::collections::HashMap::from([(
                propagated_key.clone(),
                crate::peers::context::TrustedKeyMetadata {
                    source: crate::peers::context::TrustedKeySource::OspfCredential,
                    expiry_unix: None,
                },
            )]),
            "portable-net",
        );
        assert!(
            admin_b
                .context
                .is_pubkey_trusted(&propagated_key, "portable-net")
        );
        assert!(admin_b.context.is_pubkey_trusted_with_source(
            &propagated_key,
            "portable-net",
            crate::peers::context::TrustedKeySource::OspfCredential,
        ));
        assert!(!admin_b.context.is_pubkey_trusted_with_source(
            &propagated_key,
            "portable-net",
            crate::peers::context::TrustedKeySource::OspfNode,
        ));

        assert!(
            admin_a
                .credential_manager()
                .revoke_credential(&generated.credential_id)
                .unwrap()
        );
        admin_b
            .context
            .update_trusted_keys(std::collections::HashMap::new(), "portable-net");
        assert!(
            !admin_b
                .context
                .is_pubkey_trusted(&propagated_key, "portable-net")
        );
    }

    #[tokio::test]
    async fn ipv4_broadcast_uses_local_subnet() {
        for (prefix, dst, expected) in [
            (Some(24), "10.126.126.255", true),
            (Some(24), "203.0.113.255", false),
            (Some(16), "203.0.255.255", false),
            (Some(31), "10.126.126.11", false),
            (Some(32), "10.126.126.10", false),
            (None, "10.126.126.255", false),
            (None, "255.255.255.255", true),
            (None, "224.0.0.1", true),
        ] {
            let mut runtime = portable_runtime_config("portable-net");
            runtime.core.routes.ipv4 =
                prefix.map(|len| IpPrefix::new("10.126.126.10".parse().unwrap(), len).unwrap());
            let core = build_portable_for_test(runtime).unwrap();
            assert_eq!(
                core.outbound_packet_router
                    .is_all_peers_broadcast_ipv4(&dst.parse().unwrap()),
                expected,
                "prefix {prefix:?}, destination {dst}",
            );
        }
    }

    #[tokio::test]
    async fn ipv6_broadcast_uses_local_subnet() {
        for (prefix, dst, expected) in [
            (Some(64), "fd00:1::ffff:ffff:ffff:ffff", true),
            (Some(64), "fd00:2::ffff:ffff:ffff:ffff", false),
            (Some(126), "fd00:1::3", true),
            (Some(127), "fd00:1::1", false),
            (Some(128), "fd00:1::1", false),
            (Some(128), "fd00:1::2", false),
            (None, "fd00:1::ffff:ffff:ffff:ffff", false),
            (None, "ff02::1", true),
        ] {
            let mut runtime = portable_runtime_config("portable-net");
            runtime.core.routes.ipv6 =
                prefix.map(|len| IpPrefix::new("fd00:1::1".parse().unwrap(), len).unwrap());
            let core = build_portable_for_test(runtime).unwrap();
            assert_eq!(
                core.outbound_packet_router
                    .is_all_peers_broadcast_ipv6(&dst.parse().unwrap()),
                expected,
                "prefix {prefix:?}, destination {dst}",
            );
        }
    }

    #[tokio::test]
    async fn portable_host_policy_controls_local_exit_node_fallback() {
        let external_ipv4 = Ipv4Addr::new(203, 0, 113, 10);
        let default_core =
            build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        assert_eq!(
            default_core.get_msg_dst_peer_ipv4(&external_ipv4).await,
            (Vec::new(), false)
        );

        let mut runtime = portable_runtime_config("portable-net");
        runtime.host_routing.local_exit_node_fallback = true;
        let fallback_core = build_portable_for_test(runtime).unwrap();
        assert_eq!(
            fallback_core.get_msg_dst_peer_ipv4(&external_ipv4).await,
            (vec![fallback_core.my_peer_id()], true)
        );
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_inconsistent_network_names() {
        let mut runtime = portable_runtime_config("identity-net");
        runtime.core.node.network_name = "node-net".to_owned();
        let (packet_tx, _packet_rx) = host_packet_channel();

        let result = PeerManagerCore::new_portable_for_test(
            PortablePeerManagerConfig::new(runtime),
            packet_tx,
        );

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_unavailable_config_capabilities() {
        let mut digest_mismatch = portable_runtime_config("portable-net");
        digest_mismatch.network_identity.network_secret_digest = Some([1; 32]);
        assert!(build_portable_for_test(digest_mismatch).is_err());

        let mut secure_without_keys = portable_runtime_config("portable-net");
        secure_without_keys.secure_mode = Some(crate::proto::common::SecureModeConfig {
            enabled: true,
            ..Default::default()
        });
        assert!(build_portable_for_test(secure_without_keys).is_err());

        let mut mismatched_keys = portable_runtime_config("portable-net");
        mismatched_keys.secure_mode = Some(credential_secure_mode());
        mismatched_keys
            .secure_mode
            .as_mut()
            .unwrap()
            .local_public_key = Some(BASE64_STANDARD.encode([9; 32]));
        assert!(build_portable_for_test(mismatched_keys).is_err());

        let mut credential_without_secure_mode = portable_runtime_config("portable-net");
        credential_without_secure_mode
            .network_identity
            .network_secret = None;
        credential_without_secure_mode
            .network_identity
            .network_secret_digest = None;
        assert!(build_portable_for_test(credential_without_secure_mode).is_err());
    }

    /// Connects `core` to a plaintext peer that uses `identity`, with `core`
    /// answering or dialing, and returns the admission result of `core`.
    async fn connect_plaintext_peer(
        core: &PeerManagerCore,
        identity: NetworkIdentity,
        core_dials: bool,
    ) -> Result<(), Error> {
        let (core_tunnel, peer_tunnel) = crate::tunnel::ring::create_ring_tunnel_pair();
        let mut peer = PeerConn::new(
            4242,
            Arc::new(crate::peers::test_support::NoopPeerContext::new(identity)),
            peer_tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        if core_dials {
            let (ret, peer_ret) = tokio::join!(
                core.add_client_tunnel(core_tunnel),
                peer.do_handshake_as_server_ext(|_, _| Ok(()))
            );
            peer_ret.unwrap();
            ret.map(|_| ())
        } else {
            let (ret, peer_ret) = tokio::join!(
                core.add_tunnel_as_server(core_tunnel),
                peer.do_handshake_as_client()
            );
            peer_ret.unwrap();
            ret
        }
    }

    #[tokio::test]
    async fn plaintext_peer_requires_matching_network_identity() {
        for private_mode in [false, true] {
            for core_dials in [false, true] {
                let mut config =
                    PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
                config.snapshot.flags.private_mode = private_mode;
                let core = build_portable_config_for_test(config).unwrap();
                let case = format!("private_mode={private_mode}, core_dials={core_dials}");

                for identity in [
                    NetworkIdentity::new_credential("portable-net".to_owned()),
                    NetworkIdentity::new("portable-net".to_owned(), "wrong".to_owned()),
                ] {
                    let ret = connect_plaintext_peer(&core, identity, core_dials).await;
                    let Err(Error::SecretKeyError(message)) = ret else {
                        panic!("unexpected identity check result ({case}): {ret:?}");
                    };
                    assert_eq!(message, "network identity not match", "{case}");
                    assert!(core.peers.list_peers().is_empty(), "{case}");
                }

                connect_plaintext_peer(
                    &core,
                    NetworkIdentity::new("portable-net".to_owned(), "secret".to_owned()),
                    core_dials,
                )
                .await
                .unwrap();
                core.clear_resources().await;
            }
        }
    }

    #[tokio::test]
    async fn trusted_credential_peer_is_admitted_without_a_secret_digest() {
        let mut admin_runtime = portable_runtime_config("portable-net");
        let admin_key = StaticSecret::from([9; 32]);
        admin_runtime.secure_mode = Some(crate::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(admin_key.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(PublicKey::from(&admin_key).as_bytes())),
        });
        let admin = build_portable_for_test(admin_runtime).unwrap();
        let generated = admin.credential_manager().generate_credential(
            Vec::new(),
            false,
            Vec::new(),
            Duration::from_secs(3600),
        );
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let credential_key = StaticSecret::from(private_bytes);

        for (key, trusted) in [(credential_key, true), (StaticSecret::from([7; 32]), false)] {
            let mut runtime = portable_runtime_config("portable-net");
            runtime.network_identity = NetworkIdentity::new_credential("portable-net".to_owned());
            runtime.secure_mode = Some(crate::proto::common::SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(key.as_bytes())),
                local_public_key: Some(BASE64_STANDARD.encode(PublicKey::from(&key).as_bytes())),
            });
            let client = build_portable_for_test(runtime).unwrap();
            let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
            let (_, admitted) = tokio::join!(
                client.add_client_tunnel(left),
                admin.add_tunnel_as_server(right)
            );
            assert_eq!(admitted.is_ok(), trusted, "{admitted:?}");
            client.clear_resources().await;
        }
        admin.clear_resources().await;
    }

    #[tokio::test]
    async fn credential_client_reconnects_after_the_learned_peer_key_expires() {
        use crate::peers::context::{TrustedKeyMetadata, TrustedKeySource};

        let network = "portable-net";
        let admin_key = StaticSecret::from([9; 32]);
        let admin_public = PublicKey::from(&admin_key);
        let mut admin_runtime = portable_runtime_config(network);
        admin_runtime.secure_mode = Some(crate::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(admin_key.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(admin_public.as_bytes())),
        });
        let admin = build_portable_for_test(admin_runtime).unwrap();
        let mut client_runtime = portable_runtime_config(network);
        client_runtime.network_identity = NetworkIdentity::new_credential(network.to_owned());
        client_runtime.secure_mode = Some(credential_secure_mode());
        let client = build_portable_for_test(client_runtime).unwrap();
        let client_public = PublicKey::from(&StaticSecret::from([7; 32]));
        for (node, public, source) in [
            (&admin, client_public, TrustedKeySource::OspfCredential),
            (&client, admin_public, TrustedKeySource::OspfNode),
        ] {
            node.context.update_trusted_keys(
                std::collections::HashMap::from([(
                    public.as_bytes().to_vec(),
                    TrustedKeyMetadata {
                        source,
                        expiry_unix: None,
                    },
                )]),
                network,
            );
        }

        let connect = || async {
            let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
            let (sent, received) = tokio::join!(
                client.add_client_tunnel(left),
                admin.add_tunnel_as_server(right)
            );
            received.unwrap();
            sent.unwrap()
        };
        let key = crate::peers::conn::peer_session::SessionKey::new(
            network.to_owned(),
            admin.my_peer_id(),
        );
        let (id, _) = connect().await;
        assert_eq!(
            client.peers.get_peer_identity_type(id),
            Some(PeerIdentityType::Admin)
        );
        let shared = client.peer_session_store.get(&key).unwrap();
        client.peers.close_peer(id).await.unwrap();

        // The route entry that carried the admin key expires while offline.
        client.context.remove_trusted_keys(network);
        connect().await;
        assert_eq!(
            client.peers.get_peer_identity_type(id),
            Some(PeerIdentityType::SharedNode)
        );
        let current = client.peer_session_store.get(&key).unwrap();
        assert!(Arc::ptr_eq(&current, &shared));
        client.clear_resources().await;
        admin.clear_resources().await;
    }

    #[tokio::test]
    async fn last_foreign_peer_can_reconnect_without_a_hint() {
        let portable = |name: &str| {
            let mut runtime = portable_runtime_config(name);
            runtime.network_identity = NetworkIdentity::new(name.into(), format!("{name}-secret"));
            runtime.secure_mode = Some(credential_secure_mode());
            let mut config = PortablePeerManagerConfig::new(runtime);
            config.snapshot.flags.relay_network_whitelist = "guest".into();
            build_portable_config_for_test(config).unwrap()
        };
        let client = portable("guest");
        let server = portable("portal");
        let network = &server.foreign_network_manager;
        let key =
            crate::peers::conn::peer_session::SessionKey::new("guest".into(), client.my_peer_id());
        let connect = || async {
            let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
            let (sent, received) = tokio::join!(
                client.add_client_tunnel(left),
                server.add_tunnel_as_server_with_origin(right, PeerConnectionOrigin::Listener)
            );
            let admitted = received.unwrap();
            sent.unwrap();
            admitted
        };
        let (id, conn) = connect().await;
        let old = server.peer_session_store.get(&key).unwrap();
        network.close_peer_conn(id, &conn).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while network.get_network_peer_id("guest").is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(connect().await.0, id);
        let current = server.peer_session_store.get(&key).unwrap();
        assert!(!old.is_valid());
        assert!(old.root_key() != current.root_key());
        client.clear_resources().await;
        server.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_manager_accepts_credential_client_config() {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.network_identity.network_secret = None;
        runtime.network_identity.network_secret_digest = None;
        runtime.secure_mode = Some(credential_secure_mode());

        let core = build_portable_for_test(runtime).unwrap();
        assert!(core.context.feature_flags().is_credential_peer);
        assert!(core.context.network_identity().network_secret.is_none());
        assert!(core.is_secure_mode_enabled);
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_manager_accepts_legacy_unlimited_limits() {
        let runtime = portable_runtime_config("portable-net");
        let mut flags = PortablePeerManagerConfig::new(runtime.clone())
            .snapshot
            .flags;
        flags.instance_recv_bps_limit = u64::MAX;
        flags.foreign_relay_bps_limit = u64::MAX;
        let mut config = PortablePeerManagerConfig::new(runtime.clone());
        config.snapshot = PeerRuntimeSnapshot::new(runtime, flags);

        let core = build_portable_config_for_test(config).unwrap();
        assert!(core.context.recv_limiter("portable-net", false).is_none());
        assert!(core.context.recv_limiter("foreign-net", true).is_none());
        core.clear_resources().await;
    }

    #[tokio::test]
    async fn portable_peer_manager_builds_configured_recv_limiters() {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.core.traffic.instance_recv_bps_limit = Some(1024);
        runtime.core.traffic.foreign_relay_bps_limit = Some(2048);
        let core = build_portable_for_test(runtime).unwrap();

        let instance_a = core.context.recv_limiter("portable-net", false).unwrap();
        let instance_b = core.context.recv_limiter("other-net", false).unwrap();
        assert!(Arc::ptr_eq(&instance_a, &instance_b));

        let foreign_a = core.context.recv_limiter("foreign-a", true).unwrap();
        let foreign_a_again = core.context.recv_limiter("foreign-a", true).unwrap();
        let foreign_b = core.context.recv_limiter("foreign-b", true).unwrap();
        let foreign_named_instance = core.context.recv_limiter("instance", true).unwrap();
        assert!(Arc::ptr_eq(&foreign_a, &foreign_a_again));
        assert!(!Arc::ptr_eq(&foreign_a, &foreign_b));
        assert!(!Arc::ptr_eq(&instance_a, &foreign_a));
        assert!(!Arc::ptr_eq(&instance_a, &foreign_named_instance));

        core.clear_resources().await;
        assert!(core.context.recv_limiter("portable-net", false).is_none());
        assert!(core.context.recv_limiter("foreign-a", true).is_none());
    }

    #[tokio::test]
    async fn portable_peer_manager_rejects_invalid_identity_and_prefixes() {
        let mut digest_only = portable_runtime_config("portable-net");
        digest_only.network_identity.network_secret = None;
        digest_only.network_identity.network_secret_digest = Some([1; 32]);
        assert!(build_portable_for_test(digest_only).is_err());

        let mut wrong_family = portable_runtime_config("portable-net");
        wrong_family.core.routes.ipv4 = Some(IpPrefix {
            address: "2001:db8::1".parse().unwrap(),
            prefix_len: 64,
        });
        assert!(build_portable_for_test(wrong_family).is_err());

        let mut proxy_host_bits = portable_runtime_config("portable-net");
        proxy_host_bits.core.routes.proxy_networks = vec![crate::config::ProxyNetworkConfig {
            real: IpPrefix::new("10.50.0.7".parse().unwrap(), 16).unwrap(),
            mapped: None,
        }];
        assert!(build_portable_for_test(proxy_host_bits).is_err());

        let mut wrong_proxy_family = portable_runtime_config("portable-net");
        wrong_proxy_family.core.routes.proxy_networks = vec![crate::config::ProxyNetworkConfig {
            real: IpPrefix::new("10.50.0.0".parse().unwrap(), 16).unwrap(),
            mapped: Some(IpPrefix::new("2001:db8::".parse().unwrap(), 64).unwrap()),
        }];
        assert!(build_portable_for_test(wrong_proxy_family).is_err());

        let mut advertised = portable_runtime_config("portable-net");
        advertised
            .core
            .routes
            .advertised_routes
            .push(IpPrefix::new("10.60.0.0".parse().unwrap(), 16).unwrap());
        assert!(build_portable_for_test(advertised).is_err());

        let mut foreign = portable_runtime_config("portable-net");
        foreign
            .core
            .routes
            .foreign_networks
            .push(crate::config::ForeignNetworkConfig {
                name: "other-net".to_owned(),
                cidrs: Vec::new(),
            });
        assert!(build_portable_for_test(foreign).is_err());
    }

    #[test]
    fn portable_peer_manager_reports_missing_tokio_runtime() {
        let result = build_portable_for_test(portable_runtime_config("portable-net"));

        let Err(error) = result else {
            panic!("construction outside Tokio must fail");
        };
        assert!(error.to_string().contains("entered Tokio runtime"));
    }

    #[test]
    fn recent_traffic_fanout_policy_only_marks_single_peer() {
        assert!(should_mark_recent_traffic_for_fanout(0));
        assert!(should_mark_recent_traffic_for_fanout(1));
        assert!(!should_mark_recent_traffic_for_fanout(2));
    }

    fn resolved_remote_addr_from_url(addr: Option<&str>) -> Option<ProtoUrl> {
        addr.map(|addr| Url::parse(addr).unwrap().into())
    }

    #[test]
    fn resolved_remote_addr_check_rejects_virtual_network_ip() {
        let context: ArcPeerContext = Arc::new(SameNetworkContext {
            contains_every_address: false,
        });
        let resolved_remote_addr = resolved_remote_addr_from_url(Some("tcp://10.144.0.2:1234"));

        let err =
            check_resolved_remote_addr_not_from_virtual_network(&context, resolved_remote_addr);

        assert!(matches!(err, Err(Error::Other(_))));
    }

    #[test]
    fn resolved_remote_addr_check_allows_external_or_non_ip_sources() {
        let context: ArcPeerContext = Arc::new(SameNetworkContext {
            contains_every_address: false,
        });
        for resolved_remote_addr_url in [
            Some("tcp://192.0.2.10:1234"),
            Some("tcp://example.test:1234"),
            Some("ring://peer"),
            Some("unix:///tmp/easytier.sock"),
            None,
        ] {
            assert!(
                check_resolved_remote_addr_not_from_virtual_network(
                    &context,
                    resolved_remote_addr_from_url(resolved_remote_addr_url),
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn resolved_remote_addr_check_allows_loopback_inside_virtual_network() {
        let context: ArcPeerContext = Arc::new(SameNetworkContext {
            contains_every_address: true,
        });
        let resolved_remote_addr = resolved_remote_addr_from_url(Some("tcp://127.0.0.1:1234"));

        let ret =
            check_resolved_remote_addr_not_from_virtual_network(&context, resolved_remote_addr);

        assert!(ret.is_ok());
    }

    #[test]
    fn disable_relay_data_classifies_data_plane_packets_only() {
        for packet_type in [
            PacketType::Data,
            PacketType::KcpSrc,
            PacketType::KcpDst,
            PacketType::QuicSrc,
            PacketType::QuicDst,
            PacketType::DataWithKcpSrcModified,
            PacketType::DataWithQuicSrcModified,
            PacketType::ForeignNetworkPacket,
        ] {
            assert!(is_relay_data_packet(packet_type as u8));
        }

        for packet_type in [
            PacketType::RpcReq,
            PacketType::RpcResp,
            PacketType::Ping,
            PacketType::Pong,
            PacketType::HandShake,
            PacketType::NoiseHandshakeMsg1,
            PacketType::NoiseHandshakeMsg2,
            PacketType::NoiseHandshakeMsg3,
            PacketType::RelayHandshake,
            PacketType::RelayHandshakeAck,
        ] {
            assert!(!is_relay_data_packet(packet_type as u8));
        }
    }

    #[test]
    fn disable_relay_data_inspects_foreign_network_inner_packet_type() {
        let network_name = "net1".to_string();

        let mut rpc_packet = ZCPacket::new_with_payload(b"rpc");
        rpc_packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        let mut foreign_rpc_packet =
            ZCPacket::new_for_foreign_network(&network_name, 2, &rpc_packet);
        foreign_rpc_packet.fill_peer_manager_hdr(10, 20, PacketType::ForeignNetworkPacket as u8);

        assert_eq!(
            foreign_rpc_packet.foreign_network_inner_packet_type(),
            Some(PacketType::RpcReq as u8)
        );
        assert!(!is_relay_data_zc_packet(&foreign_rpc_packet));

        let mut data_packet = ZCPacket::new_with_payload(b"data");
        data_packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        let mut foreign_data_packet =
            ZCPacket::new_for_foreign_network(&network_name, 2, &data_packet);
        foreign_data_packet.fill_peer_manager_hdr(10, 20, PacketType::ForeignNetworkPacket as u8);

        assert_eq!(
            foreign_data_packet.foreign_network_inner_packet_type(),
            Some(PacketType::Data as u8)
        );
        assert!(is_relay_data_zc_packet(&foreign_data_packet));
    }

    fn data_packet(from_peer_id: PeerId, to_peer_id: PeerId) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(b"data");
        packet.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::Data as u8);
        packet
    }

    #[test]
    fn forged_attached_source_header_does_not_bypass_relay_disable() {
        let packet = data_packet(77, 3);
        for origin in [
            PeerConnectionOrigin::Manual,
            PeerConnectionOrigin::Direct,
            PeerConnectionOrigin::Listener,
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let network_ingress = PeerPacketIngress::Peer {
                peer_id: 2,
                conn_id: PeerConnId::new_v4(),
                origin,
                noise_identity: None,
            };

            assert!(should_drop_relay_data(
                true,
                &packet,
                1,
                network_ingress,
                |_| false,
            ));
        }
    }

    #[test]
    fn relay_policy_skips_unneeded_destination_lookups() {
        let ingress = PeerPacketIngress::Peer {
            peer_id: 2,
            conn_id: PeerConnId::new_v4(),
            origin: PeerConnectionOrigin::Listener,
            noise_identity: None,
        };
        for (disabled, to) in [(false, 3), (true, 1)] {
            assert!(!should_drop_relay_data(
                disabled,
                &data_packet(2, to),
                1,
                ingress,
                |_| panic!("relay allowed or local delivery"),
            ));
        }
    }

    #[test]
    fn attached_ingress_and_destination_bypass_relay_disable() {
        let packet = data_packet(2, 3);
        let attached_ingress = PeerPacketIngress::Peer {
            peer_id: 2,
            conn_id: PeerConnId::new_v4(),
            origin: PeerConnectionOrigin::Attached,
            noise_identity: None,
        };
        let network_ingress = PeerPacketIngress::Peer {
            peer_id: 2,
            conn_id: PeerConnId::new_v4(),
            origin: PeerConnectionOrigin::Listener,
            noise_identity: None,
        };

        assert!(!should_drop_relay_data(
            true,
            &packet,
            1,
            attached_ingress,
            |_| panic!("attached ingress needs no destination lookup"),
        ));
        assert!(!should_drop_relay_data(
            true,
            &packet,
            1,
            network_ingress,
            |_| true,
        ));
    }

    fn route_with_ipv4(
        peer_id: u32,
        ipv4_addr: Option<std::net::Ipv4Addr>,
    ) -> crate::proto::core_peer::peer::Route {
        crate::proto::core_peer::peer::Route {
            peer_id,
            ipv4_addr: ipv4_addr.map(|addr| cidr::Ipv4Inet::new(addr, 24).unwrap().into()),
            ..Default::default()
        }
    }

    #[test]
    fn ipv4_broadcast_peer_selection_skips_peers_without_ipv4() {
        let routes = vec![
            route_with_ipv4(1, Some(std::net::Ipv4Addr::new(10, 126, 126, 1))),
            route_with_ipv4(2, None),
            route_with_ipv4(3, Some(std::net::Ipv4Addr::new(10, 126, 126, 3))),
            route_with_ipv4(4, None),
        ];

        assert_eq!(
            PeerOutboundPacketRouter::select_ipv4_broadcast_peers(&routes, 3),
            vec![1]
        );
    }

    #[test]
    fn gc_recent_traffic_removes_expired_and_connected_entries() {
        let stale_peer = 1;
        let direct_peer = 2;
        let active_peer = 3;
        let recent_have_traffic = DashMap::new();

        recent_have_traffic.insert(
            stale_peer,
            Instant::now() - RECENT_HAVE_TRAFFIC_TTL - Duration::from_millis(1),
        );
        recent_have_traffic.insert(direct_peer, Instant::now());
        recent_have_traffic.insert(active_peer, Instant::now());

        let future_peer = 4;
        recent_have_traffic.insert(future_peer, Instant::now() + Duration::from_secs(1));

        gc_recent_traffic_entries(&recent_have_traffic, Instant::now(), |peer_id| {
            peer_id == direct_peer
        });

        assert!(!recent_have_traffic.contains_key(&stale_peer));
        assert!(!recent_have_traffic.contains_key(&direct_peer));
        assert!(recent_have_traffic.contains_key(&active_peer));
        assert!(recent_have_traffic.contains_key(&future_peer));
    }

    #[test]
    fn recent_traffic_notifies_only_when_demand_becomes_active() {
        let tracker = RecentTrafficTracker::new(1);
        let peer_id = 2;
        let signal = tracker.p2p_demand_notify();

        let initial_version = signal.version();
        tracker.mark(peer_id, false, true, |_| false);
        assert_eq!(signal.version(), initial_version + 1);

        let first_seen = *tracker.recent_have_traffic.get(&peer_id).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        tracker.mark(peer_id, false, true, |_| false);
        assert_eq!(
            signal.version(),
            initial_version + 1,
            "fresh demand should not wake all p2p workers again"
        );
        let refreshed_seen = *tracker.recent_have_traffic.get(&peer_id).unwrap();
        assert!(refreshed_seen > first_seen);

        if let Some(mut last_seen) = tracker.recent_have_traffic.get_mut(&peer_id) {
            *last_seen = Instant::now() - RECENT_HAVE_TRAFFIC_TTL - Duration::from_millis(1);
        }
        tracker.mark(peer_id, false, true, |_| false);
        assert_eq!(signal.version(), initial_version + 2);
    }

    #[test]
    fn recent_traffic_tolerates_future_timestamps() {
        let tracker = RecentTrafficTracker::new(1);
        let peer_id = 2;
        tracker
            .recent_have_traffic
            .insert(peer_id, Instant::now() + Duration::from_secs(1));

        assert!(tracker.has(peer_id, Instant::now(), |_| false));
        tracker.mark(peer_id, false, true, |_| false);
    }

    #[tokio::test]
    async fn malformed_foreign_network_packets_are_dropped() {
        let core = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let mut inner = ZCPacket::new_with_payload(b"inner");
        inner.fill_peer_manager_hdr(3, 4, PacketType::Data as u8);
        let valid = ZCPacket::new_for_foreign_network(&"foreign".to_owned(), 4, &inner);
        let valid = valid.payload();
        let patched = |offset: usize, value: &[u8]| {
            let mut payload = valid.to_vec();
            payload[offset..offset + value.len()].copy_from_slice(value);
            payload
        };
        let max = u16::MAX.to_ne_bytes();

        for (case, payload, has_name, has_inner) in [
            ("valid", valid.to_vec(), true, true),
            ("empty", Vec::new(), false, false),
            ("short header", vec![0; 4], false, false),
            ("name offset", patched(6, &max), false, true),
            ("name length", patched(8, &max), false, true),
            ("name encoding", patched(12, &[0xff]), false, true),
            ("header length", patched(0, &max), true, false),
            ("short inner packet", valid[..20].to_vec(), true, false),
        ] {
            for is_local in [true, false] {
                let to_peer_id = core.my_peer_id.wrapping_add(!is_local as u32);
                let mut packet = ZCPacket::new_with_payload(&payload);
                packet.fill_peer_manager_hdr(2, to_peer_id, PacketType::ForeignNetworkPacket as u8);
                assert_eq!(
                    packet.clone().foreign_network_packet().is_some(),
                    has_inner,
                    "{case}"
                );
                let ret = try_handle_foreign_network_packet(
                    packet,
                    core.my_peer_id,
                    &core.peers,
                    &core.foreign_network_manager,
                    &StatsManager::new(),
                    false,
                    PeerPacketIngress::Local,
                )
                .await;
                // An envelope for another peer is handed back only if its name is readable.
                assert_eq!(ret.is_err(), !is_local && has_name, "{case}");
            }
        }
        core.clear_resources().await;
    }

    async fn connect_over_ring(client: &PeerManagerCore, server: &PeerManagerCore) {
        client.run().await.unwrap();
        server.run().await.unwrap();
        connect_tunnel(client, server).await;
    }

    async fn connect_tunnel(client: &PeerManagerCore, server: &PeerManagerCore) {
        let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (client_ret, server_ret) = tokio::join!(
            client.add_client_tunnel(left),
            server.add_tunnel_as_server(right)
        );
        client_ret.unwrap();
        server_ret.unwrap();
    }

    #[tokio::test]
    async fn network_name_that_does_not_fit_the_relay_header_is_refused() {
        // Each length is used by a network of its own; the header is ten bytes long.
        for (len, is_allowed) in [(65_525, true), (65_526, false), (65_536, false)] {
            let network_name = "n".repeat(len);
            let mut config = PortablePeerManagerConfig::new(portable_runtime_config("relay-net"));
            config.snapshot.flags.relay_network_whitelist = "*".to_owned();
            let relay = build_portable_config_for_test(config).unwrap();
            let client = build_portable_for_test(portable_runtime_config(&network_name)).unwrap();
            let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
            let (_, admitted) = tokio::join!(
                client.add_client_tunnel(left),
                relay.add_tunnel_as_server(right)
            );
            assert_eq!(admitted.is_ok(), is_allowed, "{len}: {admitted:?}");
            assert_eq!(
                relay
                    .foreign_network_manager
                    .get_network_peer_id(&network_name)
                    .is_some(),
                is_allowed
            );

            if is_allowed {
                let mut inner = ZCPacket::new_with_payload(b"inner");
                inner.fill_peer_manager_hdr(3, 4, PacketType::RpcReq as u8);
                let packet = ZCPacket::new_for_foreign_network(&network_name, 4, &inner);
                let header = packet.foreign_network_hdr().unwrap();
                assert_eq!(
                    header.get_network_name(packet.payload()),
                    Some(network_name)
                );
                assert!(packet.foreign_network_packet().is_some());
            }
            client.clear_resources().await;
            relay.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn relayed_network_gets_an_error_for_an_out_of_range_lease_prefix() {
        use crate::proto::{
            peer_rpc::{
                PublicIpv6AddrRpc, PublicIpv6AddrRpcClientFactory, RenewIpv6PublicAddrLeaseRequest,
            },
            rpc_types::controller::{BaseController, Controller},
        };

        let mut config = PortablePeerManagerConfig::new(portable_runtime_config("relay-net"));
        config.snapshot.flags.relay_network_whitelist = "*".to_owned();
        let relay = build_portable_config_for_test(config).unwrap();
        let client = build_portable_for_test(portable_runtime_config("client-net")).unwrap();
        connect_over_ring(&client, &relay).await;
        let relay_peer_id = relay
            .foreign_network_manager
            .get_network_peer_id("client-net")
            .unwrap();

        for network_length in [128, 129, 200, 256] {
            let mut ctrl = BaseController::default();
            ctrl.set_timeout_ms(3000);
            let error = client
                .peer_rpc_mgr
                .rpc_client()
                .scoped_client::<PublicIpv6AddrRpcClientFactory<BaseController>>(
                    client.my_peer_id,
                    relay_peer_id,
                    "client-net".to_owned(),
                )
                .renew_lease(
                    ctrl,
                    RenewIpv6PublicAddrLeaseRequest {
                        peer_id: client.my_peer_id,
                        inst_id: Some(uuid::Uuid::from_u128(1).into()),
                        leased_addr: Some(crate::proto::common::Ipv6Inet {
                            address: None,
                            network_length,
                        }),
                    },
                )
                .await
                .unwrap_err();
            // The relay has no provider, so a valid request also ends with an error.
            assert!(
                !matches!(error, crate::proto::rpc_types::error::Error::Timeout(_)),
                "no answer for /{network_length}: {error:?}"
            );
        }
        client.clear_resources().await;
        relay.clear_resources().await;
    }

    #[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
    #[tokio::test]
    async fn dhcp_ignores_peer_addresses_with_an_out_of_range_prefix() {
        use crate::{
            gateway::dhcp::DhcpRouteSource as _,
            proto::{
                peer_rpc::{
                    OspfRouteRpc, OspfRouteRpcClientFactory, RoutePeerInfo, RoutePeerInfos,
                    SyncRouteInfoRequest,
                },
                rpc_types::controller::BaseController,
            },
        };

        let node = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let peer = build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        node.run().await.unwrap();
        peer.run().await.unwrap();
        // Only this test syncs routes for the peer.
        peer.get_route().close().await;
        connect_tunnel(&peer, &node).await;

        for (session, (v4_len, v6_len, is_valid)) in
            [(24, 64, true), (200, 200, false)].into_iter().enumerate()
        {
            let version = 1000 + session as u32;
            let info = RoutePeerInfo {
                peer_id: peer.my_peer_id,
                version,
                ipv4_addr: Some(std::net::Ipv4Addr::new(10, 0, 0, 2).into()),
                network_length: v4_len,
                ipv6_addr: Some(crate::proto::common::Ipv6Inet {
                    address: Some(std::net::Ipv6Addr::LOCALHOST.into()),
                    network_length: v6_len,
                }),
                ..Default::default()
            };
            let response = peer
                .peer_rpc_mgr
                .rpc_client()
                .scoped_client::<OspfRouteRpcClientFactory<BaseController>>(
                    peer.my_peer_id,
                    node.my_peer_id,
                    "portable-net".to_owned(),
                )
                .sync_route_info(
                    BaseController::default(),
                    SyncRouteInfoRequest {
                        my_peer_id: peer.my_peer_id,
                        my_session_id: 1,
                        is_initiator: true,
                        peer_infos: Some(RoutePeerInfos { items: vec![info] }),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(response.error, None);

            let snapshot = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let routes = node.get_route().list_routes().await;
                    if routes.iter().any(|route| {
                        route
                            .ipv4_addr
                            .is_some_and(|addr| addr.network_length == v4_len)
                    }) {
                        break node.dhcp_route_snapshot().await;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the peer must become reachable");
            assert!(snapshot.has_routes);
            assert_eq!(snapshot.used_ipv4.len(), is_valid as usize);
            assert_eq!(snapshot.used_ipv6.len(), is_valid as usize);
        }
        peer.clear_resources().await;
        node.clear_resources().await;
    }

    fn secure_mode_of(key: &StaticSecret) -> crate::proto::common::SecureModeConfig {
        crate::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(key.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(PublicKey::from(key).as_bytes())),
        }
    }

    fn secure_admin() -> (PeerManagerCore, crate::host::packet::HostPacketReceiver) {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.secure_mode = Some(secure_mode_of(&StaticSecret::from(
            rand::random::<[u8; 32]>(),
        )));
        let (nic, nic_receiver) = host_packet_channel();
        let core =
            PeerManagerCore::new_portable_for_test(PortablePeerManagerConfig::new(runtime), nic)
                .unwrap();
        (core, nic_receiver)
    }

    fn new_credential(admin: &PeerManagerCore) -> crate::proto::common::SecureModeConfig {
        let generated = admin.credential_manager().generate_credential(
            vec!["guest".to_owned()],
            false,
            Vec::new(),
            Duration::from_secs(3600),
        );
        let private_key: [u8; 32] = BASE64_STANDARD
            .decode(generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        secure_mode_of(&StaticSecret::from(private_key))
    }

    fn credential_client(admin: &PeerManagerCore) -> PeerManagerCore {
        let mut runtime = portable_runtime_config("portable-net");
        runtime.network_identity = NetworkIdentity::new_credential("portable-net".to_owned());
        runtime.secure_mode = Some(new_credential(admin));
        build_portable_for_test(runtime).unwrap()
    }

    #[tokio::test]
    async fn unencrypted_packets_only_come_from_their_sender() {
        let (admin, mut admin_nic) = secure_admin();
        let (other, mut other_nic) = secure_admin();
        let client = credential_client(&admin);
        connect_over_ring(&other, &admin).await;
        client.run().await.unwrap();
        connect_tunnel(&client, &admin).await;
        assert_eq!(
            admin.peers.get_peer_identity_type(client.my_peer_id),
            Some(PeerIdentityType::Credential)
        );

        let send = async |from_peer_id, to_peer_id, payload: &[u8]| {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::Data as u8);
            client
                .peers
                .send_msg_directly(packet, admin.my_peer_id)
                .await
                .unwrap();
        };
        let next = async |nic: &mut crate::host::packet::HostPacketReceiver| {
            let packet = tokio::time::timeout(Duration::from_secs(5), nic.recv()).await;
            packet.unwrap().unwrap().payload().to_vec()
        };

        // To the admin node, with the id of another node, its own id and unknown ids.
        for from_peer_id in [other.my_peer_id, admin.my_peer_id, 424_242, 0] {
            send(from_peer_id, admin.my_peer_id, b"dropped").await;
        }
        send(client.my_peer_id, admin.my_peer_id, b"delivered").await;
        assert_eq!(next(&mut admin_nic).await, b"delivered");

        // The admin node would encrypt this one with its own session.
        send(admin.my_peer_id, other.my_peer_id, b"dropped").await;
        // The other node drops this one, because it isn't encrypted end to end.
        send(client.my_peer_id, other.my_peer_id, b"dropped").await;
        send(client.my_peer_id, admin.my_peer_id, b"barrier").await;
        assert_eq!(next(&mut admin_nic).await, b"barrier");
        let mut packet = ZCPacket::new_with_payload(b"delivered");
        packet.fill_peer_manager_hdr(admin.my_peer_id, other.my_peer_id, PacketType::Data as u8);
        admin
            .peers
            .send_msg_directly(packet, other.my_peer_id)
            .await
            .unwrap();
        assert_eq!(next(&mut other_nic).await, b"delivered");

        // A relayed packet that is encrypted end to end gets through.
        let mut packet = ZCPacket::new_with_payload(b"relayed");
        packet.fill_peer_manager_hdr(client.my_peer_id, other.my_peer_id, PacketType::Data as u8);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let _ = client
                    .relay_peer_map
                    .send_msg(packet.clone(), other.my_peer_id, NextHopPolicy::LeastHop)
                    .await;
                let received =
                    tokio::time::timeout(Duration::from_millis(100), other_nic.recv()).await;
                if let Ok(Some(received)) = received {
                    assert_eq!(received.payload(), b"relayed");
                    break;
                }
            }
        })
        .await
        .expect("the relayed packet must arrive");

        for core in [client, other, admin] {
            core.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn credential_peer_cannot_use_the_peer_id_of_another_node() {
        let (admin, _admin_nic) = secure_admin();
        let (relay, _relay_nic) = secure_admin();
        let (other, _other_nic) = secure_admin();
        connect_over_ring(&relay, &admin).await;
        other.run().await.unwrap();
        connect_tunnel(&other, &relay).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while admin
                .peers
                .get_route_peer_info(other.my_peer_id)
                .await
                .is_none_or(|info| info.noise_static_pubkey.is_empty())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the admin node must learn the route");

        for (peer_id, is_allowed) in [(other.my_peer_id, false), (4242, true)] {
            let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
            let identity = NetworkIdentity::new_credential("portable-net".to_owned());
            let mut client = PeerConn::new(
                peer_id,
                Arc::new(
                    crate::peers::test_support::NoopPeerContext::new(identity)
                        .with_secure_mode(new_credential(&admin)),
                ),
                left,
                Arc::new(PeerSessionStore::new()),
            );
            let (_, admitted) = tokio::join!(
                client.do_handshake_as_client(),
                admin.add_tunnel_as_server(right)
            );
            assert_eq!(admitted.is_ok(), is_allowed, "{admitted:?}");
            assert_eq!(admin.peers.has_peer(peer_id), is_allowed);
        }
        for core in [other, relay, admin] {
            core.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn credential_peer_cannot_send_foreign_network_packets() {
        let (admin, _nic) = secure_admin();
        let mut inner = ZCPacket::new_with_payload(b"inner");
        inner.fill_peer_manager_hdr(3, 4, PacketType::RpcReq as u8);
        for (identity, is_handed_back) in [
            (Some(PeerIdentityType::Credential), false),
            (Some(PeerIdentityType::Admin), true),
            (None, true),
        ] {
            let mut packet = ZCPacket::new_for_foreign_network(&"foreign".to_owned(), 4, &inner);
            packet.fill_peer_manager_hdr(2, 9, PacketType::ForeignNetworkPacket as u8);
            let ingress = PeerPacketIngress::Peer {
                peer_id: 2,
                conn_id: PeerConnId::new_v4(),
                origin: PeerConnectionOrigin::Listener,
                noise_identity: identity,
            };
            let ret = try_handle_foreign_network_packet(
                packet,
                admin.my_peer_id,
                &admin.peers,
                &admin.foreign_network_manager,
                &StatsManager::new(),
                false,
                ingress,
            )
            .await;
            // A packet for another node is handed back to be forwarded.
            assert_eq!(ret.is_err(), is_handed_back, "{identity:?}");
        }
        admin.clear_resources().await;
    }

    fn secure_shared_node() -> PeerManagerCore {
        let mut runtime = portable_runtime_config("relay-net");
        runtime.secure_mode = Some(secure_mode_of(&StaticSecret::from([5; 32])));
        let mut config = PortablePeerManagerConfig::new(runtime);
        config.snapshot.flags.relay_network_whitelist = "*".to_owned();
        build_portable_config_for_test(config).unwrap()
    }

    async fn dial_directly(
        client: &PeerManagerCore,
        server: &PeerManagerCore,
        peer_id: PeerId,
    ) -> Result<(PeerId, PeerConnId), Error> {
        let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (dialed, _) = tokio::join!(
            client.add_client_tunnel_with_peer_id_hint(
                left,
                PeerConnectionOrigin::Direct,
                Some(peer_id)
            ),
            server.add_tunnel_as_server(right)
        );
        dialed
    }

    #[tokio::test]
    async fn direct_connections_only_reach_known_shared_nodes() {
        let (admin, _nic) = secure_admin();
        let shared = secure_shared_node();
        connect_over_ring(&admin, &shared).await;
        let shared_id = shared
            .foreign_network_manager
            .get_network_peer_id("portable-net")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while admin.peers.get_route_peer_info(shared_id).await.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the shared node must announce itself");
        dial_directly(&admin, &shared, shared_id).await.unwrap();
        assert_eq!(
            PeerManagerRouteInterface {
                my_peer_id: admin.my_peer_id,
                peers: Arc::downgrade(&admin.peers),
                foreign_network_client: Arc::downgrade(&admin.foreign_network_client),
                foreign_network_manager: Arc::downgrade(&admin.foreign_network_manager),
            }
            .get_peer_identity_type(shared_id)
            .await,
            Some(PeerIdentityType::SharedNode)
        );

        // The peer from the route table answers as a node of some other network.
        let unknown_node = secure_shared_node();
        unknown_node.run().await.unwrap();
        let unknown_id = 5150;
        unknown_node
            .peer_connection_admission
            .reserved_my_peer_id_map
            .insert("portable-net".to_owned(), (unknown_id, 1));
        let error = dial_directly(&admin, &unknown_node, unknown_id)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("outside local network"),
            "{error}"
        );
        assert!(!admin.foreign_network_client.has_next_hop(unknown_id));

        for core in [admin, shared, unknown_node] {
            core.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn shared_node_does_not_take_a_credential_key_for_an_admin() {
        let (admin, _nic) = secure_admin();
        let shared = secure_shared_node();
        let credential = new_credential(&admin);
        connect_over_ring(&admin, &shared).await;
        let public_key = BASE64_STANDARD
            .decode(credential.local_public_key.clone().unwrap())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !shared
                .foreign_network_manager
                .is_existing_credential_pubkey_trusted("portable-net", &public_key)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the shared node must learn the credential");

        // The shared node can't check the proof, only the digest.
        let digest = NetworkIdentity::new("portable-net".into(), "secret".into()).secret_digest();
        let admin_identity = NetworkIdentity {
            network_name: "portable-net".to_owned(),
            network_secret: Some("not-the-secret".to_owned()),
            network_secret_digest: digest,
        };
        for (peer_id, identity, is_allowed) in [
            (11, admin_identity, false),
            (
                12,
                NetworkIdentity::new_credential("portable-net".into()),
                true,
            ),
        ] {
            let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
            let mut client = PeerConn::new(
                peer_id,
                Arc::new(
                    crate::peers::test_support::NoopPeerContext::new(identity)
                        .with_secure_mode(credential.clone()),
                ),
                left,
                Arc::new(PeerSessionStore::new()),
            );
            let (_, admitted) = tokio::join!(
                client.do_handshake_as_client(),
                shared.add_tunnel_as_server(right)
            );
            assert_eq!(admitted.is_ok(), is_allowed, "{admitted:?}");
        }
        for core in [admin, shared] {
            core.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn shared_node_does_not_forward_envelopes_of_credential_peers() {
        let (admin, _nic) = secure_admin();
        let shared = secure_shared_node();
        let credential = new_credential(&admin);
        connect_over_ring(&admin, &shared).await;
        let public_key = BASE64_STANDARD
            .decode(credential.local_public_key.clone().unwrap())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !shared
                .foreign_network_manager
                .is_existing_credential_pubkey_trusted("portable-net", &public_key)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the shared node must learn the credential");

        let connect = async |peer_id, identity, secure_mode| {
            let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
            let mut client = PeerConn::new(
                peer_id,
                Arc::new(
                    crate::peers::test_support::NoopPeerContext::new(identity)
                        .with_secure_mode(secure_mode),
                ),
                left,
                Arc::new(PeerSessionStore::new()),
            );
            let (connected, admitted) = tokio::join!(
                client.do_handshake_as_client(),
                shared.add_tunnel_as_server(right)
            );
            connected.unwrap();
            admitted.unwrap();
            client
        };
        let secret = NetworkIdentity::new("portable-net".into(), "secret".into());
        let key = secure_mode_of(&StaticSecret::from([21; 32]));
        let mut receiver = connect(21, secret, key).await;
        let guest = NetworkIdentity::new_credential("portable-net".into());
        let sender = connect(12, guest, credential).await;
        let (packet_sender, mut packets) = crate::peers::create_packet_recv_chan();
        receiver.start_recv_loop(packet_sender).await;

        let mut inner = ZCPacket::new_with_payload(b"inner");
        inner.fill_peer_manager_hdr(3, 4, PacketType::RpcReq as u8);
        let mut envelope = ZCPacket::new_for_foreign_network(&"foreign".to_owned(), 4, &inner);
        envelope.fill_peer_manager_hdr(12, 21, PacketType::ForeignNetworkPacket as u8);
        sender.send_msg(envelope).await.unwrap();
        let mut handshake = ZCPacket::new_with_payload(b"handshake");
        handshake.fill_peer_manager_hdr(12, 21, PacketType::RelayHandshake as u8);
        sender.send_msg(handshake).await.unwrap();

        let next_from_sender = async {
            loop {
                let packet = packets.recv().await.unwrap();
                let header = packet.peer_manager_header().unwrap();
                if header.from_peer_id.get() == 12 {
                    break header.packet_type;
                }
            }
        };
        let packet_type = tokio::time::timeout(Duration::from_secs(5), next_from_sender)
            .await
            .unwrap();
        assert_eq!(packet_type, PacketType::RelayHandshake as u8);
        for core in [admin, shared] {
            core.clear_resources().await;
        }
    }

    /// A node that only knows the digest of the secret of `portable-net`.
    fn node_with_mismatched_secret(
        secure_mode: Option<crate::proto::common::SecureModeConfig>,
    ) -> PeerManagerCore {
        let mut runtime = portable_runtime_config("portable-net");
        let digest = runtime.network_identity.secret_digest();
        runtime.network_identity.network_secret = Some("other-secret".to_owned());
        // Without secure mode, only plain text gets through if the secret is wrong.
        let enable_encryption = secure_mode.is_some();
        runtime.secure_mode = secure_mode;
        let mut config = PortablePeerManagerConfig::new(runtime);
        config.snapshot.flags.enable_encryption = enable_encryption;
        let core = build_portable_config_for_test(config).unwrap();
        core.context
            .runtime_config_store()
            .update_peer_with(|peer| {
                peer.runtime.network_identity.network_secret_digest = digest;
            });
        core
    }

    async fn knows(core: &PeerManagerCore, other: &PeerManagerCore) -> bool {
        let info = core.peers.get_route_peer_info(other.my_peer_id).await;
        info.is_some_and(|info| info.version != 0)
    }

    async fn wait_until_connected(nodes: &[&PeerManagerCore]) {
        tokio::time::timeout(Duration::from_secs(20), async {
            for a in nodes {
                for b in nodes.iter().filter(|b| b.my_peer_id != a.my_peer_id) {
                    while !knows(a, b).await || !knows(b, a).await {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        })
        .await
        .expect("the nodes must learn the routes of each other");
    }

    #[tokio::test]
    async fn plain_neighbor_needs_the_network_secret_to_read_our_routes() {
        let plain_member =
            || build_portable_for_test(portable_runtime_config("portable-net")).unwrap();
        let [member, other_member, late_member] = [plain_member(), plain_member(), plain_member()];
        let mismatched = node_with_mismatched_secret(None);
        // Shared nodes get plain text, so announce it as one.
        mismatched
            .context
            .runtime_config_store()
            .update_peer_with(|peer| peer.runtime.feature_flags.is_public_server = true);
        for core in [&member, &other_member, &late_member, &mismatched] {
            core.run().await.unwrap();
        }
        connect_tunnel(&other_member, &member).await;
        wait_until_connected(&[&member, &other_member]).await;
        connect_tunnel(&mismatched, &member).await;
        // Its own route info isn't secret, and arrives before the next update for it.
        tokio::time::timeout(Duration::from_secs(10), async {
            while !knows(&member, &mismatched).await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        connect_tunnel(&late_member, &member).await;
        wait_until_connected(&[&member, &other_member, &late_member]).await;
        tokio::time::sleep(Duration::from_secs(2)).await;

        for core in [&other_member, &late_member] {
            let routes = mismatched.route_algo_inst.ospf_route().unwrap();
            assert!(!routes.knows_peer_id(core.my_peer_id));
        }
        for core in [&member, &other_member, &late_member, &mismatched] {
            core.clear_resources().await;
        }
    }

    #[tokio::test]
    async fn unencrypted_data_is_refused_from_peers_that_would_encrypt_it() {
        let (nic, mut packets) = host_packet_channel();
        let config = PortablePeerManagerConfig::new(portable_runtime_config("portable-net"));
        let receiver = PeerManagerCore::new_portable_for_test(config, nic).unwrap();
        let [new_version, old_version] = [(); 2]
            .map(|_| build_portable_for_test(portable_runtime_config("portable-net")).unwrap());
        receiver.run().await.unwrap();
        for core in [&new_version, &old_version] {
            core.run().await.unwrap();
            connect_tunnel(core, &receiver).await;
        }
        wait_until_connected(&[&receiver, &new_version, &old_version]).await;
        // The route info of an older version has no proof.
        let route = receiver.route_algo_inst.ospf_route().unwrap();
        assert!(route.has_secret_proof(old_version.my_peer_id));
        route.forget_secret_proof(old_version.my_peer_id);

        for (core, payload) in [(&new_version, b"modern"), (&old_version, b"legacy")] {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(
                core.my_peer_id,
                receiver.my_peer_id,
                PacketType::Data as u8,
            );
            core.peers
                .send_msg_directly(packet, receiver.my_peer_id)
                .await
                .unwrap();
        }
        let mut encrypted = ZCPacket::new_with_payload(b"normal");
        encrypted.fill_peer_manager_hdr(
            new_version.my_peer_id,
            receiver.my_peer_id,
            PacketType::Data as u8,
        );
        new_version
            .send_msg_for_proxy(encrypted, receiver.my_peer_id)
            .await
            .unwrap_or_else(|error| panic!("{error:?}"));

        let mut received = Vec::new();
        while let Ok(Some(packet)) =
            tokio::time::timeout(Duration::from_secs(1), packets.recv()).await
        {
            received.push(packet.payload().to_vec());
        }
        received.sort();
        assert_eq!(received, [b"legacy".to_vec(), b"normal".to_vec()]);
        for core in [&receiver, &new_version, &old_version] {
            core.clear_resources().await;
        }
    }

    #[cfg(feature = "proxy-packet")]
    #[tokio::test]
    async fn shared_node_cannot_send_data_of_its_own() {
        // A credential peer without a pinned key takes its admin node for a shared node.
        for (has_secret, is_accepted) in [(true, false), (false, true)] {
            let (nic, mut packets) = host_packet_channel();
            let (admin, _admin_nic) = secure_admin();
            let mut runtime = portable_runtime_config("portable-net");
            runtime.secure_mode = Some(if has_secret {
                secure_mode_of(&StaticSecret::from([41; 32]))
            } else {
                runtime.network_identity =
                    NetworkIdentity::new_credential("portable-net".to_owned());
                new_credential(&admin)
            });
            let config = PortablePeerManagerConfig::new(runtime);
            let client = PeerManagerCore::new_portable_for_test(config, nic).unwrap();
            let shared = secure_shared_node();
            let server = if has_secret { &shared } else { &admin };
            connect_over_ring(&client, server).await;

            let neighbors = client.foreign_network_client.get_peer_map();
            let (peer_id, map) = if has_secret {
                (neighbors.list_peers()[0], neighbors)
            } else {
                (admin.my_peer_id, client.peers.clone())
            };
            assert_eq!(
                map.get_peer_identity_type(peer_id),
                Some(PeerIdentityType::SharedNode)
            );
            let conn_id = map.list_peer_conns(peer_id).await.unwrap()[0]
                .conn_id
                .parse()
                .unwrap();
            let mut packet = ZCPacket::new_with_payload(b"data");
            packet.fill_peer_manager_hdr(peer_id, client.my_peer_id, PacketType::Data as u8);
            crate::peers::send_peer_packet_to_chan(
                &client.local_packet_sender(),
                packet,
                PeerPacketIngress::Peer {
                    peer_id,
                    conn_id,
                    origin: PeerConnectionOrigin::Manual,
                    noise_identity: Some(PeerIdentityType::SharedNode),
                },
            )
            .await
            .unwrap();
            let received = tokio::time::timeout(Duration::from_secs(1), packets.recv()).await;
            assert_eq!(received.is_ok(), is_accepted);
            for core in [&client, &admin, &shared] {
                core.clear_resources().await;
            }
        }
    }
}
