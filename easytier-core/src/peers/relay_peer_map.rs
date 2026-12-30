use std::sync::Arc;

use dashmap::DashMap;
use prost::Message;
use quanta::Instant;
use snow::params::NoiseParams;
use tokio::sync::{Mutex, OwnedMutexGuard, oneshot};

use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    foundation::time::{Duration, timeout},
    packet::{PacketType, ZCPacket},
    peers::{
        conn::{
            peer_map::PeerMap,
            peer_session::{PeerSession, PeerSessionAction, PeerSessionStore, SessionKey},
        },
        context::{ArcPeerContext, PeerContext},
        error::Error,
        foreign_network::client::ForeignNetworkClient,
        route::{NextHopPolicy, RoutePeerIdentity},
        util::shrink_dashmap,
    },
    proto::peer_rpc::{PeerConnSessionActionPb, RelayNoiseMsg1Pb, RelayNoiseMsg2Pb},
};

const RELAY_NOISE_VERSION: u32 = 1;
const RELAY_NOISE_PROLOGUE: &[u8] = b"easytier-relay-noise";
const HANDSHAKE_TIMEOUT_SECS: u64 = 5;
const HANDSHAKE_RETRY_BASE_MS: u64 = 200;
const HANDSHAKE_MAX_ATTEMPTS: u32 = 3;
const MAX_PENDING_PACKETS_PER_PEER: usize = 32;

#[derive(Clone)]
pub struct RelayPeerState {
    pub last_active_at: Instant,
    pub failure_count: u32,
    pub next_retry_at: Option<Instant>,
    retry_session: std::sync::Weak<PeerSession>,
}

impl Default for RelayPeerState {
    fn default() -> Self {
        Self {
            last_active_at: Instant::now(),
            failure_count: 0,
            next_retry_at: None,
            retry_session: std::sync::Weak::new(),
        }
    }
}

impl RelayPeerState {
    fn needs_retry(&self) -> bool {
        self.retry_session.upgrade().is_some_and(|s| s.is_valid())
    }
}

pub struct RelayPeerMap {
    route_transport: Arc<dyn RelayRouteTransport>,
    context: ArcPeerContext,
    metric_network_name: String,
    my_peer_id: PeerId,
    peer_session_store: Arc<PeerSessionStore>,
    states: DashMap<PeerId, RelayPeerState>,
    pending_handshakes: DashMap<PeerId, oneshot::Sender<ZCPacket>>,
    handshake_locks: DashMap<PeerId, Arc<Mutex<()>>>,
    pub(crate) pending_packets: DashMap<PeerId, Vec<(ZCPacket, NextHopPolicy)>>,

    is_secure_mode_enabled: bool,
}

fn authorized_route_pubkey(
    context: &dyn PeerContext,
    peer_id: PeerId,
    identity: Option<RoutePeerIdentity>,
) -> Result<[u8; 32], Error> {
    let info =
        identity.ok_or_else(|| Error::RouteError(Some("route peer info not found".into())))?;
    let pubkey = info
        .noise_static_pubkey
        .filter(|_| info.peer_id == peer_id)
        .ok_or_else(|| Error::RouteError(Some("invalid relay peer or static pubkey".into())))?;
    if info.is_credential_peer && !context.is_credential_trusted(&pubkey, &context.network_name()) {
        return Err(Error::SecretKeyError(
            "relay credential no longer trusted".into(),
        ));
    }
    Ok(pubkey)
}

pub(crate) struct RelayPeerAuthorization<'a> {
    context: &'a dyn PeerContext,
    pubkey: [u8; 32],
}

impl RelayPeerAuthorization<'_> {
    fn check(&self, peer_id: PeerId, identity: Option<RoutePeerIdentity>) -> Result<(), Error> {
        if authorized_route_pubkey(self.context, peer_id, identity)? != self.pubkey {
            return Err(Error::SecretKeyError("relay route key changed".into()));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub trait RelayRouteTransport: Send + Sync {
    async fn get_route_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity>;

    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
        authorization: Option<&RelayPeerAuthorization<'_>>,
    ) -> Result<(), Error>;
}

pub struct PeerMapRelayRouteTransport {
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
}

#[async_trait::async_trait]
impl RelayRouteTransport for PeerMapRelayRouteTransport {
    async fn get_route_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity> {
        self.peer_map.get_route_peer_identity(peer_id).await
    }

    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
        authorization: Option<&RelayPeerAuthorization<'_>>,
    ) -> Result<(), Error> {
        let Some(next_hop) = self.peer_map.get_gateway_peer_id(dst_peer_id, policy).await else {
            return Err(Error::RouteError(Some(format!(
                "next hop not found in route for peer {dst_peer_id:?}"
            ))));
        };
        if let Some(authorization) = authorization {
            let identity = self.get_route_peer_identity(dst_peer_id).await;
            authorization.check(dst_peer_id, identity)?;
        }
        if self.peer_map.has_peer(next_hop) {
            self.peer_map.send_msg_directly(msg, next_hop).await
        } else if let Some(foreign_network_client) = &self.foreign_network_client {
            foreign_network_client.send_msg(msg, next_hop).await
        } else {
            Err(Error::RouteError(Some(format!(
                "next hop not found in direct peer map: {next_hop:?}"
            ))))
        }
    }
}

pub fn new_relay_peer_map(
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
    context: ArcPeerContext,
    my_peer_id: PeerId,
    peer_session_store: Arc<PeerSessionStore>,
) -> Arc<RelayPeerMap> {
    RelayPeerMap::new(
        Arc::new(PeerMapRelayRouteTransport {
            peer_map,
            foreign_network_client,
        }),
        context,
        my_peer_id,
        peer_session_store,
    )
}

impl RelayPeerMap {
    pub(crate) fn new(
        route_transport: Arc<dyn RelayRouteTransport>,
        context: ArcPeerContext,
        my_peer_id: PeerId,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Arc<Self> {
        let is_secure_mode_enabled = context
            .secure_mode()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false);
        let metric_network_name = context.network_name();
        Arc::new(Self {
            route_transport,
            context,
            metric_network_name,
            my_peer_id,
            peer_session_store,
            states: DashMap::with_shard_amount(small_map_shard_amount()),
            pending_handshakes: DashMap::with_shard_amount(small_map_shard_amount()),
            handshake_locks: DashMap::with_shard_amount(small_map_shard_amount()),
            pending_packets: DashMap::with_shard_amount(small_map_shard_amount()),
            is_secure_mode_enabled,
        })
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.is_secure_mode_enabled
    }

    fn get_local_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .context
            .secure_mode()
            .ok_or_else(|| Error::RouteError(Some("secure mode config not set".to_string())))?;
        let private = cfg
            .private_key()
            .map_err(|e| Error::RouteError(Some(format!("invalid private key: {e:?}"))))?;
        let public = cfg
            .public_key()
            .map_err(|e| Error::RouteError(Some(format!("invalid public key: {e:?}"))))?;
        Ok((private.as_bytes().to_vec(), public.as_bytes().to_vec()))
    }

    async fn get_remote_static_pubkey(&self, peer_id: PeerId) -> Result<[u8; 32], Error> {
        let identity = self.route_transport.get_route_peer_identity(peer_id).await;
        authorized_route_pubkey(self.context.as_ref(), peer_id, identity)
    }

    async fn cached_session(&self, peer_id: PeerId) -> Result<Option<Arc<PeerSession>>, Error> {
        let key = SessionKey::new(self.context.network_name(), peer_id);
        // If the route has another key by now, let the session expire.
        let Some(session) = self.peer_session_store.peek(&key) else {
            return Ok(None);
        };
        let remote = self.get_remote_static_pubkey(peer_id).await?;
        session.check_binding(&remote)?;
        self.peer_session_store.touch(&key);
        if !session.is_valid() {
            return Err(Error::SecretKeyError("retired relay session".into()));
        }
        if self
            .states
            .get(&peer_id)
            .is_some_and(|state| state.retry_session.as_ptr() == Arc::as_ptr(&session))
        {
            return Ok(None);
        }
        Ok(Some(session))
    }

    fn get_handshake_lock(&self, peer_id: PeerId) -> Arc<Mutex<()>> {
        self.handshake_locks
            .entry(peer_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn send_handshake_packet(
        &self,
        payload: Vec<u8>,
        packet_type: PacketType,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
        authorization: Option<&RelayPeerAuthorization<'_>>,
    ) -> Result<(), Error> {
        let mut pkt = ZCPacket::new_with_payload(&payload);
        pkt.fill_peer_manager_hdr(self.my_peer_id, dst_peer_id, packet_type as u8);
        pkt.mut_peer_manager_header()
            .unwrap()
            .set_latency_first(matches!(&policy, NextHopPolicy::LeastCost));
        let pkt_len = pkt.buf_len() as u64;
        self.route_transport
            .send_msg_to_next_hop(pkt, dst_peer_id, policy, authorization)
            .await?;
        self.context
            .record_control_tx(&self.metric_network_name, pkt_len);
        Ok(())
    }

    async fn send_via_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        self.route_transport
            .send_msg_to_next_hop(msg, dst_peer_id, policy, None)
            .await
    }

    pub async fn send_msg(
        self: &Arc<Self>,
        mut msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        // Forwarded packets belong to the original sender's end-to-end session.
        // Do not establish another session or encrypt them at this hop.
        if msg
            .peer_manager_header()
            .is_some_and(|hdr| hdr.from_peer_id.get() != self.my_peer_id)
        {
            return self.send_via_next_hop(msg, dst_peer_id, policy).await;
        }

        let now = Instant::now();

        self.states.entry(dst_peer_id).or_default().last_active_at = now;

        if self.is_secure_mode_enabled() {
            match self.ensure_session(dst_peer_id, policy.clone()).await? {
                Some(session) => {
                    // Allocate sequence numbers only when each fragment reaches
                    // the connection writer, including after pending flush.
                    msg.for_each_packet_mut(|packet| packet.peer_session = Some(session.clone()));
                }
                None => {
                    // Handshake in progress, buffer the packet instead of dropping it
                    self.buffer_pending_packet(dst_peer_id, msg, policy);
                    return Ok(());
                }
            }
        }

        self.send_via_next_hop(msg, dst_peer_id, policy).await
    }

    fn buffer_pending_packet(&self, dst_peer_id: PeerId, pkt: ZCPacket, policy: NextHopPolicy) {
        let mut entry = self.pending_packets.entry(dst_peer_id).or_default();
        for packet in pkt.into_batch() {
            if entry.len() >= MAX_PENDING_PACKETS_PER_PEER {
                break;
            }
            entry.push((packet, policy.clone()));
        }
        // silently drop when buffer is full
    }

    async fn flush_pending_packets(&self, dst_peer_id: PeerId, session: Arc<PeerSession>) {
        if !session.is_valid() {
            return;
        }
        let packets = self.pending_packets.remove(&dst_peer_id).map(|(_, v)| v);
        let Some(packets) = packets else { return };
        if packets.is_empty() {
            return;
        }

        tracing::debug!(
            ?dst_peer_id,
            count = packets.len(),
            "flushing pending packets after relay handshake"
        );

        for (mut pkt, policy) in packets {
            if !session.is_valid() {
                break;
            }
            pkt.peer_session = Some(session.clone());
            let _ = self.send_via_next_hop(pkt, dst_peer_id, policy).await;
        }
    }

    pub fn has_session(&self, dst_peer_id: PeerId) -> bool {
        self.peer_session_store
            .get(&SessionKey::new(
                self.context.network_identity().network_name,
                dst_peer_id,
            ))
            .is_some()
    }

    pub async fn ensure_session(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<Option<Arc<PeerSession>>, Error> {
        if let Some(session) = self.cached_session(dst_peer_id).await? {
            return Ok(Some(session));
        }

        let lock = self.get_handshake_lock(dst_peer_id);
        if let Ok(guard) = lock.try_lock_owned() {
            let self_clone = self.clone();
            tokio::spawn(async move {
                self_clone
                    .handshake_session(dst_peer_id, policy, Some(guard))
                    .await
            });
        };
        Ok(None)
    }

    #[tracing::instrument(skip(self, _lock_guard), level = "debug", ret)]
    pub async fn handshake_session(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
        _lock_guard: Option<OwnedMutexGuard<()>>,
    ) -> Result<(), Error> {
        if let Some(session) = self.cached_session(dst_peer_id).await? {
            self.flush_pending_packets(dst_peer_id, session).await;
            return Ok(());
        }

        if let Some(next_retry_at) = self.states.get(&dst_peer_id).and_then(|v| v.next_retry_at)
            && Instant::now() < next_retry_at
        {
            self.pending_packets.remove(&dst_peer_id);
            return Err(Error::RouteError(Some(
                "relay handshake backoff".to_string(),
            )));
        }

        let mut last_err = None;
        for attempt in 0..HANDSHAKE_MAX_ATTEMPTS {
            let ret = self
                .handshake_session_once(dst_peer_id, policy.clone())
                .await;
            match ret {
                Ok(session) => {
                    self.register_handshake_success(dst_peer_id);
                    self.flush_pending_packets(dst_peer_id, session).await;
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    self.register_handshake_failure(dst_peer_id, attempt);
                    if attempt + 1 < HANDSHAKE_MAX_ATTEMPTS {
                        let backoff = HANDSHAKE_RETRY_BASE_MS.saturating_mul(1 << attempt);
                        crate::foundation::time::sleep(Duration::from_millis(backoff)).await;
                    }
                }
            }
        }

        // All attempts failed, drop buffered packets
        self.pending_packets.remove(&dst_peer_id);

        Err(last_err
            .unwrap_or_else(|| Error::RouteError(Some("relay handshake failed".to_string()))))
    }

    #[tracing::instrument(skip(self), level = "debug", ret)]
    async fn handshake_session_once(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<Arc<PeerSession>, Error> {
        let network = self.context.network_identity();
        let session_key = SessionKey::new(network.network_name.clone(), dst_peer_id);
        let attempt = self.peer_session_store.begin()?;
        let (local_private_key, _local_public_key) = self.get_local_keypair()?;
        let remote_static = self.get_remote_static_pubkey(dst_peer_id).await?;
        let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::RouteError(Some(format!("parse noise params failed: {e:?}"))))?;

        let builder = snow::Builder::new(params);
        let mut hs = builder
            .prologue(RELAY_NOISE_PROLOGUE)
            .map_err(|e| Error::RouteError(Some(format!("set prologue failed: {e:?}"))))?
            .local_private_key(&local_private_key)
            .map_err(|e| Error::RouteError(Some(format!("set local key failed: {e:?}"))))?
            .remote_public_key(&remote_static)
            .map_err(|e| Error::RouteError(Some(format!("set remote key failed: {e:?}"))))?
            .build_initiator()
            .map_err(|e| Error::RouteError(Some(format!("build initiator failed: {e:?}"))))?;

        let a_session_generation = self.peer_session_store.generation(&session_key);
        let a_conn_id = uuid::Uuid::new_v4();
        let msg1_pb = RelayNoiseMsg1Pb {
            version: RELAY_NOISE_VERSION,
            protected_session: true,
            a_session_generation,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.context.flags().encryption_algorithm,
        };
        let payload = msg1_pb.encode_to_vec();
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .write_message(&payload, &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise write msg1 failed: {e:?}"))))?;
        let (tx, rx) = oneshot::channel();
        self.pending_handshakes.insert(dst_peer_id, tx);

        let send_res = self
            .send_handshake_packet(
                out[..out_len].to_vec(),
                PacketType::RelayHandshake,
                dst_peer_id,
                policy,
                None,
            )
            .await;

        if send_res.is_err() {
            self.pending_handshakes.remove(&dst_peer_id);
        }
        send_res?;
        let msg2_pkt = match timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), rx).await {
            Ok(Ok(pkt)) => pkt,
            Ok(Err(_)) => {
                self.pending_handshakes.remove(&dst_peer_id);
                return Err(Error::RouteError(Some(
                    "relay handshake canceled".to_string(),
                )));
            }
            Err(_) => {
                self.pending_handshakes.remove(&dst_peer_id);
                return Err(Error::RouteError(Some(
                    "relay handshake timeout".to_string(),
                )));
            }
        };

        let msg2_pb = self.decode_handshake_message::<RelayNoiseMsg2Pb>(
            PacketType::RelayHandshakeAck,
            &mut hs,
            msg2_pkt,
        )?;
        if msg2_pb.a_conn_id_echo != Some(a_conn_id.into()) || msg2_pb.b_conn_id.is_none() {
            return Err(Error::RouteError(Some(
                "relay msg2 conn_id_echo mismatch".to_string(),
            )));
        }

        let action = PeerConnSessionActionPb::try_from(msg2_pb.action)
            .map_err(|_| Error::RouteError(Some("invalid session action".to_string())))?;
        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let root_key_bytes = msg2_pb
            .root_key_32
            .as_deref()
            .map(TryInto::try_into)
            .transpose()
            .map_err(anyhow::Error::from)?;
        if self.get_remote_static_pubkey(dst_peer_id).await? != remote_static {
            return Err(Error::SecretKeyError("relay route key changed".into()));
        }
        let algo = self.context.flags().encryption_algorithm;
        let pending = self
            .peer_session_store
            .prepare_initiator(
                attempt,
                session_key,
                session_action,
                msg2_pb.b_session_generation,
                root_key_bytes,
                msg2_pb.initial_epoch,
                algo,
                msg2_pb.server_encryption_algorithm.clone(),
                remote_static,
                msg2_pb.protected_session,
            )
            .map_err(|e| Error::RouteError(Some(format!("{e:?}"))))?;

        Ok(self
            .peer_session_store
            .commit(pending, remote_static, || Ok(None))?)
    }

    fn register_handshake_success(&self, dst_peer_id: PeerId) {
        let mut entry = self.states.entry(dst_peer_id).or_default();
        entry.failure_count = 0;
        entry.next_retry_at = None;
        if !entry.needs_retry() {
            entry.retry_session = std::sync::Weak::new();
        }
    }

    fn register_handshake_failure(&self, dst_peer_id: PeerId, attempt: u32) {
        let mut entry = self.states.entry(dst_peer_id).or_default();
        entry.failure_count = entry.failure_count.saturating_add(1);
        let backoff = HANDSHAKE_RETRY_BASE_MS.saturating_mul(1 << attempt);
        entry.next_retry_at = Some(Instant::now() + Duration::from_millis(backoff));
    }

    fn decode_handshake_message<MsgT: Message + Default>(
        &self,
        expected_type: PacketType,
        hs: &mut snow::HandshakeState,
        pkt: ZCPacket,
    ) -> Result<MsgT, Error> {
        let hdr = pkt.peer_manager_header().ok_or_else(|| {
            Error::RouteError(Some("packet without peer manager header".to_string()))
        })?;
        if hdr.packet_type != expected_type as u8 {
            return Err(Error::RouteError(Some("packet type mismatch".to_string())));
        }
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .read_message(pkt.payload(), &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise read msg failed: {e:?}"))))?;
        let msg = MsgT::decode(&out[..out_len])
            .map_err(|e| Error::RouteError(Some(format!("decode message failed: {e:?}"))))?;
        Ok(msg)
    }

    pub async fn handle_handshake_packet(&self, packet: ZCPacket) -> Result<(), Error> {
        let hdr = packet
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let src_peer_id = hdr.from_peer_id.get();
        self.context
            .record_control_rx(&self.metric_network_name, packet.buf_len() as u64);
        match hdr.packet_type {
            x if x == PacketType::RelayHandshake as u8 => {
                tracing::debug!("handle_relay_msg1 from {:?}", src_peer_id);
                self.handle_relay_msg1(packet, src_peer_id).await
            }
            x if x == PacketType::RelayHandshakeAck as u8 => {
                if let Some((_, sender)) = self.pending_handshakes.remove(&src_peer_id) {
                    let _ = sender.send(packet);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn resolve_handshake_race(&self, remote_peer_id: PeerId) -> Result<(), Error> {
        // Check for bidirectional handshake race condition.
        // If we are also waiting for a RelayHandshakeAck from this peer,
        // use deterministic rule: the peer with smaller peer_id becomes initiator.
        if self.pending_handshakes.contains_key(&remote_peer_id) {
            // We have a pending handshake as initiator.
            // If remote_peer_id < my_peer_id, remote should be initiator, we should be responder.
            // Cancel our pending handshake and proceed as responder.
            if remote_peer_id < self.my_peer_id {
                tracing::debug!(
                    ?remote_peer_id,
                    my_peer_id = ?self.my_peer_id,
                    "bidirectional handshake race: yielding initiator role to smaller peer_id"
                );
                // Remove our pending handshake
                self.pending_handshakes.remove(&remote_peer_id);
            } else {
                // We have smaller peer_id, we should remain initiator.
                // Ignore this RelayHandshake and let our initiator flow complete.
                tracing::debug!(
                    ?remote_peer_id,
                    my_peer_id = ?self.my_peer_id,
                    "bidirectional handshake race: keeping initiator role due to smaller peer_id"
                );
                return Err(Error::RouteError(Some(
                    "bidirectional handshake race: we are initiator".to_string(),
                )));
            }
        }
        Ok(())
    }

    async fn handle_relay_msg1(&self, msg1: ZCPacket, remote_peer_id: PeerId) -> Result<(), Error> {
        let attempt = self.peer_session_store.begin()?;
        let header = msg1
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let ack_policy = if header.is_latency_first() || header.forward_counter > 0 {
            NextHopPolicy::LeastCost
        } else {
            NextHopPolicy::LeastHop
        };

        let (local_private_key, _local_public_key) = self.get_local_keypair()?;
        let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::RouteError(Some(format!("parse noise params failed: {e:?}"))))?;
        let builder = snow::Builder::new(params);
        let mut hs = builder
            .prologue(RELAY_NOISE_PROLOGUE)
            .map_err(|e| Error::RouteError(Some(format!("set prologue failed: {e:?}"))))?
            .local_private_key(&local_private_key)
            .map_err(|e| Error::RouteError(Some(format!("set local key failed: {e:?}"))))?
            .build_responder()
            .map_err(|e| Error::RouteError(Some(format!("build responder failed: {e:?}"))))?;

        let msg1_pb = self.decode_handshake_message::<RelayNoiseMsg1Pb>(
            PacketType::RelayHandshake,
            &mut hs,
            msg1,
        )?;
        let remote_static_key = hs
            .get_remote_static()
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| {
                Error::RouteError(Some("invalid relay initiator static pubkey".into()))
            })?;
        // Verify initiator's static public key matches the expected key from route info
        let expected_pubkey = self.get_remote_static_pubkey(remote_peer_id).await?;
        if remote_static_key != expected_pubkey {
            return Err(Error::RouteError(Some(format!(
                "responder: initiator static pubkey mismatch for peer {remote_peer_id}"
            ))));
        }

        let server_network_name = self.context.network_name();
        let algo = self.context.flags().encryption_algorithm;
        let key = SessionKey::new(server_network_name.clone(), remote_peer_id);
        let mut pending = self
            .peer_session_store
            .prepare_responder(
                attempt,
                key,
                msg1_pb.a_session_generation,
                algo.clone(),
                msg1_pb.client_encryption_algorithm.clone(),
                Some(remote_static_key),
                false,
                msg1_pb.protected_session,
            )
            .map_err(|e| Error::RouteError(Some(format!("{e:?}"))))?;
        self.peer_session_store
            .reserve_relay_responder(&mut pending, &remote_static_key)?;
        let msg2_pb = RelayNoiseMsg2Pb {
            protected_session: msg1_pb.protected_session,
            action: match pending.action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation: pending.generation(),
            root_key_32: pending.root_key().map(|k| k.to_vec()),
            initial_epoch: pending.initial_epoch,
            b_conn_id: Some(uuid::Uuid::new_v4().into()),
            a_conn_id_echo: msg1_pb.a_conn_id,
            server_encryption_algorithm: algo,
        };
        let payload = msg2_pb.encode_to_vec();
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .write_message(&payload, &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise write msg2 failed: {e:?}"))))?;

        self.resolve_handshake_race(remote_peer_id)?;
        let authorization = RelayPeerAuthorization {
            context: self.context.as_ref(),
            pubkey: remote_static_key,
        };
        self.send_handshake_packet(
            out[..out_len].to_vec(),
            PacketType::RelayHandshakeAck,
            remote_peer_id,
            ack_policy,
            msg2_pb.root_key_32.is_some().then_some(&authorization),
        )
        .await?;

        let identity = self
            .route_transport
            .get_route_peer_identity(remote_peer_id)
            .await;
        // The initiator may already have committed the CREATE ACK. Keep the
        // old session for direct users, but don't reuse it for relay traffic.
        let previous = if pending.action == PeerSessionAction::Create {
            let key = SessionKey::new(server_network_name, remote_peer_id);
            self.peer_session_store.get(&key)
        } else {
            None
        };
        let session = self
            .peer_session_store
            .commit(pending, remote_static_key, || {
                if let Err(error) = authorization.check(remote_peer_id, identity) {
                    if let Some(old) = previous {
                        self.states.entry(remote_peer_id).or_default().retry_session =
                            Arc::downgrade(&old);
                    }
                    return Err(error.into());
                }
                Ok(None)
            })?;

        // Flush any packets buffered while waiting for the handshake to complete
        if !session.is_valid() {
            return Err(Error::SecretKeyError("retired relay response".into()));
        }
        self.register_handshake_success(remote_peer_id);
        self.flush_pending_packets(remote_peer_id, session).await;

        Ok(())
    }

    pub async fn decrypt_if_needed(self: &Arc<Self>, packet: &mut ZCPacket) -> Result<bool, Error> {
        if !self.is_secure_mode_enabled() {
            return Ok(false);
        }
        let hdr = packet
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let from_peer_id = hdr.from_peer_id.get();
        let handshake_policy = if hdr.is_latency_first() || hdr.forward_counter > 0 {
            NextHopPolicy::LeastCost
        } else {
            NextHopPolicy::LeastHop
        };
        let Some(session) = self.ensure_session(from_peer_id, handshake_policy).await? else {
            tracing::debug!(
                "relay session not found for peer {}, try handshake",
                from_peer_id
            );
            return Ok(false);
        };
        let now = Instant::now();
        let mut entry = self.states.entry(from_peer_id).or_default();
        entry.last_active_at = now;
        session.decrypt_payload(from_peer_id, self.my_peer_id, packet)?;
        Ok(true)
    }

    pub fn evict_idle_sessions(&self, idle: Duration) {
        let now = Instant::now();
        let mut to_remove = Vec::new();
        for entry in self.states.iter() {
            if now.duration_since(entry.last_active_at) > idle {
                to_remove.push(*entry.key());
            }
        }
        for peer_id in to_remove {
            let removed = self
                .states
                .remove_if(&peer_id, |_, state| !state.needs_retry());
            if removed.is_none() {
                continue;
            }
            self.pending_handshakes.remove(&peer_id);
            self.handshake_locks.remove(&peer_id);
            self.pending_packets.remove(&peer_id);
        }
        shrink_dashmap(&self.states, None);
        shrink_dashmap(&self.pending_handshakes, None);
        shrink_dashmap(&self.handshake_locks, None);
        shrink_dashmap(&self.pending_packets, None);
    }

    pub fn has_state(&self, peer_id: PeerId) -> bool {
        self.states.contains_key(&peer_id)
    }

    /// Remove relay-specific state for a specific peer.
    /// This does NOT remove the session from PeerSessionStore, because the
    /// session lifecycle is independent of any particular connection type
    /// (relay or direct). The session may still be used by direct connections
    /// or for fast reconnection (Join instead of Create).
    pub fn remove_peer(&self, peer_id: PeerId) {
        self.states.remove(&peer_id);
        self.pending_handshakes.remove(&peer_id);
        self.handshake_locks.remove(&peer_id);
        self.pending_packets.remove(&peer_id);
        shrink_dashmap(&self.states, None);
        shrink_dashmap(&self.pending_handshakes, None);
        shrink_dashmap(&self.handshake_locks, None);
        shrink_dashmap(&self.pending_packets, None);

        tracing::debug!(?peer_id, "RelayPeerMap removed peer relay state");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex as StdMutex, Weak};

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;
    use crate::{
        peers::conn::peer_conn::{PeerConn, PeerSessionTunnelFilter},
        peers::context::{ArcPeerContext, NetworkIdentity, PeerContext},
        proto::common::{Flags, SecureModeConfig},
        tunnel::filter::TunnelFilter,
    };

    struct RelayTestContext {
        network_identity: NetworkIdentity,
        secure_mode: SecureModeConfig,
        flags: Flags,
        trusted_credential: Arc<StdMutex<Option<Vec<u8>>>>,
    }

    impl PeerContext for RelayTestContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.network_identity.clone()
        }

        fn secure_mode(&self) -> Option<SecureModeConfig> {
            Some(self.secure_mode.clone())
        }

        fn flags(&self) -> Flags {
            self.flags.clone()
        }

        fn secret_proof(&self, challenge: &[u8]) -> Option<hmac::Hmac<sha2::Sha256>> {
            crate::peers::context::secret_proof_from_secret(
                self.network_identity.network_secret.as_ref()?,
                challenge,
            )
        }

        fn is_credential_trusted(&self, pubkey: &[u8], network: &str) -> bool {
            network == self.network_identity.network_name
                && self.trusted_credential.lock().unwrap().as_deref() == Some(pubkey)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TestSendStage {
        Data,
        Request,
        BeforeAck,
        AfterAck,
    }

    type TestSendGate = (TestSendStage, oneshot::Sender<()>, oneshot::Receiver<()>);

    struct TestRelayTransport {
        remote: StdMutex<Option<Weak<RelayPeerMap>>>,
        remote_pubkey: Vec<u8>,
        remote_is_credential: bool,
        ack_policies: StdMutex<Vec<NextHopPolicy>>,
        packets: StdMutex<Vec<ZCPacket>>,
        batch_lengths: StdMutex<Vec<usize>>,
        packet_gate: StdMutex<Option<TestSendGate>>,
        request_tx: StdMutex<Option<oneshot::Sender<ZCPacket>>>,
        route_missing: StdMutex<bool>,
    }

    impl TestRelayTransport {
        fn new(remote_pubkey: Vec<u8>, remote_is_credential: bool) -> Self {
            Self {
                remote: StdMutex::new(None),
                remote_pubkey,
                remote_is_credential,
                ack_policies: StdMutex::new(Vec::new()),
                packets: StdMutex::new(Vec::new()),
                batch_lengths: StdMutex::new(Vec::new()),
                packet_gate: StdMutex::new(None),
                request_tx: StdMutex::new(None),
                route_missing: StdMutex::new(false),
            }
        }

        fn set_remote(&self, remote: &Arc<RelayPeerMap>) {
            *self.remote.lock().unwrap() = Some(Arc::downgrade(remote));
        }

        fn pause_next_packet(
            &self,
            stage: TestSendStage,
        ) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (entered_tx, entered_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            *self.packet_gate.lock().unwrap() = Some((stage, entered_tx, resume_rx));
            (entered_rx, resume_tx)
        }

        async fn wait_at(&self, stage: TestSendStage) {
            let gate = self
                .packet_gate
                .lock()
                .unwrap()
                .take_if(|(target, _, _)| *target == stage);
            if let Some((_, entered, resume)) = gate {
                entered.send(()).unwrap();
                resume.await.unwrap();
            }
        }
    }

    #[async_trait::async_trait]
    impl RelayRouteTransport for TestRelayTransport {
        async fn get_route_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity> {
            if *self.route_missing.lock().unwrap() {
                return None;
            }
            Some(RoutePeerIdentity {
                peer_id,
                noise_static_pubkey: self.remote_pubkey.as_slice().try_into().ok(),
                is_credential_peer: self.remote_is_credential,
            })
        }

        async fn send_msg_to_next_hop(
            &self,
            msg: ZCPacket,
            dst_peer_id: PeerId,
            policy: NextHopPolicy,
            authorization: Option<&RelayPeerAuthorization<'_>>,
        ) -> Result<(), Error> {
            let packet_type = msg.peer_manager_header().unwrap().packet_type;
            if packet_type != PacketType::RelayHandshake as u8
                && packet_type != PacketType::RelayHandshakeAck as u8
            {
                self.wait_at(TestSendStage::Data).await;
                self.batch_lengths.lock().unwrap().push(msg.batch_len());
                let filter = PeerSessionTunnelFilter::new_with_peer(0, false);
                for packet in msg.into_batch() {
                    if let Some(packet) = filter.before_send(packet) {
                        self.packets.lock().unwrap().push(packet);
                    }
                }
                return Ok(());
            }
            if packet_type == PacketType::RelayHandshake as u8 {
                self.wait_at(TestSendStage::Request).await;
                if let Some(tx) = self.request_tx.lock().unwrap().take() {
                    tx.send(msg).unwrap();
                    return Ok(());
                }
            } else {
                self.wait_at(TestSendStage::BeforeAck).await;
                if let Some(authorization) = authorization {
                    let identity = self.get_route_peer_identity(dst_peer_id).await;
                    authorization.check(dst_peer_id, identity)?;
                }
                self.ack_policies.lock().unwrap().push(policy.clone());
                if matches!(policy, NextHopPolicy::LeastHop) {
                    return Ok(());
                }
            }

            let remote = self
                .remote
                .lock()
                .unwrap()
                .as_ref()
                .and_then(Weak::upgrade)
                .ok_or_else(|| Error::RouteError(Some("test relay is unavailable".to_owned())))?;
            remote.handle_handshake_packet(msg).await?;
            if packet_type == PacketType::RelayHandshakeAck as u8 {
                self.wait_at(TestSendStage::AfterAck).await;
            }
            Ok(())
        }
    }

    fn relay_test_context(seed: u8) -> (RelayTestContext, Vec<u8>) {
        let private = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&private);
        let context = RelayTestContext {
            network_identity: NetworkIdentity {
                network_name: "test".to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            },
            secure_mode: SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
                local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
            },
            flags: Flags {
                encryption_algorithm: "aes-gcm".to_owned(),
                ..Default::default()
            },
            trusted_credential: Arc::default(),
        };
        (context, public.as_bytes().to_vec())
    }

    type RelayTestPair = (
        Arc<RelayPeerMap>,
        Arc<RelayPeerMap>,
        Arc<TestRelayTransport>,
        Arc<TestRelayTransport>,
    );

    fn relay_test_pair() -> RelayTestPair {
        relay_pair_with_contexts(relay_test_context(1), relay_test_context(2))
    }

    fn relay_pair_with_contexts(
        (context_a, pubkey_a): (RelayTestContext, Vec<u8>),
        (context_b, pubkey_b): (RelayTestContext, Vec<u8>),
    ) -> RelayTestPair {
        let transport_a = Arc::new(TestRelayTransport::new(
            pubkey_b,
            context_b.network_identity.network_secret.is_none(),
        ));
        let transport_b = Arc::new(TestRelayTransport::new(
            pubkey_a,
            context_a.network_identity.network_secret.is_none(),
        ));
        let relay_a = RelayPeerMap::new(
            transport_a.clone(),
            Arc::new(context_a),
            1,
            Arc::new(PeerSessionStore::new()),
        );
        let relay_b = RelayPeerMap::new(
            transport_b.clone(),
            Arc::new(context_b),
            2,
            Arc::new(PeerSessionStore::new()),
        );
        transport_a.set_remote(&relay_b);
        transport_b.set_remote(&relay_a);
        (relay_a, relay_b, transport_a, transport_b)
    }

    #[derive(Default)]
    struct ForwardedPacketTransport {
        packets: StdMutex<Vec<(ZCPacket, PeerId, NextHopPolicy)>>,
    }

    #[async_trait::async_trait]
    impl RelayRouteTransport for ForwardedPacketTransport {
        async fn get_route_peer_identity(&self, _peer_id: PeerId) -> Option<RoutePeerIdentity> {
            None
        }

        async fn send_msg_to_next_hop(
            &self,
            msg: ZCPacket,
            dst_peer_id: PeerId,
            policy: NextHopPolicy,
            _authorization: Option<&RelayPeerAuthorization<'_>>,
        ) -> Result<(), Error> {
            self.packets
                .lock()
                .unwrap()
                .push((msg, dst_peer_id, policy));
            Ok(())
        }
    }

    fn credential_relay_pair() -> RelayTestPair {
        let mut credential = relay_test_context(1);
        credential.0.network_identity = NetworkIdentity::new_credential("test".into());
        let admin = relay_test_context(2);
        *admin.0.trusted_credential.lock().unwrap() = Some(credential.1.clone());
        relay_pair_with_contexts(credential, admin)
    }

    async fn connect_credential(
        client: &RelayPeerMap,
        server: &RelayPeerMap,
    ) -> (PeerConn, PeerConn) {
        let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
        let mut direct = PeerConn::new(
            1,
            client.context.clone(),
            left,
            client.peer_session_store.clone(),
        );
        let mut incoming = PeerConn::new(
            2,
            server.context.clone(),
            right,
            server.peer_session_store.clone(),
        );
        let (sent, received) = tokio::join!(
            direct.do_handshake_as_client(),
            incoming.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        sent.unwrap();
        received.unwrap();
        direct.commit_session(&client.context).unwrap();
        incoming.commit_session(&server.context).unwrap();
        let key = SessionKey::new("test".into(), 2);
        let store = &client.peer_session_store;
        assert!(store.get(&key).is_none());
        assert!(store.generation(&key).is_none());
        assert!(store.reject_downgrade(&key).is_ok());
        (direct, incoming)
    }

    #[tokio::test]
    async fn delayed_relay_request_preserves_credential_direct_session() {
        let (credential, admin, credential_transport, admin_transport) = credential_relay_pair();
        let (entered, resume) = admin_transport.pause_next_packet(TestSendStage::Request);
        let initiator = admin.clone();
        let first = tokio::spawn(async move {
            initiator
                .handshake_session_once(1, NextHopPolicy::LeastCost)
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), entered)
            .await
            .unwrap()
            .unwrap();
        let (direct, incoming) = connect_credential(&credential, &admin).await;
        let active = direct.session_for_test();
        let original = incoming.session_for_test();
        resume.send(()).unwrap();
        let error = first.await.unwrap().unwrap_err();
        assert!(
            matches!(error, Error::RouteError(Some(reason)) if reason == "stale session attempt")
        );
        assert!(active.is_valid());
        let published = credential.cached_session(2).await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&active, &published));

        let retry = admin
            .handshake_session_once(1, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&original, &retry));
        assert!(active.root_key() == retry.root_key());
        for (sender, receiver, transport) in [
            (&credential, &admin, credential_transport),
            (&admin, &credential, admin_transport),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"after retry");
            packet.fill_peer_manager_hdr(
                sender.my_peer_id,
                receiver.my_peer_id,
                PacketType::Data as u8,
            );
            sender
                .send_msg(packet, receiver.my_peer_id, NextHopPolicy::LeastCost)
                .await
                .unwrap();
            let mut packet = transport.packets.lock().unwrap().pop().unwrap();
            assert!(receiver.decrypt_if_needed(&mut packet).await.unwrap());
            assert_eq!(packet.payload(), b"after retry");
        }
    }

    #[tokio::test]
    async fn credential_direct_and_relay_share_datagram_state() {
        let (client, server, _, _) = credential_relay_pair();
        let (direct, incoming) = connect_credential(&client, &server).await;
        let key = SessionKey::new("test".into(), 2);
        let store = &client.peer_session_store;
        let active = direct.session_for_test();
        let responder = incoming.session_for_test();
        let mut received = ZCPacket::new_with_payload(b"direct reply");
        received.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
        responder.encrypt_payload(2, 1, &mut received).unwrap();
        let mut replay = received.clone();
        active.decrypt_payload(2, 1, &mut received).unwrap();
        assert_eq!(received.payload(), b"direct reply");

        let mut sent = ZCPacket::new_with_payload(b"direct request");
        sent.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        active.encrypt_payload(1, 2, &mut sent).unwrap();
        responder.decrypt_payload(1, 2, &mut sent).unwrap();

        let relay = client
            .handshake_session_once(2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        assert!(active.root_key() == relay.root_key());
        assert!(Arc::ptr_eq(&active, &relay));
        assert!(Arc::ptr_eq(&active, &store.get(&key).unwrap()));
        assert!(store.reject_downgrade(&key).is_err());
        assert_eq!(
            relay
                .decrypt_payload(2, 1, &mut replay)
                .unwrap_err()
                .to_string(),
            "replay rejected"
        );

        let mut sent = ZCPacket::new_with_payload(b"relay request");
        sent.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        relay.encrypt_payload(1, 2, &mut sent).unwrap();
        responder.decrypt_payload(1, 2, &mut sent).unwrap();
        assert_eq!(sent.payload(), b"relay request");
    }

    fn install_legacy_session(client: &RelayPeerMap, server: &RelayPeerMap) -> Arc<PeerSession> {
        let store = &server.peer_session_store;
        let public = client.get_local_keypair().unwrap().1.try_into().unwrap();
        let pending = store
            .prepare_responder(
                store.begin().unwrap(),
                SessionKey::new("test".into(), client.my_peer_id),
                None,
                "aes-gcm".into(),
                "aes-gcm".into(),
                Some(public),
                false,
                false,
            )
            .unwrap();
        store.commit(pending, public, || Ok(None)).unwrap()
    }

    #[tokio::test]
    async fn failed_relay_ack_discards_the_candidate_and_allows_retry() {
        let (client, server, _, transport) = relay_test_pair();
        let key = SessionKey::new("test".into(), 1);
        let store = &server.peer_session_store;
        let previous = install_legacy_session(&client, &server);
        *transport.remote.lock().unwrap() = None;
        assert!(
            client
                .handshake_session_once(2, NextHopPolicy::LeastCost)
                .await
                .is_err()
        );
        assert_eq!(transport.ack_policies.lock().unwrap().len(), 1);
        assert!(store.reject_downgrade(&key).is_ok());
        assert!(Arc::ptr_eq(
            &previous,
            &server.cached_session(1).await.unwrap().unwrap()
        ));
        transport.set_remote(&client);
        let session = client
            .handshake_session_once(2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        assert!(session.root_key() == server.peer_session_store.get(&key).unwrap().root_key());
        assert!(store.reject_downgrade(&key).is_err());
        assert!(!previous.is_valid());
    }

    #[tokio::test]
    async fn rejected_create_after_ack_retries_when_route_returns() {
        let (client, server, requests, replies) = relay_test_pair();
        let previous = install_legacy_session(&client, &server);
        let key = SessionKey::new("test".into(), 1);
        let mut packet = ZCPacket::new_with_payload(b"queued");
        packet.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
        server.buffer_pending_packet(1, packet, NextHopPolicy::LeastCost);

        // The request send completes independently of the responder's commit.
        let (tx, rx) = oneshot::channel();
        *requests.request_tx.lock().unwrap() = Some(tx);
        let (entered, resume) = replies.pause_next_packet(TestSendStage::AfterAck);
        let responder = server.clone();
        let response =
            tokio::spawn(async move { responder.handle_handshake_packet(rx.await.unwrap()).await });
        let committed = client
            .handshake_session_once(2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        entered.await.unwrap();
        assert!(committed.root_key() != previous.root_key());
        *replies.route_missing.lock().unwrap() = true;
        resume.send(()).unwrap();
        let error = response.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("route peer info not found"));
        assert!(Arc::ptr_eq(
            &previous,
            &server.peer_session_store.get(&key).unwrap()
        ));
        assert!(server.pending_packets.contains_key(&1));
        assert!(replies.packets.lock().unwrap().is_empty());
        assert!(server.cached_session(1).await.is_err());

        server.evict_idle_sessions(Duration::ZERO);
        *replies.route_missing.lock().unwrap() = false;
        let cached = server
            .ensure_session(1, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        assert!(cached.is_none());
        let lock = server.get_handshake_lock(1);
        let _done = timeout(Duration::from_secs(1), lock.lock()).await.unwrap();
        let recovered = server.cached_session(1).await.unwrap().unwrap();
        assert!(recovered.root_key() == committed.root_key());
        assert!(!previous.is_valid());
        let mut queued = replies.packets.lock().unwrap().pop().unwrap();
        assert!(client.decrypt_if_needed(&mut queued).await.unwrap());
        assert_eq!(queued.payload(), b"queued");

        let mut packet = ZCPacket::new_with_payload(b"reply");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        client
            .send_msg(packet, 2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        let mut reply = requests.packets.lock().unwrap().pop().unwrap();
        assert!(server.decrypt_if_needed(&mut reply).await.unwrap());
        assert_eq!(reply.payload(), b"reply");
    }

    #[tokio::test]
    async fn relay_responder_rechecks_revoked_credentials_before_ack_and_publish() {
        for (stage, previous_protected) in [
            (TestSendStage::BeforeAck, true),
            (TestSendStage::AfterAck, true),
            (TestSendStage::BeforeAck, false),
            (TestSendStage::AfterAck, false),
        ] {
            let mut credential = relay_test_context(1);
            credential.0.network_identity = NetworkIdentity::new_credential("test".into());
            let public: [u8; 32] = credential.1.as_slice().try_into().unwrap();
            let admin = relay_test_context(2);
            let trust = admin.0.trusted_credential.clone();
            *trust.lock().unwrap() = Some(public.to_vec());
            let (client, server, _, transport) = relay_pair_with_contexts(credential, admin);
            let store = &server.peer_session_store;
            let key = SessionKey::new("test".into(), 1);

            if previous_protected {
                client
                    .handshake_session_once(2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
                client
                    .peer_session_store
                    .evict_unused_sessions_idle(Duration::ZERO);
                let client_key = SessionKey::new("test".into(), 2);
                assert!(client.peer_session_store.generation(&client_key).is_none());
            } else {
                let legacy = store
                    .prepare_responder(
                        store.begin().unwrap(),
                        key.clone(),
                        None,
                        "aes-gcm".into(),
                        "aes-gcm".into(),
                        Some(public),
                        false,
                        false,
                    )
                    .unwrap();
                store.commit(legacy, public, || Ok(None)).unwrap();
            }
            let previous = store.get(&key).unwrap();
            let mut packet = ZCPacket::new_with_payload(b"waiting for admission");
            packet.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
            server.buffer_pending_packet(1, packet, NextHopPolicy::LeastCost);

            let already_sent = transport.ack_policies.lock().unwrap().len();
            let (entered, resume) = transport.pause_next_packet(stage);
            let handshake = tokio::spawn(async move {
                client
                    .handshake_session_once(2, NextHopPolicy::LeastCost)
                    .await
            });
            timeout(Duration::from_secs(1), entered)
                .await
                .unwrap()
                .unwrap();
            *trust.lock().unwrap() = None;
            resume.send(()).unwrap();

            let error = handshake.await.unwrap().unwrap_err();
            assert_eq!(
                error.to_string(),
                "secret key error: relay credential no longer trusted"
            );
            assert_eq!(
                transport.ack_policies.lock().unwrap().len(),
                already_sent + usize::from(stage == TestSendStage::AfterAck),
                "unexpected ACK count (previous_protected={previous_protected})"
            );
            assert!(previous.is_valid());
            assert!(Arc::ptr_eq(&previous, &store.get(&key).unwrap()));
            assert_eq!(store.reject_downgrade(&key).is_err(), previous_protected);
            assert!(server.pending_packets.contains_key(&1));
            assert!(transport.packets.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn inbound_capacity_does_not_block_outgoing_xx_or_relay_ik() {
        use crate::peers::{conn::peer_conn::PeerConn, tests::admin_context};
        let (client, _server, _, _) = relay_test_pair();
        let store = client.peer_session_store.clone();
        let mut inbound = Vec::new();
        while let Ok(attempt) = store.begin_inbound() {
            inbound.push(attempt);
        }
        assert!(!inbound.is_empty());
        let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
        let mut outgoing = PeerConn::new(1, admin_context(1), left, store.clone());
        let mut incoming = PeerConn::new(
            3,
            admin_context(3),
            right,
            Arc::new(PeerSessionStore::new()),
        );
        let (sent, received) = tokio::join!(
            outgoing.do_handshake_as_client(),
            incoming.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        sent.unwrap();
        received.unwrap();
        outgoing.commit_session(&admin_context(1)).unwrap();
        incoming.commit_session(&admin_context(3)).unwrap();
        client
            .handshake_session_once(2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        assert!(store.begin_inbound().is_err());
        drop(inbound);
        assert!(store.begin_inbound().is_ok());
    }

    #[tokio::test]
    async fn secure_relay_forwards_remote_packets_without_changing_payload() {
        let (context, _) = relay_test_context(2);
        let transport = Arc::new(ForwardedPacketTransport::default());
        let relay = RelayPeerMap::new(
            transport.clone(),
            Arc::new(context),
            2,
            Arc::new(PeerSessionStore::new()),
        );

        for packet_type in [
            PacketType::RelayHandshake,
            PacketType::RelayHandshakeAck,
            PacketType::Data,
        ] {
            let mut packet = ZCPacket::new_with_payload(b"end-to-end payload");
            packet.fill_peer_manager_hdr(1, 3, packet_type as u8);
            if matches!(packet_type, PacketType::Data) {
                packet
                    .mut_peer_manager_header()
                    .unwrap()
                    .set_encrypted(true);
            }
            let expected = packet.clone();
            relay
                .send_msg(packet, 3, NextHopPolicy::LeastCost)
                .await
                .unwrap();

            let mut packets = transport.packets.lock().unwrap();
            assert_eq!(
                packets.len(),
                1,
                "forwarded packet was held for a local handshake"
            );
            let (forwarded, destination, policy) = packets.pop().unwrap();
            assert_eq!(forwarded.into_bytes(), expected.into_bytes());
            assert_eq!(destination, 3);
            assert!(matches!(policy, NextHopPolicy::LeastCost));
        }
    }

    #[tokio::test]
    async fn legacy_ik_does_not_mark_upgrade_and_direct_upgrade_retires_its_cache() {
        use crate::peers::{conn::peer_conn::PeerConn, test_support::NoopPeerContext};
        use crate::tunnel::ring::create_ring_tunnel_pair;

        let (relay_a, relay_b, _, transport_b) = relay_test_pair();
        let key = SessionKey::new("test".into(), 1);
        let (private, _) = relay_a.get_local_keypair().unwrap();
        let (_, public) = relay_b.get_local_keypair().unwrap();
        let legacy_request = || {
            let mut initiator =
                snow::Builder::new("Noise_IK_25519_ChaChaPoly_SHA256".parse().unwrap())
                    .prologue(RELAY_NOISE_PROLOGUE)
                    .unwrap()
                    .local_private_key(&private)
                    .unwrap()
                    .remote_public_key(&public)
                    .unwrap()
                    .build_initiator()
                    .unwrap();
            let request = RelayNoiseMsg1Pb {
                version: RELAY_NOISE_VERSION,
                a_conn_id: Some(uuid::Uuid::new_v4().into()),
                client_encryption_algorithm: "aes-gcm".into(),
                ..Default::default()
            };
            let mut bytes = [0; 4096];
            let len = initiator
                .write_message(&request.encode_to_vec(), &mut bytes)
                .unwrap();
            let mut packet = ZCPacket::new_with_payload(&bytes[..len]);
            packet.fill_peer_manager_hdr(1, 2, PacketType::RelayHandshake as u8);
            packet
        };
        relay_b
            .handle_handshake_packet(legacy_request())
            .await
            .unwrap();
        let store = &relay_b.peer_session_store;
        assert!(store.reject_downgrade(&key).is_ok());
        let cached = relay_b.cached_session(1).await.unwrap().unwrap();
        let old_direct = || {
            store.prepare_responder(
                store.begin()?,
                key.clone(),
                None,
                "aes-gcm".into(),
                "aes-gcm".into(),
                None,
                false,
                false,
            )
        };
        let old = old_direct().unwrap();
        assert_eq!(old.action, PeerSessionAction::Sync);
        assert!(old.root_key() == Some(cached.root_key()));

        let context = |relay: &RelayPeerMap| -> ArcPeerContext {
            Arc::new(
                NoopPeerContext::new(relay.context.network_identity())
                    .with_secure_mode(relay.context.secure_mode().unwrap()),
            )
        };
        let client_ctx = context(&relay_a);
        let server_ctx = context(&relay_b);
        let (local, remote) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(
            1,
            client_ctx.clone(),
            local,
            relay_a.peer_session_store.clone(),
        );
        let mut server = PeerConn::new(2, server_ctx.clone(), remote, store.clone());
        let (sent, received) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        sent.unwrap();
        received.unwrap();
        assert!(cached.is_valid());
        assert!(store.reject_downgrade(&key).is_ok());
        client.commit_session(&client_ctx).unwrap();
        server.commit_session(&server_ctx).unwrap();
        assert!(!cached.is_valid());
        assert!(old_direct().is_err());
        assert!(store.before_send(&old, |_| Ok(())).is_err());
        assert!(
            relay_b
                .handle_handshake_packet(legacy_request())
                .await
                .is_err()
        );
        assert_eq!(transport_b.ack_policies.lock().unwrap().len(), 1);
        let upgraded = relay_b.cached_session(1).await.unwrap().unwrap();
        assert!(cached.root_key() != upgraded.root_key());
        assert!(
            upgraded.root_key() == relay_a.cached_session(2).await.unwrap().unwrap().root_key()
        );
        let wrong_route = RelayPeerMap::new(
            Arc::new(TestRelayTransport::new(vec![42; 32], false)),
            server_ctx,
            2,
            store.clone(),
        );
        assert!(wrong_route.cached_session(1).await.is_err());
    }

    #[tokio::test]
    async fn session_with_an_outdated_key_expires() {
        let (relay_a, _relay_b, _, _) = relay_test_pair();
        relay_a
            .handshake_session(2, NextHopPolicy::LeastCost, None)
            .await
            .unwrap();
        let store = relay_a.peer_session_store.clone();
        let idle = Duration::from_millis(50);

        for (route_key, is_kept) in [(relay_test_context(2).1, true), (vec![9; 32], false)] {
            let relay = RelayPeerMap::new(
                Arc::new(TestRelayTransport::new(route_key, false)),
                relay_a.context.clone(),
                1,
                store.clone(),
            );
            crate::foundation::time::sleep(idle * 2).await;
            // Traffic for the peer keeps only the session with the right key alive.
            assert_eq!(relay.cached_session(2).await.is_ok(), is_kept);
            store.evict_unused_sessions_idle(idle);
            assert_eq!(relay_a.has_session(2), is_kept);
        }
    }

    #[tokio::test]
    async fn cached_relay_session_rejects_revoked_credential() {
        let mut credential = relay_test_context(1);
        credential.0.network_identity = NetworkIdentity::new_credential("test".into());
        let admin = relay_test_context(2);
        let trust = admin.0.trusted_credential.clone();
        *trust.lock().unwrap() = Some(credential.1.clone());
        let (client, server, client_transport, server_transport) =
            relay_pair_with_contexts(credential, admin);
        let policy = NextHopPolicy::LeastCost;
        client
            .handshake_session(2, policy.clone(), None)
            .await
            .unwrap();
        let key = SessionKey::new("test".into(), 1);
        let session = server.peer_session_store.get(&key).unwrap();

        let packet = |from, to| {
            let mut packet = ZCPacket::new_with_payload(b"relay data");
            packet.fill_peer_manager_hdr(from, to, PacketType::Data as u8);
            packet
        };
        server
            .send_msg(packet(2, 1), 1, policy.clone())
            .await
            .unwrap();
        assert_eq!(server_transport.packets.lock().unwrap().len(), 1);
        for _ in 0..2 {
            client
                .send_msg(packet(1, 2), 2, policy.clone())
                .await
                .unwrap();
        }
        let mut incoming =
            std::mem::take(&mut *client_transport.packets.lock().unwrap()).into_iter();
        let mut accepted = incoming.next().unwrap();
        let mut in_flight = incoming.next().unwrap();
        assert!(in_flight.peer_manager_header().unwrap().is_encrypted());
        assert!(server.decrypt_if_needed(&mut accepted).await.unwrap());
        assert_eq!(accepted.payload(), b"relay data");

        // Withdraw authorization while leaving the route and cached session intact.
        *trust.lock().unwrap() = None;
        let send = server.send_msg(packet(2, 1), 1, policy).await;
        let receive = server.decrypt_if_needed(&mut in_flight).await;
        for result in [send, receive.map(|_| ())] {
            assert!(
                matches!(&result, Err(Error::SecretKeyError(message))
                    if message == "relay credential no longer trusted"),
                "{result:?}"
            );
        }
        assert_eq!(server_transport.packets.lock().unwrap().len(), 1);
        assert!(in_flight.peer_manager_header().unwrap().is_encrypted());
        assert!(Arc::ptr_eq(
            &session,
            &server.peer_session_store.get(&key).unwrap()
        ));
    }

    #[tokio::test]
    async fn latency_first_handshake_returns_ack_over_least_cost_route() {
        let (relay_a, relay_b, _, transport_b) = relay_test_pair();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            relay_a.handshake_session(2, NextHopPolicy::LeastCost, None),
        )
        .await
        .expect("relay handshake ack used the blackholed least-hop route")
        .unwrap();

        assert!(relay_a.has_session_without_touch(2));
        assert!(relay_b.has_session_without_touch(1));
        for (relay, peer_id) in [(&relay_a, 2), (&relay_b, 1)] {
            let key = SessionKey::new("test".into(), peer_id);
            let store = &relay.peer_session_store;
            assert!(store.reject_downgrade(&key).is_err());
            assert!(
                store
                    .prepare_responder(
                        store.begin().unwrap(),
                        key,
                        None,
                        "aes-gcm".into(),
                        "aes-gcm".into(),
                        None,
                        false,
                        false
                    )
                    .is_err()
            );
        }
        assert!(
            transport_b
                .ack_policies
                .lock()
                .unwrap()
                .iter()
                .all(|policy| matches!(policy, NextHopPolicy::LeastCost))
        );
    }

    #[tokio::test]
    async fn secure_relay_batches_established_sessions_but_bounds_pending_fragments() {
        let (relay_a, relay_b, transport_a, _transport_b) = relay_test_pair();

        for pending in [true, false] {
            let payloads: Vec<_> = (0..207u32)
                .map(|sequence| {
                    let mut payload = vec![u8::from(pending); 1024];
                    payload[..4].copy_from_slice(&sequence.to_le_bytes());
                    payload
                })
                .collect();
            let batch = ZCPacket::batch(
                payloads
                    .iter()
                    .map(|payload| {
                        let mut packet = ZCPacket::new_with_payload(payload);
                        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                        packet
                    })
                    .collect(),
            );
            if pending {
                // Preserve the existing per-packet pending limit while the
                // handshake is unavailable, including its overflow behavior.
                let guard = relay_a.get_handshake_lock(2).lock_owned().await;
                relay_a
                    .send_msg(batch, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
                assert!(!relay_a.has_session_without_touch(2));
                {
                    let queued = relay_a.pending_packets.get(&2).unwrap();
                    assert_eq!(queued.len(), MAX_PENDING_PACKETS_PER_PEER);
                    assert!(queued.iter().all(|(packet, _)| packet.batch_len() == 1));
                }
                assert!(transport_a.packets.lock().unwrap().is_empty());
                drop(guard);
                tokio::time::timeout(
                    Duration::from_secs(5),
                    relay_a.handshake_session(2, NextHopPolicy::LeastCost, None),
                )
                .await
                .expect("pending relay batch handshake timed out")
                .unwrap();
            } else {
                assert!(relay_a.has_session_without_touch(2));
                relay_a
                    .send_msg(batch, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            }
            assert!(!relay_a.pending_packets.contains_key(&2));
            let packets = {
                let mut packets = transport_a.packets.lock().unwrap();
                std::mem::take(&mut *packets)
            };
            let expected_len = if pending {
                MAX_PENDING_PACKETS_PER_PEER
            } else {
                payloads.len()
            };
            assert_eq!(packets.len(), expected_len);
            let batch_lengths = std::mem::take(&mut *transport_a.batch_lengths.lock().unwrap());
            assert_eq!(
                batch_lengths,
                if pending {
                    vec![1; MAX_PENDING_PACKETS_PER_PEER]
                } else {
                    vec![payloads.len()]
                }
            );
            let mut received = 0;
            for (sequence, mut packet) in packets.into_iter().enumerate() {
                assert_eq!(packet.batch_len(), 1);
                assert!(packet.peer_session.is_none());
                let header = packet.peer_manager_header().unwrap();
                assert_eq!(header.from_peer_id.get(), 1);
                assert_eq!(header.to_peer_id.get(), 2);
                assert_eq!(header.packet_type, PacketType::RpcReq as u8);
                assert!(header.is_encrypted());
                assert!(relay_b.decrypt_if_needed(&mut packet).await.unwrap());
                assert!(!packet.peer_manager_header().unwrap().is_encrypted());
                assert_eq!(packet.payload(), payloads[sequence]);
                received += 1;
            }
            assert_eq!(received, expected_len);
        }
    }

    #[tokio::test]
    async fn concurrent_relay_batch_does_not_preallocate_the_replay_window() {
        for direct in [false, true] {
            let (relay_a, relay_b, transport_a, _transport_b) = relay_test_pair();
            relay_a
                .handshake_session(2, NextHopPolicy::LeastCost, None)
                .await
                .unwrap();
            let batch = ZCPacket::batch(
                (0u32..300)
                    .map(|sequence| {
                        let mut packet = ZCPacket::new_with_payload(&sequence.to_le_bytes());
                        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                        packet
                    })
                    .collect(),
            );
            // Pause before queue admission: the whole batch must still have
            // no sequence numbers when another sender reaches the writer.
            let (entered, resume) = transport_a.pause_next_packet(TestSendStage::Data);
            let sender = relay_a.clone();
            let sending =
                tokio::spawn(
                    async move { sender.send_msg(batch, 2, NextHopPolicy::LeastCost).await },
                );
            tokio::time::timeout(Duration::from_secs(1), entered)
                .await
                .unwrap()
                .unwrap();

            let mut overtaking = ZCPacket::new_with_payload(b"overtaking");
            overtaking.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
            if direct {
                // PeerConn's send filter uses this same store entry and only
                // allocates its nonce immediately before an individual send.
                let session = relay_a
                    .peer_session_store
                    .get(&SessionKey::new("test".to_owned(), 2))
                    .unwrap();
                session.encrypt_payload(1, 2, &mut overtaking).unwrap();
                transport_a
                    .send_msg_to_next_hop(overtaking, 2, NextHopPolicy::LeastCost, None)
                    .await
                    .unwrap();
            } else {
                relay_a
                    .send_msg(overtaking, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            }
            let mut overtaking = transport_a.packets.lock().unwrap().pop().unwrap();
            assert!(relay_b.decrypt_if_needed(&mut overtaking).await.unwrap());
            assert_eq!(overtaking.payload(), b"overtaking");

            resume.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(1), sending)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let packets = std::mem::take(&mut *transport_a.packets.lock().unwrap());
            let mut received = 0;
            for (sequence, mut packet) in packets
                .into_iter()
                .flat_map(ZCPacket::into_batch)
                .enumerate()
            {
                assert!(relay_b.decrypt_if_needed(&mut packet).await.unwrap());
                assert_eq!(packet.payload(), (sequence as u32).to_le_bytes());
                received += 1;
            }
            assert_eq!(received, 300);
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::*;

    impl RelayPeerMap {
        #[doc(hidden)]
        pub(crate) fn has_session_without_touch(&self, dst_peer_id: PeerId) -> bool {
            self.peer_session_store.contains_valid(&SessionKey::new(
                self.context.network_identity().network_name,
                dst_peer_id,
            ))
        }
    }
}
