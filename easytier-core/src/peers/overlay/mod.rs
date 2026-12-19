mod forwarding;
mod route;
#[cfg(test)]
mod tests;

use std::sync::{Arc, Weak};

use anyhow::{Result, ensure};
use async_trait::async_trait;
use tokio::{sync::Mutex, task::JoinSet};
use tokio_util::sync::CancellationToken;

use super::{
    PeerConnectionOrigin,
    conn::{
        peer_conn::{PeerConn, PeerConnId},
        peer_map::PeerMap,
        peer_session::{ADMISSION_TIMEOUT, PeerSessionStore},
    },
    context::{CorePeerContext, CorePeerContextAdapters, PeerContext},
    error::Error,
    peer_manager::{
        PeerManagerCore, PortablePeerManagerConfig, RpcTransport, add_new_peer_conn, random_peer_id,
    },
    peer_rpc::PeerRpcManager,
    public_ipv6::DisabledPublicIpv6Runtime,
    relay_peer_map::new_relay_peer_map,
    route::{Route, RouteCostCalculator, peer_ospf_route::PeerRoute},
};
use crate::{
    config::{
        CoreConfig, PeerId, PeerPolicyConfig, normalize_secure_mode_config,
        peers::PeerRuntimeConfig, runtime::CoreRuntimeConfigStore,
    },
    foundation::time::{Duration, sleep, timeout},
    proto::{
        common::{PeerFeatureFlag, SecureModeConfig},
        core_peer::peer::Route as CoreRoute,
        peer_rpc::PeerIdentityType,
    },
    tunnel::{Tunnel, encrypt::NullCipher, ring::create_ring_tunnel_pair},
};

#[async_trait]
pub trait OverlayAdapter: Send + Sync + 'static {
    async fn run(&self, ingress: OverlayIngress) -> Result<()>;
}

#[derive(Clone, Copy)]
pub enum HandshakeRole {
    Initiator,
    Responder,
}

pub struct OverlayPeer<Adapter: OverlayAdapter> {
    node: Arc<Node>,
    route: Arc<PeerRoute>,
    rpc: Arc<PeerRpcManager>,
    adapter: Option<Adapter>,
    tasks: JoinSet<()>,
}

struct Node {
    id: PeerId,
    owner: Arc<PeerManagerCore>,
    context: Arc<CorePeerContext>,
    peers: Arc<PeerMap>,
    sessions: Arc<PeerSessionStore>,
    admission: Mutex<()>,
    stopping: CancellationToken,
}

#[derive(Clone)]
pub struct OverlayIngress(Weak<Node>);

#[cfg(feature = "derp")]
#[derive(Clone)]
pub(crate) struct DirectPath {
    owner: PeerId,
    connection: PeerConnId,
    confirm_after: Option<crate::foundation::time::Instant>,
    pongs: tokio::sync::watch::Receiver<Option<super::conn::peer_conn_liveness::PongSeries>>,
}

#[cfg(feature = "derp")]
impl DirectPath {
    pub(crate) fn confirmed(&mut self, ingress: &OverlayIngress) -> bool {
        if !self.stable(ingress, Duration::from_secs(1)) {
            self.confirm_after = None;
            return false;
        }
        let since = *self
            .confirm_after
            .get_or_insert_with(crate::foundation::time::Instant::now);
        self.pongs
            .borrow()
            .is_some_and(|series| series.last > since)
    }

    pub(crate) fn stable(&self, ingress: &OverlayIngress, freshness: Duration) -> bool {
        self.pongs
            .borrow()
            .is_some_and(|series| series.stable(freshness))
            && ingress
                .0
                .upgrade()
                .and_then(|node| node.owner.get_peer_map().get_peer_by_id(self.owner))
                .is_some_and(|peer| peer.has_live_conn(self.connection))
    }
}

impl OverlayIngress {
    pub async fn admit(
        &self,
        tunnel: Box<dyn Tunnel>,
        role: HandshakeRole,
    ) -> Result<(PeerId, PeerConnId)> {
        self.admit_until(tunnel, role, CancellationToken::new())
            .await
    }

    pub(crate) async fn admit_until(
        &self,
        tunnel: Box<dyn Tunnel>,
        role: HandshakeRole,
        cancelled: CancellationToken,
    ) -> Result<(PeerId, PeerConnId)> {
        let node = self
            .0
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("overlay stopped"))?;
        let origin = match role {
            HandshakeRole::Initiator => PeerConnectionOrigin::Manual,
            HandshakeRole::Responder => PeerConnectionOrigin::Listener,
        };
        tokio::select! {
            biased;
            _ = node.stopping.cancelled() => anyhow::bail!("overlay stopping"),
            result = node.connect(tunnel, role, origin, cancelled) => result,
        }
    }

    #[cfg(feature = "derp")]
    pub(crate) async fn release_redundant(&self, candidates: &[(PeerId, PeerConnId)]) -> usize {
        let Some(node) = self.0.upgrade() else {
            return 0;
        };
        node.release_redundant(candidates).await
    }

    #[cfg(feature = "derp")]
    pub(crate) fn retire(&self, (peer, conn): (PeerId, PeerConnId)) -> bool {
        self.0
            .upgrade()
            .and_then(|node| node.peers.get_peer_by_id(peer))
            .is_some_and(|peer| peer.retire_conn(conn))
    }

    #[cfg(feature = "derp")]
    pub(crate) async fn direct_path(
        &self,
        (peer, conn): (PeerId, PeerConnId),
    ) -> Option<DirectPath> {
        let node = self.0.upgrade()?;
        let owner = node.overlay_owner(peer).await?;
        if node.owner.get_route().get_next_hop(owner).await != Some(owner)
            || !node.peers.get_peer_by_id(peer)?.has_live_conn(conn)
        {
            return None;
        }
        let (connection, pongs) = node
            .owner
            .get_peer_map()
            .get_peer_by_id(owner)?
            .observe_direct()?;
        Some(DirectPath {
            owner,
            connection,
            confirm_after: None,
            pongs,
        })
    }

    #[cfg(feature = "derp")]
    pub(crate) async fn direct_route(
        &self,
        path: &DirectPath,
        overlay: Option<(PeerId, PeerConnId)>,
    ) -> bool {
        let Some(node) = self.0.upgrade() else {
            return false;
        };
        if let Some((peer, conn)) = overlay
            && (node.overlay_owner(peer).await != Some(path.owner)
                || !node
                    .peers
                    .get_peer_by_id(peer)
                    .is_some_and(|peer| peer.has_live_conn(conn)))
        {
            return false;
        }
        node.owner.get_route().get_next_hop(path.owner).await == Some(path.owner)
            && node
                .owner
                .get_peer_map()
                .get_peer_by_id(path.owner)
                .is_some_and(|peer| peer.has_live_conn(path.connection))
    }
}

impl Node {
    async fn connect(
        &self,
        tunnel: Box<dyn Tunnel>,
        role: HandshakeRole,
        origin: PeerConnectionOrigin,
        cancelled: CancellationToken,
    ) -> Result<(PeerId, PeerConnId)> {
        let mut conn = PeerConn::new_with_peer_id_hint_and_origin(
            self.id,
            self.context.clone(),
            tunnel,
            None,
            self.sessions.clone(),
            origin,
        );
        let identity = self.context.network_identity();
        let handshake = timeout(ADMISSION_TIMEOUT, async {
            match role {
                HandshakeRole::Initiator => conn.do_handshake_as_client().await,
                HandshakeRole::Responder => {
                    conn.do_handshake_as_server_ext(|_, network| {
                        if network != identity.network_name {
                            return Err(Error::SecretKeyError("overlay network mismatch".into()));
                        }
                        Ok(())
                    })
                    .await
                }
            }
        });
        tokio::select! {
            _ = cancelled.cancelled() => anyhow::bail!("overlay admission cancelled"),
            result = handshake => result??,
        }
        let id = conn.get_peer_id();
        let conn_id = conn.get_conn_id();
        ensure!(
            id != self.id
                && (id == self.owner.my_peer_id()) == (origin == PeerConnectionOrigin::OverlayRing),
            "unexpected overlay neighbor"
        );
        ensure!(
            conn.get_peer_identity_type() == PeerIdentityType::Admin
                && conn.matches_local_network_secret(),
            "overlay requires a shared network secret"
        );
        let _admission = self.admission.lock().await;
        ensure!(
            !self.stopping.is_cancelled() && !cancelled.is_cancelled(),
            "overlay admission stopped"
        );
        add_new_peer_conn(&self.peers, &identity, true, conn).await?;
        Ok((id, conn_id))
    }

    #[cfg(feature = "derp")]
    async fn overlay_owner(&self, peer_id: PeerId) -> Option<PeerId> {
        self.peers
            .get_route_peer_info(peer_id)
            .await
            .and_then(|info| info.feature_flag)
            .and_then(|flags| flags.overlay_owner_peer_id)
            .filter(|owner| *owner != self.owner.my_peer_id())
    }

    async fn has_independent_direct_path(&self, peer_id: PeerId, conn_id: PeerConnId) -> bool {
        let live = self
            .peers
            .list_peer_conns(peer_id)
            .await
            .is_some_and(|connections| {
                connections
                    .iter()
                    .any(|info| info.conn_id == conn_id.to_string())
            });
        if !live {
            return false;
        }
        let owner = self
            .peers
            .get_route_peer_info(peer_id)
            .await
            .and_then(|info| info.feature_flag)
            .and_then(|flags| flags.overlay_owner_peer_id);
        let Some(owner) = owner.filter(|owner| *owner != self.owner.my_peer_id()) else {
            return false;
        };
        self.owner.has_directly_connected_conn(owner)
            && self.owner.get_route().get_next_hop(owner).await == Some(owner)
    }

    async fn release_redundant(&self, candidates: &[(PeerId, PeerConnId)]) -> usize {
        let _admission = self.admission.lock().await;
        let mut released = 0;
        for &(peer_id, conn_id) in candidates {
            if self.stopping.is_cancelled() {
                break;
            }
            if self.has_independent_direct_path(peer_id, conn_id).await
                && self.peers.close_peer_conn(peer_id, &conn_id).await.is_ok()
            {
                released += 1;
            }
        }
        released
    }

    async fn connect_ring(&self) -> Result<()> {
        let (local, remote) = create_ring_tunnel_pair();
        let origin = PeerConnectionOrigin::OverlayRing;
        let (accepted, connected) = tokio::join!(
            self.owner.add_tunnel_as_server_with_origin(local, origin),
            self.connect(
                remote,
                HandshakeRole::Initiator,
                origin,
                CancellationToken::new()
            ),
        );
        ensure!(
            accepted?.0 == self.id && connected?.0 == self.owner.my_peer_id(),
            "overlay Ring identity mismatch"
        );
        Ok(())
    }

    async fn maintain_ring(&self) {
        let mut delay = 1;
        loop {
            sleep(Duration::from_secs(delay)).await;
            if self.owner.has_directly_connected_conn(self.id)
                && self
                    .peers
                    .get_peer_by_id(self.owner.my_peer_id())
                    .is_some_and(|peer| peer.has_live_conns())
            {
                continue;
            }
            let _ = self.owner.get_peer_map().close_peer(self.id).await;
            let _ = self.peers.close_peer(self.owner.my_peer_id()).await;
            if let Err(error) = Box::pin(self.connect_ring()).await {
                tracing::warn!(%error, "overlay Ring reconnection failed");
                delay = (delay * 2).min(30);
            } else {
                delay = 1;
            }
        }
    }
}

fn overlay_context(owner: &PeerManagerCore, id: PeerId) -> Result<CorePeerContext> {
    let parent = owner.peer_context();
    let identity = parent.network_identity();
    ensure!(
        identity
            .network_secret
            .as_ref()
            .is_some_and(|secret| !secret.is_empty())
            && parent.secure_mode().is_some_and(|mode| mode.enabled),
        "overlay requires secure mode and a network secret"
    );
    let flags = parent.flags();
    let mut snapshot = PortablePeerManagerConfig::new(PeerRuntimeConfig {
        core: CoreConfig {
            peer_policy: PeerPolicyConfig {
                p2p_enabled: false,
                relay_data: true,
                encryption_required: flags.enable_encryption,
                ..Default::default()
            },
            ..Default::default()
        },
        network_identity: identity,
        secure_mode: Some(normalize_secure_mode_config(SecureModeConfig {
            enabled: true,
            ..Default::default()
        })?),
        feature_flags: PeerFeatureFlag {
            overlay_owner_peer_id: Some(owner.my_peer_id()),
            avoid_relay_data: true,
            support_conn_list_sync: true,
            ..Default::default()
        },
        stun_info: Default::default(),
        host_routing: Default::default(),
    })
    .snapshot;
    snapshot.runtime.core.node.peer_id = Some(id);
    snapshot.runtime.core.node.instance_id = Some(*uuid::Uuid::new_v4().as_bytes());
    snapshot.runtime.core.node.network_name = owner.network_name().to_owned();
    snapshot.flags.encryption_algorithm = flags.encryption_algorithm;
    snapshot.acl_group_declarations = parent.acl_group_declarations();
    let mut context = CorePeerContext::new(
        CoreRuntimeConfigStore::new(Default::default(), Arc::new(snapshot)),
        Arc::new(()),
        CorePeerContextAdapters {
            events: Arc::new(()),
            stun_info_source: None,
            credential_storage: None,
        },
    );
    context.share_receive_budget(parent);
    Ok(context)
}

impl<Adapter: OverlayAdapter> OverlayPeer<Adapter> {
    pub async fn start(
        owner: Arc<PeerManagerCore>,
        costs: RouteCostCalculator,
        adapter: Adapter,
    ) -> Result<Self> {
        let mut peer = Self::prepare(owner, costs, adapter).await?;
        peer.activate(&tokio::runtime::Handle::current());
        Ok(peer)
    }

    pub(crate) async fn prepare(
        owner: Arc<PeerManagerCore>,
        costs: RouteCostCalculator,
        adapter: Adapter,
    ) -> Result<Self> {
        let source = owner.peer_context().runtime_config_store();
        let mut updates = source.subscribe_peer_runtime_changes();
        let mut id = random_peer_id();
        while owner.get_peer_map().has_peer(id) {
            id = random_peer_id();
        }
        let context = Arc::new(overlay_context(&owner, id)?);
        let (sender, receiver) = super::create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender, context.clone(), id));
        let sessions = Arc::new(PeerSessionStore::new());
        let transport = RpcTransport::new(id, Arc::downgrade(&peers), Arc::new(NullCipher), true);
        let rpc = Arc::new(PeerRpcManager::new_with_stats_manager(
            transport.clone(),
            context.stats_manager(),
        ));
        let ipv6 = DisabledPublicIpv6Runtime::new(context.instance_id(), context.network_name());
        let route = PeerRoute::new(id, context.clone(), Arc::new(ipv6), rpc.clone());
        route.set_route_cost_fn(costs).await;
        route
            .open(Box::new(route::OverlayRouteInterface {
                id,
                peers: Arc::downgrade(&peers),
            }))
            .await
            .map_err(|_| anyhow::anyhow!("failed to open overlay route"))?;
        peers.add_route(route.clone()).await;
        let relay = new_relay_peer_map(peers.clone(), None, context.clone(), id, sessions.clone());
        let node = Arc::new(Node {
            id,
            owner,
            context,
            peers,
            sessions,
            admission: Mutex::new(()),
            stopping: CancellationToken::new(),
        });
        let mut peer = Self {
            node: node.clone(),
            route,
            rpc,
            adapter: Some(adapter),
            tasks: JoinSet::new(),
        };
        peer.rpc.run();
        node.context.stats_manager().start_cleanup_task();
        peer.tasks.spawn(forwarding::run(
            node.clone(),
            receiver,
            relay.clone(),
            transport.packet_sender(),
        ));
        if let Err(error) = Box::pin(node.connect_ring()).await {
            peer.stop().await;
            return Err(error);
        }
        let ring = node.clone();
        peer.tasks.spawn(async move {
            tokio::select! {
                _ = ring.stopping.cancelled() => {},
                _ = ring.maintain_ring() => {},
            }
        });
        let route = peer.route.clone();
        let config = node.context.runtime_config_store();
        peer.tasks.spawn(async move {
            while updates.changed().await.is_ok() {
                let declarations = source.snapshot().peer.acl_group_declarations.clone();
                if config.snapshot().peer.acl_group_declarations != declarations {
                    config.update_peer_with(|peer| peer.acl_group_declarations = declarations);
                    route.refresh_acl_groups().await;
                }
            }
        });
        peer.tasks.spawn(async move {
            loop {
                sleep(Duration::from_secs(3)).await;
                {
                    let _admission = node.admission.lock().await;
                    node.peers.clean_peer_without_conn().await;
                }
                relay.evict_idle_sessions(Duration::from_secs(60));
                node.sessions.evict_unused_sessions();
            }
        });
        Ok(peer)
    }

    pub(crate) fn activate(&mut self, handle: &tokio::runtime::Handle) {
        let Some(adapter) = self.adapter.take() else {
            return;
        };
        let ingress = OverlayIngress(Arc::downgrade(&self.node));
        self.tasks.spawn_on(
            async move {
                while let Err(error) = adapter.run(ingress.clone()).await {
                    tracing::warn!(%error, "overlay adapter failed, retrying");
                    sleep(Duration::from_secs(5)).await;
                }
            },
            handle,
        );
    }

    pub fn peer_id(&self) -> PeerId {
        self.node.id
    }

    pub async fn neighbors(&self) -> Vec<PeerId> {
        self.node.peers.list_peers_with_conn().await
    }

    pub async fn routes(&self) -> Vec<CoreRoute> {
        self.route.list_routes().await
    }

    pub async fn stop(mut self) {
        self.node.stopping.cancel();
        drop(self.node.admission.lock().await);
        self.route.withdraw_self_conn_info().await;
        self.tasks.shutdown().await;
        let _ = self
            .node
            .owner
            .get_peer_map()
            .close_peer(self.node.id)
            .await;
        self.node.peers.clear_resources().await;
        self.rpc.stop().await;
        self.rpc.rpc_server().registry().unregister_all();
        self.node.context.stop().await;
        self.node.context.stats_manager().stop_cleanup_task().await;
    }
}
