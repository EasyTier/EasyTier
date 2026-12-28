use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, atomic::Ordering},
};

use anyhow::Context;
use dashmap::{DashMap, DashSet};
use guarden::guard::ContextGuard;
use parking_lot::Mutex;
use tokio::sync::RwLock;

use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::ZCPacket,
    peers::{
        context::{ArcPeerContext, NetworkIdentity, PeerEvent},
        error::Error,
        util::shrink_dashmap,
    },
    proto::{
        core_peer::peer::{PeerConnInfo, Route as CoreRoute},
        peer_rpc::{
            DirectConnectedPeerInfo, PeerIdentityType, PeerInfoForGlobalMap, RoutePeerInfo,
        },
    },
    tunnel::TunnelError,
};

use super::{
    peer::Peer,
    peer_conn::{PeerConn, PeerConnId},
};
use crate::peers::{
    PacketRecvChan,
    route::{ArcRoute, NextHopPolicy, RoutePeerIdentity},
};

pub struct PeerMap {
    context: ArcPeerContext,
    my_peer_id: PeerId,
    peer_map: DashMap<PeerId, Arc<Peer>>,
    packet_send: PacketRecvChan,
    routes: RwLock<Vec<ArcRoute>>,
    alive_client_urls: Arc<Mutex<HashMap<url::Url, HashSet<PeerConnId>>>>,
}

impl PeerMap {
    #[cfg(feature = "proxy-packet")]
    pub(crate) fn local_packet_sender(&self) -> PacketRecvChan {
        self.packet_send.clone()
    }

    pub(crate) fn new(
        packet_send: PacketRecvChan,
        context: ArcPeerContext,
        my_peer_id: PeerId,
    ) -> Self {
        PeerMap {
            context,
            my_peer_id,
            peer_map: DashMap::with_shard_amount(small_map_shard_amount()),
            packet_send,
            routes: RwLock::new(Vec::new()),
            alive_client_urls: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn add_new_peer_conn(&self, mut peer_conn: PeerConn) -> Result<(), Error> {
        if let Some(slots) = self.context.send_queue_slots() {
            peer_conn.set_network_queue_slots(slots);
        }
        if let Some(counter) = self.context.send_queue_full_counter() {
            peer_conn.set_send_queue_full_counter(counter);
        }
        let peer_id = peer_conn.get_peer_id();
        if peer_conn.get_peer_identity_type() == PeerIdentityType::Credential {
            // Traffic for the id would go to the new neighbor from now on.
            let public_key = peer_conn.get_conn_info().noise_remote_static_pubkey;
            let route_info = self.get_route_peer_info(peer_id).await;
            if route_info.is_some_and(|info| {
                !info.noise_static_pubkey.is_empty() && info.noise_static_pubkey != public_key
            }) {
                return Err(Error::SecretKeyError(format!(
                    "peer id {peer_id} belongs to a node with another public key"
                )));
            }
        }
        let _ = self.maintain_alive_client_urls(&peer_conn);
        let peer = self.begin_admission(peer_id);
        peer.add_peer_conn(peer_conn).await?;
        if !peer.announced.swap(true, Ordering::AcqRel) {
            self.context.issue_event(PeerEvent::PeerAdded(peer_id));
        }
        Ok(())
    }

    fn begin_admission(&self, peer_id: PeerId) -> impl std::ops::Deref<Target = Arc<Peer>> + '_ {
        let entry = self.peer_map.entry(peer_id).or_insert_with(|| {
            Arc::new(Peer::new(
                peer_id,
                self.packet_send.clone(),
                self.context.clone(),
            ))
        });
        entry.pending_admissions.fetch_add(1, Ordering::Relaxed);
        ContextGuard::new(entry.clone(), |peer| {
            let last = peer.pending_admissions.fetch_sub(1, Ordering::AcqRel) == 1;
            if last && !peer.has_live_conns() {
                self.remove_idle_peer(&peer);
            }
        })
    }

    fn maintain_alive_client_urls(&self, peer_conn: &PeerConn) -> Option<()> {
        let conn_info = peer_conn.get_conn_info();
        if !conn_info.is_client {
            return None;
        }

        let close_notifier = peer_conn.get_close_notifier();
        let alive_conns_weak = Arc::downgrade(&self.alive_client_urls);
        let conn_id = close_notifier.get_conn_id();
        let alive_client_url: url::Url = conn_info.tunnel?.remote_addr?.into();
        self.alive_client_urls
            .lock()
            .entry(alive_client_url.clone())
            .or_default()
            .insert(conn_id);

        tokio::spawn(async move {
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            let Some(alive_conns) = alive_conns_weak.upgrade() else {
                return;
            };
            let mut guard = alive_conns.lock();
            if let Some(conn_ids) = guard.get_mut(&alive_client_url) {
                conn_ids.retain(|id| id != &conn_id);
                if conn_ids.is_empty() {
                    guard.remove(&alive_client_url);
                }
            }
            let alive_conn_count = guard.len();
            drop(guard);
            tracing::debug!(
                ?conn_id,
                "peer conn is closed, current alive conns: {}",
                alive_conn_count
            );
        });

        Some(())
    }

    pub fn is_client_url_alive(&self, url: &url::Url) -> bool {
        self.alive_client_urls.lock().contains_key(url)
    }

    pub fn get_peer_by_id(&self, peer_id: PeerId) -> Option<Arc<Peer>> {
        self.peer_map.get(&peer_id).map(|v| v.clone())
    }

    pub fn get_directly_connections_by_peer_id(&self, peer_id: PeerId) -> DashSet<uuid::Uuid> {
        if let Some(peer) = self.get_peer_by_id(peer_id) {
            return peer.get_directly_connections();
        }

        DashSet::new()
    }

    pub fn has_peer(&self, peer_id: PeerId) -> bool {
        peer_id == self.my_peer_id
            || self.peer_map.get(&peer_id).is_some_and(|peer| {
                // PeerConnAdded can trigger routing before the first PeerAdded.
                // Only an admitted connection makes a pending peer reachable.
                peer.announced.load(Ordering::Acquire) || peer.has_live_conns()
            })
    }

    pub(crate) fn has_direct_attached_peer(&self, peer_id: PeerId) -> bool {
        self.get_peer_by_id(peer_id)
            .is_some_and(|peer| peer.has_direct_attached_conn())
    }

    pub(crate) fn is_self(&self, peer_id: PeerId) -> bool {
        peer_id == self.my_peer_id
    }

    pub async fn send_msg_directly(&self, msg: ZCPacket, dst_peer_id: PeerId) -> Result<(), Error> {
        if dst_peer_id == self.my_peer_id {
            let packet_send = self.packet_send.clone();
            tokio::spawn(async move {
                let ret = packet_send
                    .send(msg)
                    .await
                    .with_context(|| "send msg to self failed");
                if ret.is_err() {
                    tracing::error!("send msg to self failed: {:?}", ret);
                }
            });
            return Ok(());
        }

        match self.get_peer_by_id(dst_peer_id) {
            Some(peer) => {
                peer.send_msg(msg).await?;
            }
            None => {
                tracing::error!("no peer for dst_peer_id: {}", dst_peer_id);
                return Err(Error::RouteError(Some(format!(
                    "peer map sengmsg directly no connected dst_peer_id: {}",
                    dst_peer_id
                ))));
            }
        }

        Ok(())
    }

    pub async fn get_gateway_peer_id(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<PeerId> {
        if dst_peer_id == self.my_peer_id {
            return Some(dst_peer_id);
        }

        if matches!(policy, NextHopPolicy::LeastHop)
            && self
                .get_peer_by_id(dst_peer_id)
                .is_some_and(|peer| peer.has_live_conns())
        {
            return Some(dst_peer_id);
        }

        // get route info
        for route in self.routes.read().await.iter() {
            if let Some(gateway_peer_id) = route
                .get_next_hop_with_policy(dst_peer_id, policy.clone())
                .await
            {
                // NOTIC: for foreign network, gateway_peer_id may not connect to me
                return Some(gateway_peer_id);
            }
        }

        None
    }

    pub async fn list_peers_own_foreign_network(
        &self,
        network_identity: &NetworkIdentity,
    ) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for route in self.routes.read().await.iter() {
            let peers = route.list_peers_own_foreign_network(network_identity).await;
            ret.extend(peers);
        }
        ret
    }

    pub async fn send_msg(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let Some(gateway_peer_id) = self.get_gateway_peer_id(dst_peer_id, policy).await else {
            return Err(Error::RouteError(Some(format!(
                "peer map sengmsg no gateway for dst_peer_id: {}",
                dst_peer_id
            ))));
        };

        self.send_msg_directly(msg, gateway_peer_id).await?;
        Ok(())
    }

    pub async fn get_peer_id_by_ipv4(&self, ipv4: &Ipv4Addr) -> Option<PeerId> {
        for route in self.routes.read().await.iter() {
            let peer_id = route.get_peer_id_by_ipv4(ipv4).await;
            if peer_id.is_some() {
                return peer_id;
            }
        }
        None
    }

    pub async fn get_peer_id_by_ipv6(&self, ipv6: &Ipv6Addr) -> Option<PeerId> {
        for route in self.routes.read().await.iter() {
            let peer_id = route.get_peer_id_by_ipv6(ipv6).await;
            if peer_id.is_some() {
                return peer_id;
            }
        }
        None
    }

    pub async fn get_route_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        for route in self.routes.read().await.iter() {
            if let Some(info) = route.get_peer_info(peer_id).await {
                return Some(info);
            }
        }
        None
    }

    pub(crate) async fn get_route_peer_identity(
        &self,
        peer_id: PeerId,
    ) -> Option<RoutePeerIdentity> {
        for route in self.routes.read().await.iter() {
            if let Some(identity) = route.get_peer_identity(peer_id).await {
                return Some(identity);
            }
        }
        None
    }

    pub async fn get_origin_my_peer_id(
        &self,
        network_name: &str,
        foreign_my_peer_id: PeerId,
    ) -> Option<PeerId> {
        for route in self.routes.read().await.iter() {
            let origin_peer_id = route
                .get_origin_my_peer_id(network_name, foreign_my_peer_id)
                .await;
            if origin_peer_id.is_some() {
                return origin_peer_id;
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.peer_map.is_empty()
    }

    pub fn list_peers(&self) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for item in self.peer_map.iter() {
            let peer_id = item.key();
            ret.push(*peer_id);
        }
        ret
    }

    pub async fn list_peers_with_conn(&self) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for item in self.peer_map.iter() {
            if item.value().has_live_conns() {
                ret.push(*item.key());
            }
        }
        ret
    }

    pub async fn list_peer_conns(&self, peer_id: PeerId) -> Option<Vec<PeerConnInfo>> {
        if let Some(p) = self.get_peer_by_id(peer_id) {
            Some(p.list_peer_conns().await)
        } else {
            None
        }
    }

    pub async fn get_peer_default_conn_id(&self, peer_id: PeerId) -> Option<PeerConnId> {
        self.get_peer_by_id(peer_id)
            .map(|p| p.get_default_conn_id())
    }

    pub fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
        self.get_peer_by_id(peer_id)
            .and_then(|p| p.get_peer_identity_type())
    }

    pub fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        self.get_peer_by_id(peer_id)
            .and_then(|p| p.get_peer_public_key())
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), Error> {
        if let Some(p) = self.get_peer_by_id(peer_id) {
            p.close_peer_conn(conn_id).await
        } else {
            Err(Error::NotFound)
        }
    }

    pub async fn close_peer(&self, peer_id: PeerId) -> Result<(), TunnelError> {
        let remove_ret = self.peer_map.remove(&peer_id);
        shrink_dashmap(&self.peer_map, None);

        self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
        tracing::info!(
            ?peer_id,
            has_old_value = ?remove_ret.is_some(),
            peer_ref_counter = ?remove_ret.map(|v| Arc::strong_count(&v.1)),
            "peer is closed"
        );
        Ok(())
    }

    pub async fn add_route(&self, route: ArcRoute) {
        let mut routes = self.routes.write().await;
        routes.insert(0, route);
    }

    pub(crate) async fn clear_resources(&self) {
        for peer_id in self.list_peers() {
            let _ = self.close_peer(peer_id).await;
        }
        let routes = {
            let mut routes = self.routes.write().await;
            std::mem::take(&mut *routes)
        };
        for route in routes {
            route.close().await;
        }
        self.alive_client_urls.lock().clear();
    }

    fn remove_idle_peer(&self, peer: &Arc<Peer>) {
        let peer_id = peer.peer_node_id;
        let removed = self.peer_map.remove_if(&peer_id, |_, current| {
            Arc::ptr_eq(current, peer)
                && current.pending_admissions.load(Ordering::Acquire) == 0
                && !current.has_live_conns()
        });
        if removed.is_some() && peer.announced.load(Ordering::Acquire) {
            shrink_dashmap(&self.peer_map, None);
            self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
        }
    }

    pub async fn clean_peer_without_conn(&self) {
        for peer_id in self.list_peers() {
            if let Some(peer) = self.get_peer_by_id(peer_id)
                && !peer.has_live_conns()
            {
                self.remove_idle_peer(&peer);
            }
        }
    }

    pub async fn list_routes(&self) -> DashMap<PeerId, PeerId> {
        let route_map = DashMap::new();
        for route in self.routes.read().await.iter() {
            for item in route.list_routes().await.iter() {
                route_map.insert(item.peer_id, item.next_hop_peer_id);
            }
        }
        route_map
    }

    pub async fn list_route_infos(&self) -> Vec<CoreRoute> {
        if let Some(route) = self.routes.read().await.iter().next() {
            return route.list_routes().await;
        }
        vec![]
    }

    pub async fn need_relay_by_foreign_network(&self, dst_peer_id: PeerId) -> Result<bool, Error> {
        // if gateway_peer_id is not connected to me, means need relay by foreign network
        let gateway_id = self
            .get_gateway_peer_id(dst_peer_id, NextHopPolicy::LeastHop)
            .await
            .ok_or(Error::RouteError(Some(format!(
                "peer map need_relay_by_foreign_network no gateway for dst_peer_id: {}",
                dst_peer_id
            ))))?;

        Ok(!self.has_peer(gateway_id))
    }

    pub fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }
}

impl Drop for PeerMap {
    fn drop(&mut self) {
        tracing::debug!(
            self.my_peer_id,
            network = ?self.context.network_identity(),
            "PeerMap is dropped"
        );
    }
}

/// Aggregates the directly-connected peers of several peer maps into the
/// peer-center reporting format, keeping the lowest observed latency per peer.
pub(crate) async fn direct_peer_info(peer_maps: &[Arc<PeerMap>]) -> PeerInfoForGlobalMap {
    let mut peers = BTreeSet::new();
    for peer_map in peer_maps {
        peers.extend(peer_map.list_peers());
    }

    let mut ret = PeerInfoForGlobalMap::default();
    for peer in peers {
        let mut conns = None;
        for peer_map in peer_maps {
            if let Some(found) = peer_map.list_peer_conns(peer).await {
                conns = Some(found);
                break;
            }
        }
        let Some(min_lat) = min_measured_latency_us(
            conns
                .into_iter()
                .flatten()
                .map(|conn| conn.stats.as_ref().unwrap().latency_us),
        ) else {
            continue;
        };

        ret.direct_peers.insert(
            peer,
            DirectConnectedPeerInfo {
                latency_ms: std::cmp::max(1, (min_lat as u32 / 1000) as i32),
            },
        );
    }
    ret
}

/// Lowest latency among the connections that already have a latency sample.
///
/// A freshly established connection reports `latency_us == 0` until its first
/// ping completes. Treating that as a real value would advertise the peer as
/// 1 ms away to the peer center, so latency-first routing could detour through
/// a slow or lossy link until the next report. Unmeasured connections are
/// skipped instead; a peer with none measured is left out of the report and is
/// reported once its first sample arrives, because the peer list changes then.
fn min_measured_latency_us(latencies_us: impl IntoIterator<Item = u64>) -> Option<u64> {
    latencies_us.into_iter().filter(|lat| *lat > 0).min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::{FlowKey, PacketType},
        peers::{
            conn::peer_session::PeerSessionStore,
            context::PeerContext,
            create_packet_recv_chan,
            foreign_network::client::ForeignNetworkClient,
            peer_manager::send_msg_internal,
            recv_packet_envelope_from_chan,
            relay_peer_map::new_relay_peer_map,
            route::{Route, RouteInterfaceBox},
            test_support::NoopPeerContext,
            tests::admin_context,
        },
        proto::common::PeerFeatureFlag,
        tunnel::ring::create_ring_tunnel_pair,
    };
    use std::time::Duration;

    #[derive(Default)]
    struct PeerEvents(Mutex<Vec<PeerEvent>>);

    impl PeerContext for PeerEvents {
        fn network_identity(&self) -> NetworkIdentity {
            NetworkIdentity::default()
        }

        fn issue_event(&self, event: PeerEvent) {
            if matches!(event, PeerEvent::PeerAdded(_) | PeerEvent::PeerRemoved(_)) {
                self.0.lock().push(event);
            }
        }
    }

    async fn connection_pair() -> (PeerConn, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, admin_context(1), left, Arc::default());
        let mut server = PeerConn::new(2, admin_context(2), right, Arc::default());
        let (sent, received) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        sent.unwrap();
        received.unwrap();
        (client, server)
    }

    async fn close_last_connection(peer: &Peer, conn_id: PeerConnId) {
        peer.close_peer_conn(&conn_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while peer.has_live_conns() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cleanup_preserves_pending_admissions_until_the_last_one_exits() {
        let events = Arc::new(PeerEvents::default());
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = PeerMap::new(sender, events.clone(), 1);
        let pending = peers.begin_admission(2);
        assert!(!peers.has_peer(2));
        let (mut client, _server) = connection_pair().await;
        client.commit_session(&admin_context(1)).unwrap();
        assert!(peers.add_new_peer_conn(client).await.is_err());
        assert!(!peers.has_peer(2));
        peers.clean_peer_without_conn().await;
        assert!(Arc::ptr_eq(&pending, &peers.get_peer_by_id(2).unwrap()));
        assert!(!peers.has_peer(2));
        drop(pending);
        assert!(peers.is_empty());
        assert!(!peers.has_peer(2));
        assert!(events.0.lock().is_empty());
    }

    #[tokio::test]
    async fn first_live_adjacency_can_forward_before_peer_added() {
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = PeerMap::new(sender, Arc::new(PeerEvents::default()), 1);
        peers.add_route(Arc::new(TestRelayRoute(None))).await;
        let peer = peers.begin_admission(2);
        assert!(peers.list_peers_with_conn().await.is_empty());
        assert!(peers.need_relay_by_foreign_network(2).await.unwrap());

        // Stop after PeerConnAdded, before add_new_peer_conn emits PeerAdded.
        let (client, _server) = connection_pair().await;
        peer.add_peer_conn(client).await.unwrap();
        assert_eq!(peers.list_peers_with_conn().await, [2]);
        assert_eq!(
            peers.get_gateway_peer_id(2, NextHopPolicy::LeastHop).await,
            Some(2)
        );
        assert!(!peers.need_relay_by_foreign_network(2).await.unwrap());
    }

    #[tokio::test]
    async fn concurrent_dials_emit_once_and_closing_one_conn_keeps_peer_alive() {
        let events = Arc::new(PeerEvents::default());
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = PeerMap::new(sender, events.clone(), 1);

        let (c1, _s1) = connection_pair().await;
        let (c2, _s2) = connection_pair().await;
        let id1 = c1.get_conn_id();
        let id2 = c2.get_conn_id();

        let (r1, r2) = tokio::join!(peers.add_new_peer_conn(c1), peers.add_new_peer_conn(c2));
        r1.unwrap();
        r2.unwrap();
        assert!(peers.has_peer(2));
        assert!(matches!(
            events.0.lock().as_slice(),
            [PeerEvent::PeerAdded(2)]
        ));

        let peer = peers.get_peer_by_id(2).unwrap();
        peer.close_peer_conn(&id1).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while peer.get_directly_connections().contains(&id1) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        peers.clean_peer_without_conn().await;
        assert!(peers.has_peer(2));
        let remaining = peer.get_directly_connections();
        assert_eq!(remaining.len(), 1);
        assert!(remaining.contains(&id2));
    }

    #[tokio::test]
    async fn public_adjacency_tracks_live_connections_before_cleanup() {
        let (sender, _receiver) = create_packet_recv_chan();
        let client = ForeignNetworkClient::new(Arc::new(PeerEvents::default()), sender, 1);
        let peers = client.get_peer_map();
        let (a, _server_a) = connection_pair().await;
        let (b, _server_b) = connection_pair().await;
        let (a_id, b_id) = (a.get_conn_id(), b.get_conn_id());
        client.add_new_peer_conn(a).await.unwrap();
        client.add_new_peer_conn(b).await.unwrap();
        let peer = peers.get_peer_by_id(2).unwrap();
        peer.close_peer_conn(&a_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while peer.get_directly_connections().contains(&a_id) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(client.list_public_peers().await, vec![2]);
        close_last_connection(&peer, b_id).await;
        assert!(peers.has_peer(2));
        assert!(client.list_public_peers().await.is_empty());
        let (c, _server_c) = connection_pair().await;
        client.add_new_peer_conn(c).await.unwrap();
        assert_eq!(client.list_public_peers().await, vec![2]);
        assert!(Arc::ptr_eq(&peer, &peers.get_peer_by_id(2).unwrap()));
    }

    #[tokio::test]
    async fn first_success_announces_once_until_peer_removal() {
        let events = Arc::new(PeerEvents::default());
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = PeerMap::new(sender, events.clone(), 1);
        let first = peers.begin_admission(2);
        let (client, _server) = connection_pair().await;
        let conn_id = client.get_conn_id();
        peers.add_new_peer_conn(client).await.unwrap();
        drop(first);
        let peer = peers.get_peer_by_id(2).unwrap();
        assert!(matches!(
            events.0.lock().as_slice(),
            [PeerEvent::PeerAdded(2)]
        ));

        close_last_connection(&peer, conn_id).await;
        let reconnect = peers.begin_admission(2);
        peers.clean_peer_without_conn().await;
        let (client, _server) = connection_pair().await;
        let conn_id = client.get_conn_id();
        peers.add_new_peer_conn(client).await.unwrap();
        drop(reconnect);
        peers.remove_idle_peer(&peer);
        assert!(Arc::ptr_eq(&peer, &peers.get_peer_by_id(2).unwrap()));

        let cancelled = peers.begin_admission(2);
        close_last_connection(&peer, conn_id).await;
        peers.clean_peer_without_conn().await;
        assert!(peers.has_peer(2));
        drop(cancelled);
        assert!(peers.is_empty());

        let (client, _server) = connection_pair().await;
        peers.add_new_peer_conn(client).await.unwrap();
        assert!(matches!(
            events.0.lock().as_slice(),
            [
                PeerEvent::PeerAdded(2),
                PeerEvent::PeerRemoved(2),
                PeerEvent::PeerAdded(2)
            ]
        ));
    }

    struct TestRelayRoute(Option<RoutePeerInfo>);

    #[async_trait::async_trait]
    impl Route for TestRelayRoute {
        async fn open(&self, _interface: RouteInterfaceBox) -> Result<u8, ()> {
            Ok(0)
        }

        async fn close(&self) {}

        async fn get_next_hop(&self, peer_id: PeerId) -> Option<PeerId> {
            (peer_id == 2).then_some(3)
        }

        async fn list_routes(&self) -> Vec<CoreRoute> {
            Vec::new()
        }

        async fn list_proxy_cidrs(&self) -> BTreeSet<cidr::Ipv4Cidr> {
            BTreeSet::new()
        }

        async fn list_proxy_cidrs_v6(&self) -> BTreeSet<cidr::Ipv6Cidr> {
            BTreeSet::new()
        }

        async fn get_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
            self.0.clone()
        }

        async fn get_peer_identity(&self, _peer_id: PeerId) -> Option<RoutePeerIdentity> {
            self.0.as_ref().map(RoutePeerIdentity::from)
        }

        async fn get_peer_info_last_update_time(&self) -> quanta::Instant {
            quanta::Instant::now()
        }

        fn get_peer_groups(&self, _peer_id: PeerId) -> Arc<Vec<String>> {
            Arc::new(Vec::new())
        }
    }

    #[tokio::test]
    async fn route_identity_uses_the_first_peer_record_even_if_its_key_is_invalid() {
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = PeerMap::new(sender, Arc::new(NoopPeerContext::default()), 1);
        for (pubkey, is_credential_peer) in [(vec![2; 32], false), (vec![3; 31], true)] {
            let info = RoutePeerInfo {
                peer_id: 2,
                noise_static_pubkey: pubkey,
                feature_flag: Some(PeerFeatureFlag {
                    is_credential_peer,
                    ..Default::default()
                }),
                ..Default::default()
            };
            peers.add_route(Arc::new(TestRelayRoute(Some(info)))).await;
        }
        peers.add_route(Arc::new(TestRelayRoute(None))).await;

        let identity = peers.get_route_peer_identity(2).await.unwrap();
        assert_eq!(identity.peer_id, 2);
        assert!(identity.is_credential_peer);
        assert!(identity.noise_static_pubkey.is_none());
    }

    #[tokio::test]
    async fn empty_peer_uses_relay_before_periodic_cleanup() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default());
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender.clone(), context.clone(), 1));
        let foreign = Arc::new(ForeignNetworkClient::new(context.clone(), sender, 1));
        let sessions = Arc::new(PeerSessionStore::new());
        let relay = new_relay_peer_map(
            peers.clone(),
            Some(foreign.clone()),
            context.clone(),
            1,
            sessions.clone(),
        );
        peers.add_route(Arc::new(TestRelayRoute(None))).await;

        let (sender, mut receiver) = create_packet_recv_chan();
        let mut remote_conns = Vec::new();
        let mut direct_conn_ids = Vec::new();
        for peer_id in [2, 3] {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
            let mut server = PeerConn::new(peer_id, context.clone(), right, sessions.clone());
            let (left, right) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(())),
            );
            left.unwrap();
            right.unwrap();
            server.start_recv_loop(sender.clone()).await;
            direct_conn_ids.push(client.get_conn_id());
            peers.add_new_peer_conn(client).await.unwrap();
            remote_conns.push(server);
        }

        for (direct, next_hop, remote_index) in [(true, 2, 0), (false, 3, 1)] {
            if !direct {
                peers.close_peer_conn(2, &direct_conn_ids[0]).await.unwrap();
                tokio::time::timeout(Duration::from_secs(1), async {
                    while peers.get_peer_by_id(2).unwrap().has_live_conns() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                // Keep the empty Peer in the map: no periodic cleanup runs here.
                assert!(peers.has_peer(2));
            }
            assert_eq!(
                peers.get_gateway_peer_id(2, NextHopPolicy::LeastHop).await,
                Some(next_hop)
            );
            for flow_key in [
                None,
                Some(FlowKey {
                    src: ([10, 0, 0, 1], 1234).into(),
                    dst: ([10, 0, 0, 2], 5000).into(),
                    protocol: 6,
                }),
            ] {
                for p2p_only in [true, false] {
                    let mut packet = ZCPacket::new_with_payload(b"business data");
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    packet.flow_hash = flow_key.map(Into::into);
                    let result =
                        send_msg_internal(&peers, &foreign, &relay, None, packet, 2, p2p_only)
                            .await;
                    if !direct && p2p_only {
                        assert!(matches!(result, Err(Error::PeerNoConnectionError(2))));
                        continue;
                    }
                    result.unwrap();
                    let envelope = tokio::time::timeout(
                        Duration::from_secs(1),
                        recv_packet_envelope_from_chan(&mut receiver),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    let (packet, ingress) = envelope.into_parts();
                    assert_eq!(packet.payload(), b"business data");
                    assert_eq!(
                        ingress.peer_connection().unwrap().1,
                        remote_conns[remote_index].get_conn_id()
                    );
                }
            }
        }
    }

    #[test]
    fn unmeasured_connections_are_not_reported_as_fastest() {
        assert_eq!(min_measured_latency_us([0, 306_000]), Some(306_000));
        assert_eq!(min_measured_latency_us([306_000, 0, 93_000]), Some(93_000));
    }

    #[test]
    fn peer_without_measured_connection_is_skipped() {
        assert_eq!(min_measured_latency_us([0, 0]), None);
        assert_eq!(min_measured_latency_us([]), None);
    }

    #[test]
    fn sub_millisecond_lan_latency_is_still_reported() {
        assert_eq!(min_measured_latency_us([400]), Some(400));
    }
}
