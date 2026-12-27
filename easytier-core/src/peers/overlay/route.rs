use std::sync::Weak;

use crate::{
    config::PeerId,
    peers::{conn::peer_map::PeerMap, route::RouteInterface},
    proto::peer_rpc::PeerIdentityType,
};

pub(super) struct OverlayRouteInterface {
    pub id: PeerId,
    pub peers: Weak<PeerMap>,
}

#[async_trait::async_trait]
impl RouteInterface for OverlayRouteInterface {
    fn my_peer_id(&self) -> PeerId {
        self.id
    }

    async fn list_peers(&self) -> Vec<PeerId> {
        match self.peers.upgrade() {
            Some(peers) => peers.list_peers_with_conn().await,
            None => Vec::new(),
        }
    }

    async fn close_peer(&self, id: PeerId) {
        if let Some(peers) = self.peers.upgrade() {
            let _ = peers.close_peer(id).await;
        }
    }

    async fn get_peer_public_key(&self, id: PeerId) -> Option<Vec<u8>> {
        self.peers.upgrade()?.get_peer_public_key(id)
    }

    async fn get_peer_identity_type(&self, id: PeerId) -> Option<PeerIdentityType> {
        self.peers.upgrade()?.get_peer_identity_type(id)
    }
}
