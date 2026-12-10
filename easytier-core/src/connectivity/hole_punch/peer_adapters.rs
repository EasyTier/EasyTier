use std::{
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Weak},
};

use async_trait::async_trait;
use quanta::Instant;

use crate::{
    config::{P2pPolicyFlags, PeerId, peers::PeerPathMode},
    foundation::task::ExternalTaskSignal,
    peers::{PeerConnectionOrigin, conn::peer_map::PeerMap, peer_manager::PeerManagerCore},
    proto::{
        common::NatType,
        core_peer::peer::Route,
        peer_rpc::{
            TcpHolePunchRpc, TcpHolePunchRpcClientFactory, UdpHolePunchRpc,
            UdpHolePunchRpcClientFactory,
        },
        rpc_types::{
            controller::BaseController, descriptor::ServiceDescriptor, error, handler::Handler,
        },
    },
    tunnel::Tunnel,
};

use super::{
    HolePunchRpcRegistry, HolePunchTunnelSink,
    policy::should_schedule_p2p,
    tcp::{TcpHolePunchPeerSource, TcpPunchCandidate},
    udp::{UdpHolePunchPeerSource, UdpHolePunchRpcSource, UdpPunchCandidate},
};

impl PeerManagerCore {
    pub(crate) async fn p2p_candidate_routes(
        &self,
        allow_public_server: bool,
        eligible: impl Fn(PeerId) -> bool,
    ) -> Vec<Route> {
        let flags = self.p2p_policy_flags();
        let now = Instant::now();
        let mut candidates = Vec::new();
        for route in self.list_route_snapshots().await {
            if route.peer_id == self.my_peer_id() || !eligible(route.peer_id) {
                continue;
            }
            let mode = route
                .ipv4_addr
                .and_then(|inet| inet.address)
                .and_then(|ip| self.peer_path_mode(ip.into()));
            let has_relay =
                mode == Some(PeerPathMode::PreferRelay) && self.has_relay_path(route.peer_id).await;
            if should_schedule_p2p(
                route.feature_flag.as_ref(),
                allow_public_server,
                flags,
                mode,
                has_relay,
                || self.has_recent_traffic(route.peer_id, now),
            ) {
                candidates.push(route);
            }
        }
        candidates
    }
}

#[async_trait]
impl UdpHolePunchPeerSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        PeerManagerCore::p2p_policy_flags(self)
    }

    async fn candidates(&self) -> Vec<UdpPunchCandidate> {
        let peer_map = self.get_peer_map();
        self.p2p_candidate_routes(false, |id| !peer_map.has_peer(id))
            .await
            .into_iter()
            .filter_map(|route| {
                let udp_nat_type = route
                    .stun_info
                    .as_ref()
                    .map(|info| info.udp_nat_type)
                    .unwrap_or_default();
                let Ok(udp_nat_type) = crate::proto::common::NatType::try_from(udp_nat_type) else {
                    return None;
                };
                Some(UdpPunchCandidate {
                    peer_id: route.peer_id,
                    udp_nat_type,
                })
            })
            .collect()
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        PeerManagerCore::is_local_virtual_ip(self, ip)
    }

    async fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> bool {
        PeerManagerCore::is_easytier_managed_ipv6(self, ip).await
    }
}

impl UdpHolePunchRpcSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<UdpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }
}

#[async_trait]
impl HolePunchTunnelSink for PeerManagerCore {
    async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, origin, None)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }

    async fn add_server_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_tunnel_as_server_with_origin(tunnel, origin)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }
}

#[async_trait]
impl TcpHolePunchPeerSource for PeerManagerCore {
    fn tcp_hole_punching_disabled(&self) -> bool {
        PeerManagerCore::tcp_hole_punching_disabled(self)
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    async fn candidates(&self) -> Vec<TcpPunchCandidate> {
        let peer_map = self.get_peer_map();
        self.p2p_candidate_routes(false, |id| !peer_map.has_peer(id))
            .await
            .into_iter()
            .map(|route| TcpPunchCandidate {
                peer_id: route.peer_id,
                tcp_nat_type: route
                    .stun_info
                    .as_ref()
                    .map(|info| info.tcp_nat_type)
                    .and_then(|nat_type| NatType::try_from(nat_type).ok())
                    .unwrap_or(NatType::Unknown),
            })
            .collect()
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<TcpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }
}

#[derive(Clone)]
struct HolePunchRequestHandler<H> {
    service: H,
    peers: Weak<PeerMap>,
}

#[async_trait]
impl<H: Handler<Controller = BaseController>> Handler for HolePunchRequestHandler<H> {
    type Descriptor = H::Descriptor;
    type Controller = BaseController;

    async fn call(
        &self,
        ctrl: BaseController,
        method: <H::Descriptor as ServiceDescriptor>::Method,
        input: bytes::Bytes,
    ) -> error::Result<bytes::Bytes> {
        if let Some(caller) = ctrl.from_peer {
            self.peers
                .upgrade()
                .ok_or(error::Error::Shutdown)?
                .check_direct_connection(caller)
                .await
                .map_err(anyhow::Error::from)?;
        }
        self.service.call(ctrl, method, input).await
    }
}

#[async_trait]
impl HolePunchRpcRegistry for PeerManagerCore {
    fn register_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .register(
                HolePunchRequestHandler {
                    service,
                    peers: Arc::downgrade(&self.get_peer_map()),
                },
                PeerManagerCore::network_name(self),
            );
    }

    fn unregister_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .unregister(service, PeerManagerCore::network_name(self));
    }
}
