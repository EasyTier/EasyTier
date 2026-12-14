pub(crate) mod acl;
#[cfg(feature = "acl-bench")]
#[doc(hidden)]
pub use acl::processor::{AclProcessor, PacketInfo};
pub(crate) mod admission;
pub(crate) mod attached;
pub(crate) mod conn;
pub mod context;
pub mod credential_manager;
pub mod error;
pub mod foreign_network;
pub mod peer_center;
pub mod peer_manager;
pub(crate) mod peer_rpc;
pub mod public_ipv6;
pub(crate) mod relay_peer_map;
pub(crate) mod route;
pub(crate) mod traffic_metrics;
mod util;
pub(crate) mod whitelist;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

use crate::packet::ZCPacket;
use tokio::sync::mpsc::error::{SendError, TryRecvError, TrySendError};

use self::conn::peer_conn::PeerConnId;
use crate::config::PeerId;

/// The local entry point that created a peer connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerConnectionOrigin {
    Manual,
    Direct,
    Listener,
    TcpHolePunch,
    UdpHolePunch,
    Attached,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerPacketIngress {
    Local,
    Peer {
        peer_id: PeerId,
        conn_id: PeerConnId,
        origin: PeerConnectionOrigin,
    },
}

impl PeerPacketIngress {
    pub(crate) fn is_attached(self) -> bool {
        matches!(
            self,
            Self::Peer {
                origin: PeerConnectionOrigin::Attached,
                ..
            }
        )
    }

    pub(crate) fn peer_connection(self) -> Option<(PeerId, PeerConnId)> {
        match self {
            Self::Local => None,
            Self::Peer {
                peer_id, conn_id, ..
            } => Some((peer_id, conn_id)),
        }
    }
}

#[derive(Debug)]
pub(crate) struct PeerPacketEnvelope {
    packet: ZCPacket,
    ingress: PeerPacketIngress,
}

impl PeerPacketEnvelope {
    fn local(packet: ZCPacket) -> Self {
        Self {
            packet,
            ingress: PeerPacketIngress::Local,
        }
    }

    fn from_peer(packet: ZCPacket, ingress: PeerPacketIngress) -> Self {
        debug_assert!(matches!(ingress, PeerPacketIngress::Peer { .. }));
        Self { packet, ingress }
    }

    pub(crate) fn into_parts(self) -> (ZCPacket, PeerPacketIngress) {
        (self.packet, self.ingress)
    }
}

#[derive(Clone)]
pub struct PacketRecvChan(tokio::sync::mpsc::Sender<PeerPacketEnvelope>);

impl PacketRecvChan {
    #[cfg(feature = "proxy-packet")]
    pub(crate) fn try_send(&self, packet: ZCPacket) -> bool {
        self.0.try_send(PeerPacketEnvelope::local(packet)).is_ok()
    }

    /// Injects a packet produced by a local subsystem. Local injection never carries
    /// the privileges of an attached peer connection.
    pub async fn send(&self, packet: ZCPacket) -> Result<(), SendError<ZCPacket>> {
        self.0
            .send(PeerPacketEnvelope::local(packet))
            .await
            .map_err(|error| SendError(error.0.packet))
    }
}

pub struct PacketRecvChanReceiver(tokio::sync::mpsc::Receiver<PeerPacketEnvelope>);

impl PacketRecvChanReceiver {
    pub async fn recv(&mut self) -> Option<ZCPacket> {
        self.0.recv().await.map(|envelope| envelope.packet)
    }
}

pub fn create_packet_recv_chan() -> (PacketRecvChan, PacketRecvChanReceiver) {
    let (sender, receiver) = tokio::sync::mpsc::channel(128);
    (PacketRecvChan(sender), PacketRecvChanReceiver(receiver))
}

pub(crate) async fn send_peer_packet_to_chan(
    sender: &PacketRecvChan,
    packet: ZCPacket,
    ingress: PeerPacketIngress,
) -> Result<(), SendError<ZCPacket>> {
    let envelope = PeerPacketEnvelope::from_peer(packet, ingress);
    match sender.0.try_send(envelope) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(envelope)) => sender
            .0
            .send(envelope)
            .await
            .map_err(|error| SendError(error.0.packet)),
        Err(TrySendError::Closed(envelope)) => Err(SendError(envelope.packet)),
    }
}

pub(crate) async fn recv_packet_envelope_from_chan(
    packet_recv_chan_receiver: &mut PacketRecvChanReceiver,
) -> Result<PeerPacketEnvelope, anyhow::Error> {
    match packet_recv_chan_receiver.0.try_recv() {
        Ok(packet) => Ok(packet),
        Err(TryRecvError::Empty) => packet_recv_chan_receiver
            .0
            .recv()
            .await
            .ok_or(anyhow::anyhow!("recv_packet_from_chan failed")),
        Err(TryRecvError::Disconnected) => Err(anyhow::anyhow!("recv_packet_from_chan failed")),
    }
}

pub async fn recv_packet_from_chan(
    packet_recv_chan_receiver: &mut PacketRecvChanReceiver,
) -> Result<ZCPacket, anyhow::Error> {
    recv_packet_envelope_from_chan(packet_recv_chan_receiver)
        .await
        .map(|envelope| envelope.packet)
}

/// Returned packets continue at the next peer-packet filter.
#[derive(Debug)]
pub enum PeerPacketFilterResult {
    Consumed,
    Pass(ZCPacket),
    PassBatch(Vec<ZCPacket>),
}

impl From<Option<ZCPacket>> for PeerPacketFilterResult {
    fn from(packet: Option<ZCPacket>) -> Self {
        match packet {
            Some(packet) => Self::Pass(packet),
            None => Self::Consumed,
        }
    }
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub trait PeerPacketFilter {
    async fn try_process_packet_from_peer(&self, zc_packet: ZCPacket) -> PeerPacketFilterResult {
        PeerPacketFilterResult::Pass(zc_packet)
    }
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub trait NicPacketFilter {
    /// Return the packet to continue forwarding, or consume it.
    async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket>;

    fn id(&self) -> String {
        format!("{:p}", self)
    }
}

pub type BoxPeerPacketFilter = Box<dyn PeerPacketFilter + Send + Sync>;
pub type BoxNicPacketFilter = Box<dyn NicPacketFilter + Send + Sync>;
