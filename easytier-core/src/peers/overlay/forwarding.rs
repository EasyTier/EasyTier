use std::sync::Arc;

use tokio::sync::mpsc::Sender;

use super::Node;
use crate::{
    foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName},
    packet::{PacketType, ZCPacket},
    peers::{
        PacketRecvChanReceiver, PeerConnectionOrigin, PeerPacketIngress,
        context::PeerContext,
        peer_manager::{advance_forward_counter, get_next_hop_policy, is_relay_data_zc_packet},
        recv_packet_envelope_from_chan,
        relay_peer_map::RelayPeerMap,
        util::try_enqueue_peer_rpc_packet,
    },
};

pub(super) async fn run(
    node: Arc<Node>,
    mut receiver: PacketRecvChanReceiver,
    relay: Arc<RelayPeerMap>,
    rpc: Sender<ZCPacket>,
) {
    let owner = node.owner.get_peer_map();
    let labels =
        LabelSet::new().with_label_type(LabelType::NetworkName(node.context.network_name()));
    let forwarded = node
        .context
        .stats_manager()
        .get_counter(MetricName::TrafficPacketsForwarded, labels.clone());
    let rpc_queue_drops = node
        .context
        .stats_manager()
        .get_counter(MetricName::PeerRpcPacketQueueDrops, labels);
    while let Ok(envelope) = recv_packet_envelope_from_chan(&mut receiver).await {
        let (mut packet, ingress) = envelope.into_parts();
        let Some(header) = packet.peer_manager_header() else {
            continue;
        };
        if !ingress.accepts_sender(header, node.id) {
            tracing::debug!(?header, ?ingress, "overlay drops unauthenticated packet");
            continue;
        }
        let destination = header.to_peer_id.get();
        if destination == node.id {
            for packet in packet.into_batch() {
                handle_local(packet, &relay, &rpc, &rpc_queue_drops).await;
            }
            continue;
        }
        let data = is_relay_data_zc_packet(&packet);
        if data
            && node.owner.peer_context().disable_relay_data()
            && !matches!(
                ingress,
                PeerPacketIngress::Peer {
                    origin: PeerConnectionOrigin::OverlayRing,
                    ..
                }
            )
            && !owner.is_self(destination)
            && !owner.has_direct_attached_peer(destination)
        {
            continue;
        }
        if !advance_forward_counter(&mut packet) {
            continue;
        }
        let policy = get_next_hop_policy(packet.peer_manager_header().unwrap().is_latency_first());
        let count = packet.batch_len();
        let result =
            if matches!(ingress, PeerPacketIngress::Local) && node.peers.has_peer(destination) {
                node.peers.send_msg_directly(packet, destination).await
            } else {
                relay.send_msg(packet, destination, policy).await
            };
        if let Err(error) = result {
            tracing::debug!(%error, destination, "overlay forwarding failed");
        } else if data {
            forwarded.add(count as u64);
        }
    }
}

async fn handle_local(
    mut packet: ZCPacket,
    relay: &Arc<RelayPeerMap>,
    rpc: &Sender<ZCPacket>,
    rpc_queue_drops: &CounterHandle,
) {
    let Some(header) = packet.peer_manager_header() else {
        return;
    };
    let kind = header.packet_type;
    if kind == PacketType::RelayHandshake as u8 || kind == PacketType::RelayHandshakeAck as u8 {
        let _ = relay.handle_handshake_packet(packet).await;
        return;
    }
    if kind != PacketType::TaRpc as u8
        && kind != PacketType::RpcReq as u8
        && kind != PacketType::RpcResp as u8
    {
        return;
    }
    if header.is_encrypted() && !matches!(relay.decrypt_if_needed(&mut packet).await, Ok(true)) {
        return;
    }
    try_enqueue_peer_rpc_packet(rpc, packet, rpc_queue_drops, "overlay_peer_rpc");
}
