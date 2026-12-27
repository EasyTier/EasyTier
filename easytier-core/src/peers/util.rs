use std::hash::Hash;

use dashmap::DashMap;
use tokio::sync::mpsc::{Sender, error::TrySendError};

use crate::{foundation::stats::CounterHandle, packet::ZCPacket};

pub(super) const PEER_RPC_PACKET_QUEUE_CAPACITY: usize = 1024;

// Waiting here would block unrelated packets on the same peer receive loop.
pub(super) fn try_enqueue_peer_rpc_packet(
    sender: &Sender<ZCPacket>,
    packet: ZCPacket,
    drops: &CounterHandle,
    queue: &'static str,
) {
    let reason = match sender.try_send(packet) {
        Ok(()) => return,
        Err(TrySendError::Full(_)) => "full",
        Err(TrySendError::Closed(_)) => "closed",
    };
    let dropped = drops.inc_concurrent();
    if dropped.is_power_of_two() {
        tracing::warn!(queue, reason, dropped, "dropping inbound peer RPC packet");
    }
}

pub(crate) fn shrink_dashmap<K: Eq + Hash, V>(map: &DashMap<K, V>, threshold: Option<usize>) {
    let threshold = threshold.unwrap_or(16);
    if map.capacity() - map.len() > threshold {
        map.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::stats::{LabelSet, LabelType, MetricName, StatsManager};

    #[test]
    fn peer_rpc_queue_concurrent_overload_counts_each_rejection_once() {
        let stats = StatsManager::new();
        let labels = LabelSet::new().with_label_type(LabelType::NetworkName("busy".into()));
        let metric = MetricName::PeerRpcPacketQueueDrops;
        let (sender, mut receiver) = tokio::sync::mpsc::channel(PEER_RPC_PACKET_QUEUE_CAPACITY);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let drops = stats.get_counter(metric, labels.clone());
                let sender = sender.clone();
                scope.spawn(move || {
                    for _ in 0..512 {
                        try_enqueue_peer_rpc_packet(
                            &sender,
                            ZCPacket::new_with_payload(b"request"),
                            &drops,
                            "local_peer_rpc",
                        );
                    }
                });
            }
        });
        drop(sender);
        let mut accepted = 0;
        while receiver.try_recv().is_ok() {
            accepted += 1;
        }
        assert_eq!(accepted, PEER_RPC_PACKET_QUEUE_CAPACITY);
        let dropped = stats.get_metric(metric, &labels).unwrap().value;
        assert_eq!(accepted as u64 + dropped, 8 * 512);
    }
}
