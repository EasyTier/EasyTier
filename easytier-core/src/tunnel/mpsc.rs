use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use futures::SinkExt;
use tokio::{
    sync::{
        OwnedSemaphorePermit, Semaphore,
        mpsc::{Receiver, Sender, channel, error::TrySendError},
    },
    task::JoinHandle,
};

use crate::{
    foundation::time::{Instant, timeout},
    packet::{PacketType, ZCPacket},
    peers::traffic_metrics::{TrafficKind, traffic_kind},
    proto::common::TunnelInfo,
    tunnel::{Tunnel, TunnelError, ZCPacketSink, ZCPacketStream},
};

const ORDINARY_QUEUE_CAPACITY: usize = 32;
pub(crate) const NETWORK_QUEUE_SLOTS: usize = 480;

/// Packets a producer may queue on a Windows relay path before it yields once
/// to the connection writer. This caps the first relay batch and is not a
/// general optimum. Direct traffic never uses it and keeps its larger batches.
///
/// A 16 KiB receive window holds about 13 full segments, so a single TCP flow
/// can stall on its window before the ordinary handoff at 16 packets.
///
/// TODO: Tokio 1.52.2 stopped other workers from stealing a task in the LIFO
/// slot, so a writer woken by a busy producer waits until that producer pauses.
/// Check whether this handoff is still needed once stealing is back, see
/// https://github.com/tokio-rs/tokio/pull/8120.
const WINDOWS_RELAY_YIELD_PACKETS: usize = 4;

#[cfg(feature = "test-utils")]
thread_local! {
    static QUEUE_CLOCK: std::cell::Cell<fn() -> Instant> = const { std::cell::Cell::new(Instant::now) };
}

/// Override only packet age on a current-thread test runtime, including its spawned writers.
#[cfg(feature = "test-utils")]
#[doc(hidden)]
#[must_use]
pub fn use_queue_clock_for_test(now: fn() -> Instant) -> impl Drop {
    let previous = QUEUE_CLOCK.replace(now);
    guarden::guard::ContextGuard::new(previous, |clock| QUEUE_CLOCK.set(clock))
}

fn queue_now() -> Instant {
    #[cfg(feature = "test-utils")]
    {
        QUEUE_CLOCK.get()()
    }
    #[cfg(not(feature = "test-utils"))]
    Instant::now()
}

struct QueuedPacket {
    packet: ZCPacket,
    _slot: OwnedSemaphorePermit,
    enqueued_at: Option<Instant>,
}

pub(crate) fn is_heartbeat(packet: &ZCPacket) -> bool {
    packet.peer_manager_header().is_some_and(|header| {
        header.packet_type == PacketType::Ping as u8 || header.packet_type == PacketType::Pong as u8
    })
}

fn can_expire(packet: &ZCPacket) -> bool {
    let Some(header) = packet.peer_manager_header() else {
        return false;
    };
    if header.packet_type == PacketType::ForeignNetworkPacket as u8 {
        return !header.is_encrypted()
            && packet
                .foreign_network_inner_packet_type()
                .is_some_and(|kind| traffic_kind(kind) == TrafficKind::Data);
    }
    traffic_kind(header.packet_type) == TrafficKind::Data
}

#[derive(Clone)]
pub struct MpscTunnelSender {
    // Tokio allocates blocks of 32 entries on 64-bit targets even for an
    // eight-slot heartbeat queue. Keep only pointers in low-rate queues.
    control: Sender<Box<ZCPacket>>,
    connection: Option<ConnectionSender>,
}

#[derive(Clone)]
struct ConnectionSender {
    sender: Sender<QueuedPacket>,
    base_slots: Arc<Semaphore>,
    network_slots: Option<Arc<Semaphore>>,
    max_queue_delay_us: Arc<AtomicU32>,
}

impl MpscTunnelSender {
    pub(crate) fn control_channel(capacity: usize) -> (Self, Receiver<Box<ZCPacket>>) {
        let (control, rx) = channel(capacity);
        (
            Self {
                control,
                connection: None,
            },
            rx,
        )
    }

    pub(crate) fn set_network_slots(&mut self, slots: Arc<Semaphore>) {
        if let Some(connection) = &mut self.connection {
            connection.network_slots = Some(slots);
        }
    }

    pub(crate) fn set_max_queue_delay_us(&self, delay: u32) {
        if let Some(connection) = &self.connection {
            connection
                .max_queue_delay_us
                .store(delay, Ordering::Relaxed);
        }
    }

    fn ordinary_queue(&self, packet: &ZCPacket) -> Option<&ConnectionSender> {
        self.connection.as_ref().filter(|_| !is_heartbeat(packet))
    }

    pub async fn send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        if let Some(conn) = self.ordinary_queue(&item) {
            send(&conn.sender, conn.prepare(item)?).await
        } else {
            send(&self.control, Box::new(item)).await
        }
    }

    pub fn try_send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        if let Some(conn) = self.ordinary_queue(&item) {
            try_send(&conn.sender, conn.prepare(item)?)
        } else {
            try_send(&self.control, Box::new(item))
        }
    }

    pub(crate) fn should_yield_after_send(&self, relayed: bool) -> bool {
        let queued = self.connection.as_ref().map_or_else(
            || self.control.max_capacity() - self.control.capacity(),
            |conn| conn.sender.max_capacity() - conn.sender.capacity(),
        );

        if cfg!(windows) && relayed && queued == WINDOWS_RELAY_YIELD_PACKETS {
            return true;
        }

        // A producer doing additional asynchronous route lookups can exhaust
        // its cooperative budget before it reaches the full allowance.
        queued == ORDINARY_QUEUE_CAPACITY / 2 || queued == ORDINARY_QUEUE_CAPACITY
    }
}

impl ConnectionSender {
    fn prepare(&self, packet: ZCPacket) -> Result<QueuedPacket, TunnelError> {
        if self.sender.is_closed() {
            return Err(TunnelError::Shutdown);
        }
        let slot = self
            .base_slots
            .clone()
            .try_acquire_owned()
            .ok()
            .or_else(|| {
                self.network_slots
                    .as_ref()?
                    .clone()
                    .try_acquire_owned()
                    .ok()
            })
            .ok_or(TunnelError::BufferFull)?;
        let enqueued_at = can_expire(&packet).then(queue_now);
        Ok(QueuedPacket {
            packet,
            _slot: slot,
            enqueued_at,
        })
    }
}

async fn send<T>(sender: &Sender<T>, item: T) -> Result<(), TunnelError> {
    match sender.try_send(item) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(item)) => sender.send(item).await.map_err(|_| TunnelError::Shutdown),
        Err(TrySendError::Closed(_)) => Err(TunnelError::Shutdown),
    }
}

fn try_send<T>(sender: &Sender<T>, item: T) -> Result<(), TunnelError> {
    sender.try_send(item).map_err(|e| match e {
        TrySendError::Full(_) => TunnelError::BufferFull,
        TrySendError::Closed(_) => TunnelError::Shutdown,
    })
}

/// Only connection writers expand batches. Internal RPC rings keep one entry
/// per RPC. Ordinary fragments stay FIFO, including pre-encrypted relay traffic.
pub(crate) struct MpscTunnelReceiver {
    // Non-connection tunnels use this queue exclusively. Connections use it for
    // Ping/Pong only, with priority over the ordinary packet queue.
    control: Receiver<Box<ZCPacket>>,
    connection: Option<ConnectionReceiver>,
}

struct ConnectionReceiver {
    receiver: Receiver<QueuedPacket>,
    max_queue_delay_us: Arc<AtomicU32>,
    pending: std::vec::IntoIter<ZCPacket>,
}

impl MpscTunnelReceiver {
    pub(crate) fn channel(connection: bool) -> (MpscTunnelSender, Self) {
        let (mut tx, rx) = MpscTunnelSender::control_channel(if connection {
            8
        } else {
            ORDINARY_QUEUE_CAPACITY
        });
        let (sender, receiver) = if connection {
            let (sender, receiver) = channel(ORDINARY_QUEUE_CAPACITY + NETWORK_QUEUE_SLOTS);
            let max_queue_delay_us = Arc::new(AtomicU32::new(0));
            (
                Some(ConnectionSender {
                    sender,
                    base_slots: Arc::new(Semaphore::new(ORDINARY_QUEUE_CAPACITY)),
                    network_slots: None,
                    max_queue_delay_us: max_queue_delay_us.clone(),
                }),
                Some(ConnectionReceiver {
                    receiver,
                    max_queue_delay_us,
                    pending: Vec::new().into_iter(),
                }),
            )
        } else {
            (None, None)
        };
        tx.connection = sender;
        (
            tx,
            Self {
                control: rx,
                connection: receiver,
            },
        )
    }

    fn try_recv(&mut self) -> Option<ZCPacket> {
        loop {
            if let Ok(packet) = self.control.try_recv() {
                return Some(*packet);
            }
            let conn = self.connection.as_mut()?;
            if let Some(packet) = conn.pending.next() {
                if conn.pending.as_slice().is_empty() {
                    conn.pending = Vec::new().into_iter();
                }
                return Some(packet);
            }
            let queued = conn.receiver.try_recv().ok()?;
            if let Some(packet) = conn.dequeue(queued) {
                return Some(packet);
            }
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<ZCPacket> {
        loop {
            if let Some(packet) = self.try_recv() {
                return Some(packet);
            }
            let Some(conn) = &mut self.connection else {
                return self.control.recv().await.map(|packet| *packet);
            };
            let queued = tokio::select! {
                biased;
                packet = self.control.recv() => return packet.map(|packet| *packet),
                packet = conn.receiver.recv() => packet?,
            };
            if let Some(packet) = conn.dequeue(queued) {
                return Some(packet);
            }
        }
    }

    pub(crate) fn close(&mut self) {
        if let Some(conn) = &mut self.connection {
            conn.receiver.close();
        }
        self.control.close();
    }
}

impl ConnectionReceiver {
    fn dequeue(&mut self, queued: QueuedPacket) -> Option<ZCPacket> {
        if let Some(enqueued_at) = queued.enqueued_at {
            let limit_us = self.max_queue_delay_us.load(Ordering::Relaxed);
            let age = queue_now().saturating_duration_since(enqueued_at);
            if limit_us != 0 && age > Duration::from_micros(limit_us.into()) {
                tracing::trace!(?age, limit_us, "dropping expired peer send packet");
                return None;
            }
        }

        let QueuedPacket { mut packet, .. } = queued;
        self.pending = packet.take_batch();
        Some(packet)
    }
}

pub struct MpscTunnel<T> {
    tx: Option<MpscTunnelSender>,
    tunnel: T,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
}

impl<T: Tunnel> MpscTunnel<T> {
    pub fn new(tunnel: T, send_timeout: Option<Duration>) -> Self {
        Self::new_inner(tunnel, send_timeout, MpscTunnelReceiver::channel(false))
    }

    pub(crate) fn new_peer_conn(tunnel: T, send_timeout: Duration) -> Self {
        Self::new_inner(
            tunnel,
            Some(send_timeout),
            MpscTunnelReceiver::channel(true),
        )
    }

    fn new_inner(
        tunnel: T,
        send_timeout: Option<Duration>,
        (tx, mut rx): (MpscTunnelSender, MpscTunnelReceiver),
    ) -> Self {
        let (stream, mut sink) = tunnel.split();

        let task = tokio::spawn(async move {
            loop {
                if let Err(e) = Self::forward_one_round(&mut rx, &mut sink, send_timeout).await {
                    tracing::error!(?e, "forward error");
                    break;
                }
            }
            rx.close();
            drop(rx);
            let close_ret = timeout(Duration::from_secs(5), sink.close()).await;
            tracing::warn!(?close_ret, "mpsc close sink");
        });

        Self {
            tx: Some(tx),
            tunnel,
            stream: Some(stream),
            task,
        }
    }

    async fn forward_one_round(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        send_timeout_ms: Option<Duration>,
    ) -> Result<(), TunnelError> {
        let item = rx.recv().await.ok_or(TunnelError::Shutdown)?;
        if let Some(timeout_ms) = send_timeout_ms {
            Self::forward_one_round_with_timeout(rx, sink, item, timeout_ms).await
        } else {
            Self::forward_one_round_no_timeout(rx, sink, item).await
        }
    }

    async fn forward_one_round_no_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
    ) -> Result<(), TunnelError> {
        let connection = rx.connection.is_some();
        let heartbeat = connection && is_heartbeat(&initial_item);
        sink.feed(initial_item).await?;
        if heartbeat {
            return sink.flush().await;
        }

        // Bound each flush/timeout round; a large RPC must not own one
        // seven-second send future. Check for Ping/Pong between every fragment.
        let limit = if connection { 8 } else { usize::MAX };
        for _ in 1..limit {
            let Some(item) = rx.try_recv() else {
                break;
            };
            let heartbeat = connection && is_heartbeat(&item);
            if let Err(e) = sink.feed(item).await {
                tracing::error!(?e, "feed error");
                return Err(e);
            }
            if heartbeat {
                break;
            }
        }

        sink.flush().await
    }

    async fn forward_one_round_with_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
        timeout_ms: Duration,
    ) -> Result<(), TunnelError> {
        match timeout(timeout_ms, async move {
            Self::forward_one_round_no_timeout(rx, sink, initial_item).await
        })
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => {
                tracing::error!(?e, "forward error");
                Err(e)
            }
            Err(e) => {
                tracing::error!(?e, "forward timeout");
                Err(e.into())
            }
        }
    }

    pub fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().unwrap()
    }

    pub fn get_sink(&self) -> MpscTunnelSender {
        self.tx.as_ref().unwrap().clone()
    }

    pub fn close(&mut self) {
        self.tx.take();
        self.task.abort();
    }

    pub fn tunnel_info(&self) -> Option<TunnelInfo> {
        self.tunnel.info()
    }
}

impl<T> Drop for MpscTunnel<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sender_falls_back_to_waiting_when_channel_is_full() {
        let (tx, mut rx) = channel(1);
        let sender = MpscTunnelSender {
            control: tx,
            connection: None,
        };
        sender
            .send(ZCPacket::new_with_payload(b"first"))
            .await
            .unwrap();

        let blocked_send = sender.send(ZCPacket::new_with_payload(b"second"));
        tokio::pin!(blocked_send);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut blocked_send)
                .await
                .is_err()
        );

        assert_eq!(rx.recv().await.unwrap().payload(), b"first");
        tokio::time::timeout(Duration::from_secs(1), &mut blocked_send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.recv().await.unwrap().payload(), b"second");
    }

    fn rpc_fragment(payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet
    }

    #[tokio::test]
    async fn internal_queue_preserves_batches_and_drains_after_close() {
        let (tx, mut rx) = MpscTunnelReceiver::channel(false);
        for i in 0..ORDINARY_QUEUE_CAPACITY {
            tx.try_send(ZCPacket::batch(vec![
                rpc_fragment(&[i as u8]),
                rpc_fragment(b"tail"),
            ]))
            .unwrap();
        }
        assert!(matches!(
            tx.try_send(rpc_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));
        rx.close();
        assert!(matches!(
            tx.send(rpc_fragment(b"closed")).await,
            Err(TunnelError::Shutdown)
        ));
        for i in 0..ORDINARY_QUEUE_CAPACITY {
            let mut head = rx.recv().await.unwrap();
            assert_eq!(head.payload(), &[i as u8]);
            assert_eq!(head.batch_len(), 2);
            assert_eq!(head.take_batch().next().unwrap().payload(), b"tail");
        }
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn expired_data_releases_shared_slots_and_preserves_control_and_fifo() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());
        let make_packet = |kind: PacketType, payload: &[u8]| {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            packet
        };
        sender
            .try_send(make_packet(PacketType::Data, b"no RTT sample"))
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(receiver.recv().await.unwrap().payload(), b"no RTT sample");

        sender.set_max_queue_delay_us(50_000);
        sender
            .try_send(ZCPacket::batch(vec![
                rpc_fragment(b"rpc"),
                rpc_fragment(b"tail"),
            ]))
            .unwrap();
        for _ in 1..ORDINARY_QUEUE_CAPACITY {
            sender
                .try_send(make_packet(PacketType::Data, b"expired"))
                .unwrap();
        }
        sender
            .try_send(ZCPacket::batch(vec![
                make_packet(PacketType::Data, b"expired batch head"),
                make_packet(PacketType::Data, b"expired batch tail"),
            ]))
            .unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        sender
            .try_send(make_packet(PacketType::Ping, b"ping"))
            .unwrap();
        tokio::time::advance(Duration::from_millis(51)).await;
        assert_eq!(receiver.recv().await.unwrap().payload(), b"ping");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"rpc");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"tail");

        sender
            .try_send(make_packet(PacketType::Data, b"fresh"))
            .unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload(), b"fresh");
        assert_eq!(network_slots.available_permits(), 1);
        assert!(receiver.try_recv().is_none());
    }

    #[test]
    fn connections_compete_for_shared_slots_and_keep_their_base() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut first, first_rx) = MpscTunnelReceiver::channel(true);
        let (mut second, second_rx) = MpscTunnelReceiver::channel(true);
        for sender in [&mut first, &mut second] {
            sender.set_network_slots(network_slots.clone());
            for _ in 0..ORDINARY_QUEUE_CAPACITY {
                sender.try_send(rpc_fragment(b"base")).unwrap();
            }
        }
        assert_eq!(network_slots.available_permits(), 1);

        let barrier = std::sync::Barrier::new(2);
        let send = |sender: &MpscTunnelSender| {
            barrier.wait();
            sender.try_send(rpc_fragment(b"borrow"))
        };
        let (first_result, second_result) = std::thread::scope(|scope| {
            let first = scope.spawn(|| send(&first));
            let second = send(&second);
            (first.join().unwrap(), second)
        });
        let (winner_rx, loser, loser_rx) = match (first_result, second_result) {
            (Ok(()), Err(TunnelError::BufferFull)) => (first_rx, second, second_rx),
            (Err(TunnelError::BufferFull), Ok(())) => (second_rx, first, first_rx),
            results => panic!("expected exactly one borrower, got {results:?}"),
        };
        assert_eq!(network_slots.available_permits(), 0);

        let (mut newcomer, _newcomer_rx) = MpscTunnelReceiver::channel(true);
        newcomer.set_network_slots(network_slots.clone());
        let (mut other, _other_rx) = MpscTunnelReceiver::channel(true);
        other.set_network_slots(Arc::new(Semaphore::new(1)));
        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            newcomer.try_send(rpc_fragment(b"base")).unwrap();
            other.try_send(rpc_fragment(b"base")).unwrap();
        }
        assert!(matches!(
            newcomer.try_send(rpc_fragment(b"borrow")),
            Err(TunnelError::BufferFull)
        ));
        other.try_send(rpc_fragment(b"borrow")).unwrap();

        drop(winner_rx);
        let conn = loser.connection.as_ref().unwrap();
        let queued = conn.prepare(rpc_fragment(b"borrow")).unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        drop(loser_rx);
        assert!(matches!(
            conn.sender.try_send(queued),
            Err(TrySendError::Closed(_))
        ));
        assert_eq!(network_slots.available_permits(), 1);
        newcomer.try_send(rpc_fragment(b"borrow")).unwrap();
    }

    #[test]
    fn borrowed_rpc_batch_uses_one_slot_and_expands_in_fifo_order() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());
        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            sender.try_send(rpc_fragment(b"base")).unwrap();
        }

        let batch = ZCPacket::batch(vec![rpc_fragment(b"first"), rpc_fragment(b"last")]);
        sender.try_send(batch).unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        assert!(matches!(
            sender.try_send(rpc_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));

        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            assert_eq!(receiver.try_recv().unwrap().payload(), b"base");
        }
        assert_eq!(network_slots.available_permits(), 0);
        assert_eq!(receiver.try_recv().unwrap().payload(), b"first");
        assert_eq!(network_slots.available_permits(), 1);
        sender.try_send(rpc_fragment(b"next")).unwrap();
        let mut pong = rpc_fragment(b"pong");
        pong.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        sender.try_send(pong).unwrap();
        assert_eq!(receiver.try_recv().unwrap().payload(), b"pong");
        assert_eq!(receiver.try_recv().unwrap().payload(), b"last");
        assert_eq!(receiver.try_recv().unwrap().payload(), b"next");
    }

    #[tokio::test(start_paused = true)]
    async fn rpc_batch_leaves_room_for_heartbeats_on_slow_connection() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};
        use futures::StreamExt;

        let (local, remote) = create_ring_socket_pair(1);
        let mut tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        let (mut received, _) = RingTunnel::new(remote, None).split();
        let packets = (0u32..207)
            .map(|index| {
                let mut packet = ZCPacket::new_with_payload(&index.to_le_bytes());
                packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                packet
            })
            .collect();
        sender.send(ZCPacket::batch(packets)).await.unwrap();
        // Ring sockets reserve at least eight transport slots. Let the
        // writer fill those slots and wait on the next fragment.
        tokio::task::yield_now().await;
        for kind in [PacketType::Ping, PacketType::Pong] {
            let mut packet = ZCPacket::new_with_payload(b"heartbeat");
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            sender.send(packet).await.unwrap();
        }
        let mut indexes = Vec::new();
        let mut heartbeats = Vec::new();
        for _ in 0..209 {
            let packet = received.next().await.unwrap().unwrap();
            assert_eq!(packet.batch_len(), 1);
            let kind = packet.peer_manager_header().unwrap().packet_type;
            if kind == PacketType::RpcReq as u8 {
                indexes.push(u32::from_le_bytes(packet.payload().try_into().unwrap()));
            } else {
                heartbeats.push((kind, indexes.len()));
            }
            // About 2.93 KB/s for a normal RPC fragment. The complete batch
            // takes much longer than seven seconds, but each flush progresses.
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        assert_eq!(indexes, (0..207).collect::<Vec<_>>());
        assert_eq!(heartbeats.len(), 2);
        assert_eq!(heartbeats[0].0, PacketType::Ping as u8);
        assert_eq!(heartbeats[1].0, PacketType::Pong as u8);
        // Eight packets may already be buffered, and one feed may already
        // be waiting when the heartbeats arrive. Neither can be preempted.
        assert!(heartbeats.iter().all(|(_, before)| *before <= 9));
        tunnel.close();
        tokio::task::yield_now().await;
        assert!(matches!(
            sender.send(rpc_fragment(b"closed")).await,
            Err(TunnelError::Shutdown)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_closes_both_queues_and_releases_pending_batch() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, _remote) = create_ring_socket_pair(1);
        let tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        sender
            .send(ZCPacket::batch(
                (0..207).map(|_| rpc_fragment(b"fragment")).collect(),
            ))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        let mut ping = ZCPacket::new_with_payload(b"ping");
        ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
        assert!(matches!(sender.try_send(ping), Err(TunnelError::Shutdown)));
        assert!(matches!(
            sender.try_send(rpc_fragment(b"data")),
            Err(TunnelError::Shutdown)
        ));
        drop(tunnel);
    }

    #[tokio::test]
    async fn ordinary_batches_remain_fifo_and_control_capacity_is_independent() {
        let (sender, mut receiver) = MpscTunnelReceiver::channel(true);
        for batch in 0u32..32 {
            sender
                .try_send(ZCPacket::batch(
                    (0u32..207)
                        .map(|piece| {
                            rpc_fragment(&[batch.to_le_bytes(), piece.to_le_bytes()].concat())
                        })
                        .collect(),
                ))
                .unwrap();
        }
        assert!(matches!(
            sender.try_send(rpc_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));
        let mut pong = ZCPacket::new_with_payload(b"pong");
        pong.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        sender.try_send(pong.clone()).unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload(), b"pong");
        for batch in 0u32..32 {
            for piece in 0u32..207 {
                assert_eq!(
                    receiver.recv().await.unwrap().payload(),
                    &[batch.to_le_bytes(), piece.to_le_bytes()].concat()
                );
            }
        }
        for _ in 0..8 {
            sender.try_send(pong.clone()).unwrap();
        }
        assert!(matches!(
            sender.try_send(pong),
            Err(TunnelError::BufferFull)
        ));
    }
}
