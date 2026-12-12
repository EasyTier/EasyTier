//! A minimum, userspace TCP based datagram stack
//!
//! # Overview
//!
//! `fake-tcp` is a reusable library that implements a minimum TCP stack in
//! user space using the Tun interface. It allows programs to send datagrams
//! as if they are part of a TCP connection. `fake-tcp` has been tested to
//! be able to pass through a variety of NAT and stateful firewalls while
//! fully preserves certain desirable behavior such as out of order delivery
//! and no congestion/flow controls.
//!
//! # Core Concepts
//!
//! The core of the `fake-tcp` crate compose of two structures. [`Stack`] and
//! [`Socket`].
//!
//! ## [`Stack`]
//!
//! [`Stack`] represents a virtual TCP stack that operates at
//! Layer 3. It is responsible for:
//!
//! * TCP active and passive open and handshake
//! * `RST` handling
//! * Interact with the Tun interface at Layer 3
//! * Distribute incoming datagrams to corresponding [`Socket`]
//!
//! ## [`Socket`]
//!
//! [`Socket`] represents a TCP connection. It registers the identifying
//! tuple `(src_ip, src_port, dest_ip, dest_port)` inside the [`Stack`] so
//! so that incoming packets can be distributed to the right [`Socket`] with
//! using a channel. It is also what the client should use for
//! sending/receiving datagrams.
//!
//! # Examples
//!
//! Please see [`client.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/client.rs)
//! and [`server.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/server.rs) files
//! from the `phantun` crate for how to use this library in client/server mode, respectively.

use super::packet::*;
use bytes::{Bytes, BytesMut};
use crossbeam::atomic::AtomicCell;
use smoltcp::wire::TcpPacket;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicU32, Ordering},
};
use tokio::sync::broadcast;
use tokio::time;
use tokio_util::task::AbortOnDropHandle;
use tracing::{error, info, trace, warn};

const TIMEOUT: time::Duration = time::Duration::from_secs(1);
const HANDSHAKE_TTL: time::Duration = time::Duration::from_secs(60);
const HANDSHAKE_PRUNE_INTERVAL: time::Duration = time::Duration::from_secs(10);
const MPMC_BUFFER_LEN: usize = 512;
const TCP_OPTION_END: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;
const TCP_OPTION_SACK: u8 = 5;

/// TCP sequence order modulo 2^32 (RFC 1982): whether `a` comes before `b`.
fn seq_lt(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) > 0
}

struct TcpOptionIter<'a> {
    remaining: &'a [u8],
}

impl<'a> TcpOptionIter<'a> {
    fn new(options: &'a [u8]) -> Self {
        Self { remaining: options }
    }
}

impl<'a> Iterator for TcpOptionIter<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let kind = *self.remaining.first()?;
        if kind == TCP_OPTION_END {
            self.remaining = &[];
            return None;
        }
        if kind == TCP_OPTION_NOP {
            self.remaining = &self.remaining[1..];
            return Some((kind, &[]));
        }
        let Some(&length) = self.remaining.get(1) else {
            self.remaining = &[];
            return None;
        };
        let length = usize::from(length);
        if length < 2 || length > self.remaining.len() {
            self.remaining = &[];
            return None;
        }
        let payload = &self.remaining[2..length];
        self.remaining = &self.remaining[length..];
        Some((kind, payload))
    }
}

#[async_trait::async_trait]
pub trait Tun: Send + Sync + 'static {
    async fn recv(&self, packet: &mut BytesMut) -> Result<usize, std::io::Error>;
    fn try_send(&self, packet: &Bytes) -> Result<(), std::io::Error>;
    fn driver_type(&self) -> &'static str;
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct AddrTuple {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl AddrTuple {
    fn new(local_addr: SocketAddr, remote_addr: SocketAddr) -> AddrTuple {
        AddrTuple {
            local_addr,
            remote_addr,
        }
    }
}

#[derive(Default)]
struct StackState {
    tuples: HashMap<AddrTuple, flume::Sender<Bytes>>,
    handshakes: HashMap<AddrTuple, Handshake>,
    closed: bool,
}

/// A kernel handshake seen before its fake socket is accepted.
#[derive(Clone, Copy)]
struct Handshake {
    /// Our next sequence, from the peer's final handshake ACK.
    seq: Option<u32>,
    /// The peer's SYN sequence + 1.
    ack: u32,
    seen_at: time::Instant,
}

impl Handshake {
    fn is_fresh(&self, now: time::Instant) -> bool {
        now.saturating_duration_since(self.seen_at) < HANDSHAKE_TTL
    }
}

impl StackState {
    fn record_handshake(&mut self, tuple: AddrTuple, tcp: &TcpPacket<&[u8]>, now: time::Instant) {
        let seq = tcp.seq_number().0 as u32;
        if tcp.rst() {
            self.handshakes.remove(&tuple);
        } else if tcp.syn() && !tcp.ack() {
            let ack = seq.wrapping_add(1);
            // A retransmitted SYN keeps the final ACK it may already have.
            let old = self.handshakes.get(&tuple);
            let seq = old
                .filter(|h| h.ack == ack && h.is_fresh(now))
                .and_then(|h| h.seq);
            let handshake = Handshake {
                seq,
                ack,
                seen_at: now,
            };
            self.handshakes.insert(tuple, handshake);
        } else if tcp.ack()
            && !tcp.syn()
            && let Some(h) = self.handshakes.get_mut(&tuple)
            && h.seq.is_none()
            && seq == h.ack
        {
            // Only the first ACK right after the peer SYN completes the handshake.
            h.seq = Some(tcp.ack_number().0 as u32);
        }
    }
}

struct Shared {
    state: RwLock<StackState>,
    tun: Arc<dyn Tun>,
    tuples_purge: broadcast::Sender<AddrTuple>,
}

impl Shared {
    fn is_closed(&self) -> bool {
        self.state.read().unwrap().closed
    }

    fn mark_closed_and_clear_tuples(&self) -> usize {
        let mut state = self.state.write().unwrap();
        state.closed = true;
        let len = state.tuples.len();
        state.tuples.clear();
        state.handshakes.clear();
        len
    }
}

pub struct Stack {
    shared: Arc<Shared>,
    local_mac: MacAddr,
    reader_task: AbortOnDropHandle<()>,
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
pub enum State {
    Idle,
    SynSent,
    Established,
}

pub struct Socket {
    shared: Arc<Shared>,
    tun: Arc<dyn Tun>,
    incoming: flume::Receiver<Bytes>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    local_mac: MacAddr,
    remote_mac: AtomicCell<Option<MacAddr>>,
    seq: AtomicU32,
    /// The peer kernel's ISN + 1, `None` until learned.
    ack: AtomicCell<Option<u32>>,
    state: AtomicCell<State>,
}

/// A socket that represents a unique TCP connection between a server and client.
///
/// The `Socket` object itself satisfies `Sync` and `Send`, which means it can
/// be safely called within an async future.
///
/// To close a TCP connection that is no longer needed, simply drop this object
/// out of scope.
impl Socket {
    #[allow(clippy::too_many_arguments)]
    fn new(
        shared: Arc<Shared>,
        tun: Arc<dyn Tun>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        local_mac: MacAddr,
        remote_mac: Option<MacAddr>,
        seq: u32,
        ack: Option<u32>,
        state: State,
    ) -> (Socket, flume::Sender<Bytes>) {
        let (incoming_tx, incoming_rx) = flume::bounded(MPMC_BUFFER_LEN);

        (
            Socket {
                shared,
                tun,
                incoming: incoming_rx,
                local_addr,
                remote_addr,
                local_mac,
                remote_mac: AtomicCell::new(remote_mac),
                seq: AtomicU32::new(seq),
                ack: AtomicCell::new(ack),
                state: AtomicCell::new(state),
            },
            incoming_tx,
        )
    }

    fn build_tcp_packet(&self, flags: u8, payload: Option<&[u8]>) -> Bytes {
        build_tcp_packet(
            self.local_mac,
            self.remote_mac.load().unwrap_or_default(),
            self.local_addr,
            self.remote_addr,
            self.seq.load(Ordering::Relaxed),
            self.ack.load().unwrap_or(0),
            flags,
            payload,
        )
    }

    /// Sends a datagram to the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the Tun socket returned an error
    /// and this socket must be closed.
    pub fn try_send(&self, payload: &[u8]) -> Option<()> {
        match self.state.load() {
            State::Established => {
                let buf = self.build_tcp_packet(TCP_FLAG_ACK, Some(payload));
                self.seq.fetch_add(payload.len() as u32, Ordering::Relaxed);
                self.tun.try_send(&buf).ok().and(Some(()))
            }
            _ => unreachable!(),
        }
    }

    pub fn close(&self) {
        if self.state.load() != State::Idle {
            let buf = self.build_tcp_packet(TCP_FLAG_RST, None);
            let _ = self.tun.try_send(&buf);
            self.state.store(State::Idle);
        }
    }

    /// Attempt to receive a datagram from the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the TCP connection is broken
    /// and this socket must be closed.
    pub async fn recv(&self, buf: &mut BytesMut) -> Option<usize> {
        tracing::trace!(
            "Socket recv called, local_addr: {:?}, remote_addr: {:?}",
            self.local_addr,
            self.remote_addr
        );
        // Set once a simultaneous open delivers the peer's bare SYN: the
        // sequence number its final ACK must carry.
        let mut peer_syn_next = None;
        loop {
            match self.state.load() {
                State::Established => {
                    let Ok(raw_buf) = self.incoming.recv_async().await else {
                        info!("Connection {} recv error", self);
                        return None;
                    };

                    let Some((src_mac, dst_mac, _v4_packet, tcp_packet)) =
                        parse_ip_packet(&raw_buf)
                    else {
                        trace!("Dropping malformed fake tcp packet for established socket");
                        continue;
                    };

                    tracing::trace!(
                        "Socket received TCP packet from {}({:?}) to {}({:?}): {:?}",
                        self.remote_addr,
                        src_mac,
                        self.local_addr,
                        dst_mac,
                        tcp_packet
                    );

                    self.remote_mac.store(Some(src_mac));

                    if tcp_packet.rst() {
                        info!("Connection {} reset by peer", self);
                        return None;
                    }

                    if tcp_packet.ack() && tcp_packet.payload().is_empty() {
                        self.seq
                            .store(tcp_packet.ack_number().0 as u32, Ordering::Relaxed);
                        // Without a captured handshake, learn the ACK once from the peer
                        // kernel's ACK at ISN + 1. Keepalives and SYN-ACKs sit at ISN.
                        if !tcp_packet.syn() {
                            let peer_seq = tcp_packet.seq_number().0 as u32;
                            let _ = self.ack.compare_exchange(None, Some(peer_seq));
                        }
                    }

                    let payload = tcp_packet.payload();

                    for (kind, option_payload) in TcpOptionIter::new(tcp_packet.options()) {
                        if kind == TCP_OPTION_SACK {
                            // SACK 选项类型为 5
                            for chunk in option_payload.chunks(8) {
                                if chunk.len() != 8 {
                                    continue;
                                }
                                let left = tcp_packet.ack_number().0 as u32;
                                let right = u32::from_be_bytes(chunk[0..4].try_into().unwrap());
                                let len = right.wrapping_sub(left);

                                let sack_end = u32::from_be_bytes(chunk[4..8].try_into().unwrap());
                                if !seq_lt(left, right) || !seq_lt(right, sack_end) {
                                    continue;
                                }

                                let send_len = std::cmp::min(len, 1400) as usize;
                                let data = vec![0u8; send_len];

                                let buf = build_tcp_packet(
                                    self.local_mac,
                                    self.remote_mac.load().unwrap_or_default(),
                                    self.local_addr,
                                    self.remote_addr,
                                    left,
                                    self.ack.load().unwrap_or(0),
                                    TCP_FLAG_ACK,
                                    Some(&data),
                                );

                                if let Err(e) = self.tun.try_send(&buf) {
                                    tracing::error!("Failed to send SACK response: {}", e);
                                }
                                break;
                            }
                        }
                    }

                    // Empty or zero-filled (SACK filler) payloads carry no EasyTier data.
                    if payload.iter().all(|&b| b == 0) {
                        continue;
                    }

                    buf.extend_from_slice(payload);

                    return Some(payload.len());
                }
                State::SynSent => {
                    let Ok(Ok(raw_buf)) = time::timeout(TIMEOUT, self.incoming.recv_async()).await
                    else {
                        info!("Waiting for client SYN + ACK timed out");
                        return None;
                    };
                    let Some((src_mac, _dst_mac, _v4_packet, tcp_packet)) =
                        parse_ip_packet(&raw_buf)
                    else {
                        trace!("Dropping malformed fake tcp packet during handshake");
                        continue;
                    };

                    // The kernel connection is already established, so the
                    // kernel rejected any reset captured before the handshake.
                    if tcp_packet.rst() {
                        trace!("Ignoring stale RST before handshake on {}", self);
                        continue;
                    }

                    let seq = tcp_packet.seq_number().0 as u32;
                    let ack = match (tcp_packet.syn(), tcp_packet.ack()) {
                        // The peer answered our SYN, either as a listener or
                        // after its own SYN crossed ours.
                        (true, true) => seq.wrapping_add(1),
                        // Simultaneous open: the peer's SYN crossed ours, so
                        // the kernel answers it with SYN + ACK and waits for
                        // the peer's ACK.
                        (true, false) => {
                            peer_syn_next = Some(seq.wrapping_add(1));
                            continue;
                        }
                        // The peer's first data segment carries the same
                        // numbers when capture missed its bare ACK.
                        (false, true) if peer_syn_next == Some(seq) => seq,
                        _ => continue,
                    };
                    self.seq
                        .store(tcp_packet.ack_number().0 as u32, Ordering::Relaxed);
                    self.ack.store(Some(ack));
                    self.remote_mac.store(Some(src_mac));
                    self.state.store(State::Established);

                    let payload = tcp_packet.payload();
                    if payload.iter().all(|&b| b == 0) {
                        return Some(0);
                    }
                    buf.extend_from_slice(payload);
                    return Some(payload.len());
                }

                _ => unreachable!(),
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

impl Drop for Socket {
    /// Drop the socket and close the TCP connection
    fn drop(&mut self) {
        let tuple = AddrTuple::new(self.local_addr, self.remote_addr);
        // dissociates ourself from the dispatch map
        let (removed, closed) = {
            let mut state = self.shared.state.write().unwrap();
            (state.tuples.remove(&tuple).is_some(), state.closed)
        };
        if !removed {
            if closed {
                trace!(?tuple, "Fake TCP tuple already removed after stack closed");
            } else {
                warn!(?tuple, "Fake TCP tuple missing while dropping socket");
            }
        }
        // purge cache
        let _ = self.shared.tuples_purge.send(tuple);

        let buf = build_tcp_packet(
            self.local_mac,
            self.remote_mac.load().unwrap_or_default(),
            self.local_addr,
            self.remote_addr,
            self.seq.load(Ordering::Relaxed),
            0,
            TCP_FLAG_RST,
            None,
        );
        if let Err(e) = self.tun.try_send(&buf) {
            warn!("Unable to send RST to remote end: {}", e);
        }

        info!("Fake TCP connection to {} closed", self);
    }
}

impl fmt::Display for Socket {
    /// User-friendly string representation of the socket
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(Fake TCP connection from {} to {})",
            self.local_addr, self.remote_addr
        )
    }
}

/// A userspace TCP state machine
impl Stack {
    /// Create a new stack, `tun` is an array of [`Tun`](tokio_tun::Tun).
    /// When more than one [`Tun`](tokio_tun::Tun) object is passed in, same amount
    /// of reader will be spawned later. This allows user to utilize the performance
    /// benefit of Multiqueue Tun support on machines with SMP.
    pub fn new(tun: Arc<dyn Tun>, local_mac: Option<MacAddr>) -> Stack {
        let (tuples_purge_tx, _tuples_purge_rx) = broadcast::channel(16);
        let shared = Arc::new(Shared {
            state: RwLock::new(StackState::default()),
            tun: tun.clone(),
            tuples_purge: tuples_purge_tx.clone(),
        });

        let t = tokio::spawn(Stack::reader_task(
            tun,
            shared.clone(),
            tuples_purge_tx.subscribe(),
        ));

        Stack {
            shared,
            local_mac: local_mac.unwrap_or_default(),
            reader_task: AbortOnDropHandle::new(t),
        }
    }

    /// Returns the driver type of the stack.
    pub fn driver_type(&self) -> &'static str {
        self.shared.tun.driver_type()
    }

    pub fn is_closed(&self) -> bool {
        self.shared.is_closed() || self.reader_task.is_finished()
    }

    pub fn try_alloc_established_socket(
        &self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        state: State,
    ) -> Option<Socket> {
        let tuple = AddrTuple::new(local_addr, remote_addr);
        let mut stack_state = self.shared.state.write().unwrap();
        if stack_state.closed || self.reader_task.is_finished() {
            stack_state.closed = true;
            warn!(
                ?tuple,
                "fake_tcp stack is closed, refusing to allocate socket"
            );
            return None;
        }
        let pending = stack_state.handshakes.remove(&tuple);
        let handshake = pending.filter(|h| h.is_fresh(time::Instant::now()));
        let (sock, incoming) = Socket::new(
            self.shared.clone(),
            // self.shared.tun.choose(&mut rng).unwrap().clone(),
            self.shared.tun.clone(), // Simplification: just use the first tun
            local_addr,
            remote_addr,
            self.local_mac,
            None,
            handshake.and_then(|h| h.seq).unwrap_or(0),
            handshake.map(|h| h.ack),
            state,
        );
        assert!(stack_state.tuples.insert(tuple, incoming).is_none());
        Some(sock)
    }

    async fn reader_task(
        tun: Arc<dyn Tun>,
        shared: Arc<Shared>,
        mut tuples_purge: broadcast::Receiver<AddrTuple>,
    ) {
        let mut tuples: HashMap<AddrTuple, flume::Sender<Bytes>> = HashMap::new();
        let mut prune_handshakes = time::interval(HANDSHAKE_PRUNE_INTERVAL);

        loop {
            let mut buf = BytesMut::new();

            tokio::select! {
                size = tun.recv(&mut buf) => {
                    let size = match size {
                        Ok(size) => size,
                        Err(e) => {
                            let shared_tuple_count = shared.mark_closed_and_clear_tuples();
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            error!(
                                ?e,
                                driver_type = tun.driver_type(),
                                shared_tuple_count,
                                cached_tuple_count,
                                "fake_tcp tun recv failed, reader_task exiting"
                            );
                            break;
                        }
                    };
                    tracing::trace!(len = size, ?buf, "PnetTun received packet");
                    let buf = buf.split().freeze();

                    match parse_ip_packet(&buf) {
                        Some((_src_mac, _dst_mac, ip_packet, tcp_packet)) => {
                            let local_addr = SocketAddr::new(
                                ip_packet.get_destination(),
                                tcp_packet.dst_port(),
                            );
                            let remote_addr = SocketAddr::new(
                                ip_packet.get_source(),
                                tcp_packet.src_port(),
                            );

                            let tuple = AddrTuple::new(local_addr, remote_addr);
                            if let Some(c) = tuples.get(&tuple) {
                                if c.send_async(buf).await.is_err() {
                                    trace!("Cache hit, but receiver already closed, dropping packet");
                                }

                                continue;

                                // If not Ok, receiver has been closed and just fall through to the slow
                                // path below
                            } else {
                                trace!("Cache miss, checking the shared tuples table for connection");
                                let sender = {
                                    let state = shared.state.read().unwrap();
                                    state.tuples.get(&tuple).cloned()
                                };

                                if let Some(c) = sender {
                                    trace!("Storing connection information into local tuples");
                                    tuples.insert(tuple, c.clone());
                                    if let Err(e) = c.send_async(buf).await {
                                        trace!("Error sending packet to connection: {:?}", e);
                                    }
                                    continue;
                                }
                            }

                            // Handshake packets carry no payload. Spare the lock for data.
                            if tcp_packet.payload().is_empty() {
                                let mut state = shared.state.write().unwrap();
                                state.record_handshake(tuple, &tcp_packet, time::Instant::now());
                            }
                            if tcp_packet.rst() {
                                info!("Unknown RST TCP packet from {}, ignoring", remote_addr);
                                continue;
                            } else {
                                trace!("Unknown TCP packet from {}, ignoring", remote_addr);
                                continue;
                            }
                        }
                        None => {
                            trace!("Dropping packet with no IP/TCP header");
                            continue;
                        }
                    }
                },
                tuple = tuples_purge.recv() => {
                    match tuple {
                        Ok(tuple) => {
                            tuples.remove(&tuple);
                            trace!("Removed cached tuple: {:?}", tuple);
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            warn!(
                                skipped,
                                cached_tuple_count,
                                "fake_tcp tuples purge receiver lagged, cleared local cache"
                            );
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            let shared_tuple_count = shared.mark_closed_and_clear_tuples();
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            warn!(
                                shared_tuple_count,
                                cached_tuple_count,
                                "fake_tcp tuples purge channel closed, reader_task exiting"
                            );
                            break;
                        }
                    }
                },
                _ = prune_handshakes.tick() => {
                    let now = time::Instant::now();
                    shared.state.write().unwrap().handshakes.retain(|_, h| h.is_fresh(now));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{ETHERNET_HEADER_LEN, IPV4_HEADER_LEN, TCP_HEADER_LEN};
    use std::{
        io,
        net::{IpAddr, Ipv4Addr},
        sync::Mutex,
    };
    use tokio::{
        sync::Notify,
        time::{Duration, timeout},
    };

    #[test]
    fn tcp_option_iterator_preserves_all_sack_blocks() {
        for block_count in 1..=4_u32 {
            let mut options = vec![TCP_OPTION_NOP, TCP_OPTION_SACK, (2 + block_count * 8) as u8];
            for block in 0..block_count {
                options.extend_from_slice(&(100 + block * 10).to_be_bytes());
                options.extend_from_slice(&(110 + block * 10).to_be_bytes());
            }
            options.push(TCP_OPTION_END);

            let parsed = TcpOptionIter::new(&options).collect::<Vec<_>>();
            assert_eq!(parsed[0], (TCP_OPTION_NOP, &[][..]));
            assert_eq!(parsed[1].0, TCP_OPTION_SACK);
            assert_eq!(parsed[1].1.len(), block_count as usize * 8);
            let last = parsed[1].1.len() - 8;
            assert_eq!(
                u32::from_be_bytes(parsed[1].1[last..last + 4].try_into().unwrap()),
                100 + (block_count - 1) * 10
            );
            assert_eq!(
                u32::from_be_bytes(parsed[1].1[last + 4..last + 8].try_into().unwrap()),
                110 + (block_count - 1) * 10
            );
        }
    }

    #[test]
    fn tcp_option_iterator_stops_at_end_or_malformed_length() {
        assert_eq!(
            TcpOptionIter::new(&[TCP_OPTION_END, TCP_OPTION_SACK, 2]).count(),
            0
        );
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK]).count(), 0);
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK, 1]).count(), 0);
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK, 10, 0, 0]).count(), 0);
    }

    const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10_000);
    const REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 20_000);

    #[derive(Default)]
    struct MockTun {
        fail: Notify,
        sent: Mutex<Vec<Bytes>>,
    }

    impl MockTun {
        fn fail(&self) {
            self.fail.notify_one();
        }
    }

    #[async_trait::async_trait]
    impl Tun for MockTun {
        async fn recv(&self, _packet: &mut BytesMut) -> Result<usize, io::Error> {
            self.fail.notified().await;
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "test tun closed"))
        }

        fn try_send(&self, packet: &Bytes) -> Result<(), io::Error> {
            self.sent.lock().unwrap().push(packet.clone());
            Ok(())
        }

        fn driver_type(&self) -> &'static str {
            "test"
        }
    }

    /// `(flags, seq, ack, payload)` of each packet the stack sent.
    fn sent(tun: &MockTun) -> Vec<(u8, u32, u32, Vec<u8>)> {
        let sent = tun.sent.lock().unwrap();
        sent.iter()
            .map(|packet| {
                let tcp = parse_ip_packet(packet).unwrap().3;
                let (seq, ack) = (tcp.seq_number().0 as u32, tcp.ack_number().0 as u32);
                (tcp_flags(&tcp), seq, ack, tcp.payload().to_vec())
            })
            .collect()
    }

    fn inbound(flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Bytes {
        let mac = MacAddr::default();
        build_tcp_packet(mac, mac, REMOTE, LOCAL, seq, ack, flags, Some(payload))
    }

    /// Accepts a socket after the kernel handshake `(flags, seq, ack, age in seconds)`.
    fn accept(handshake: &[(u8, u32, u32, u64)]) -> (Stack, Socket, Arc<MockTun>) {
        let tun = Arc::new(MockTun::default());
        let stack = Stack::new(tun.clone(), None);
        let now = time::Instant::now();
        // Hold the lock for the whole handshake so the reader's prune cannot run between packets.
        let mut state = stack.shared.state.write().unwrap();
        for &(flags, seq, ack, age) in handshake {
            let packet = inbound(flags, seq, ack, &[]);
            let tcp = parse_ip_packet(&packet).unwrap().3;
            let seen_at = now - Duration::from_secs(age);
            state.record_handshake(AddrTuple::new(LOCAL, REMOTE), &tcp, seen_at);
        }
        drop(state);
        let socket = stack.try_alloc_established_socket(LOCAL, REMOTE, State::Established);
        (stack, socket.unwrap(), tun)
    }

    async fn recv_after(stack: &Stack, socket: &Socket, packets: Vec<Bytes>) -> BytesMut {
        let incoming =
            stack.shared.state.read().unwrap().tuples[&AddrTuple::new(LOCAL, REMOTE)].clone();
        for packet in packets {
            incoming.send(packet).unwrap();
        }
        let mut buf = BytesMut::new();
        socket.recv(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn accepted_socket_continues_kernel_handshake() {
        let [syn, ack, rst] = [TCP_FLAG_SYN, TCP_FLAG_ACK, TCP_FLAG_RST];
        let ttl = HANDSHAKE_TTL.as_secs();
        // Kernel handshake as (flags, seq, ack, age in seconds), then the
        // (seq, ack) of the first data packet sent.
        let cases: [(&[_], _); 7] = [
            (&[(syn, 10, 0, 0), (ack, 11, 90, 0)], (90, 11)),
            (&[(ack, 11, 90, 0)], (0, 0)), // ACK without a SYN
            // Only the first ACK right after the SYN completes the handshake.
            (
                &[
                    (syn, 10, 0, 0),
                    (ack, 12, 80, 0),
                    (ack, 11, 90, 0),
                    (ack, 11, 70, 0),
                ],
                (90, 11),
            ),
            // A retransmitted SYN keeps the final ACK and refreshes the TTL.
            (
                &[(syn, 10, 0, ttl), (ack, 11, 90, ttl), (syn, 10, 0, 1)],
                (90, 11),
            ),
            // A SYN replaces an expired handshake.
            (
                &[(syn, 10, 0, ttl), (ack, 11, 90, ttl), (syn, 10, 0, 0)],
                (0, 11),
            ),
            (&[(syn, 10, 0, ttl), (ack, 11, 90, 0)], (0, 0)), // expired SYN
            (&[(syn, 10, 0, 0), (rst, 11, 0, 0)], (0, 0)),    // reset
        ];
        for (handshake, expected) in cases {
            let (_stack, socket, tun) = accept(handshake);
            socket.try_send(b"x").unwrap();
            let (_, seq, ack, _) = sent(&tun).remove(0);
            assert_eq!((seq, ack), expected, "{handshake:?}");
        }
    }

    #[tokio::test]
    async fn recv_learns_kernel_ack_once_and_skips_zero_filler() {
        // No captured handshake. ISN u32::MAX makes the learned ACK wrap to 0.
        for isn in [10, u32::MAX] {
            let (stack, socket, tun) = accept(&[]);
            let next = isn.wrapping_add(1);
            let packets = vec![
                inbound(TCP_FLAG_SYN | TCP_FLAG_ACK, isn, 90, &[]), // retransmitted SYN-ACK
                inbound(TCP_FLAG_ACK, next, 90, &[]),               // peer kernel ACK
                inbound(TCP_FLAG_ACK, isn, 90, &[]),                // keepalive
                inbound(TCP_FLAG_ACK, 40, 0, &[0; 4]),              // zero filler
                inbound(TCP_FLAG_ACK, next, 0, b"data"),
            ];
            assert_eq!(recv_after(&stack, &socket, packets).await, &b"data"[..]);
            socket.try_send(b"reply").unwrap();
            let reply = (TCP_FLAG_ACK, 90, next, b"reply".to_vec());
            assert_eq!(sent(&tun), [reply], "isn {isn}");
        }
    }

    #[tokio::test]
    async fn syn_sent_adopts_listener_and_simultaneous_open_handshakes() {
        let [syn, ack, rst] = [TCP_FLAG_SYN, TCP_FLAG_ACK, TCP_FLAG_RST];
        // Packets from the peer as (flags, seq, ack, payload), then the data
        // recv returns and the (seq, ack) of our first data packet.
        type Packet = (u8, u32, u32, &'static [u8]);
        let cases: [(&[Packet], &[u8], _); 6] = [
            (&[(syn | ack, 10, 90, b"")], b"", (90, 11)), // a listener answers
            (
                &[(syn, 10, 0, b""), (syn | ack, 10, 90, b"")],
                b"",
                (90, 11),
            ), // SYNs cross
            // Our SYN was lost, so the peer's ACK or first data completes it.
            (&[(syn, 10, 0, b""), (ack, 11, 90, b"")], b"", (90, 11)),
            (
                &[(syn, 10, 0, b""), (ack, 11, 90, b"data")],
                b"data",
                (90, 11),
            ),
            (&[(syn, u32::MAX, 0, b""), (ack, 0, 90, b"")], b"", (90, 0)),
            // Only the ACK right after the peer's SYN counts; resets are stale.
            (
                &[
                    (ack, 7, 40, b""),
                    (rst, 7, 0, b""),
                    (syn, 10, 0, b""),
                    (ack, 12, 40, b""),
                    (ack, 11, 90, b""),
                ],
                b"",
                (90, 11),
            ),
        ];
        for (handshake, data, expected) in cases {
            let tun = Arc::new(MockTun::default());
            let stack = Stack::new(tun.clone(), None);
            let socket = stack.try_alloc_established_socket(LOCAL, REMOTE, State::SynSent);
            let socket = socket.unwrap();
            let packets = handshake
                .iter()
                .map(|&(flags, seq, ack, payload)| inbound(flags, seq, ack, payload))
                .collect();
            assert_eq!(
                recv_after(&stack, &socket, packets).await,
                data,
                "{handshake:?}"
            );
            socket.try_send(b"x").unwrap();
            let (_, seq, ack, _) = sent(&tun).remove(0);
            assert_eq!((seq, ack), expected, "{handshake:?}");
        }
    }

    #[tokio::test]
    async fn sack_gap_is_zero_filled() {
        // Peer ACK and SACK block, then the zero filler (seq, len) we send.
        for (ack, left, right, filler) in [
            (5000_u32, 5120_u32, 5300_u32, Some((5000, 120))),
            (u32::MAX - 15, 16, 32, Some((u32::MAX - 15, 32))),
            (5000, 4900, 5100, None),
            (5000, 5000, 5100, None),
            (5000, 5000 + (1 << 31), 5100 + (1 << 31), None),
        ] {
            let (stack, socket, tun) = accept(&[(TCP_FLAG_SYN, 10, 0, 0)]);
            let block = [left.to_be_bytes(), right.to_be_bytes()].concat();
            let payload = [
                &[TCP_OPTION_SACK, 10][..],
                &block,
                &[TCP_OPTION_NOP; 2],
                b"data",
            ]
            .concat();
            let mut packet = inbound(TCP_FLAG_ACK, 11, ack, &payload).to_vec();
            // Move the 12 option bytes from the payload into the TCP header.
            let tcp = &mut packet[ETHERNET_HEADER_LEN + IPV4_HEADER_LEN..];
            TcpPacket::new_unchecked(tcp).set_header_len(TCP_HEADER_LEN as u8 + 12);
            let buf = recv_after(&stack, &socket, vec![packet.into()]).await;
            assert_eq!(buf, &b"data"[..]);
            let filler = filler.map(|(seq, len)| (TCP_FLAG_ACK, seq, 11, vec![0; len]));
            assert_eq!(sent(&tun), Vec::from_iter(filler));
        }
    }

    #[tokio::test]
    async fn reader_task_closes_sockets_on_tun_recv_error() {
        let tun = Arc::new(MockTun::default());
        let mut stack = Stack::new(tun.clone(), None);
        let socket = stack
            .try_alloc_established_socket(LOCAL, REMOTE, State::Established)
            .expect("socket allocation should succeed before tun failure");

        tun.fail();

        let join_result = timeout(Duration::from_secs(1), &mut stack.reader_task)
            .await
            .expect("reader task should exit after tun recv error");
        assert!(join_result.is_ok());
        assert!(stack.is_closed());

        let mut buf = BytesMut::new();
        let recv_result = timeout(Duration::from_secs(1), socket.recv(&mut buf))
            .await
            .expect("socket recv should not hang after reader task exits");
        assert_eq!(recv_result, None);

        let new_socket = stack.try_alloc_established_socket(
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10_001),
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 20_001),
            State::Established,
        );
        assert!(new_socket.is_none());

        drop(socket);
    }
}
