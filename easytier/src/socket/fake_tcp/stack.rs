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
use std::collections::{HashMap, hash_map::Entry};
use std::fmt;
#[cfg(test)]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, AtomicU32, Ordering},
};
use tokio::sync::broadcast;
use tokio::time;
use tokio_util::task::AbortOnDropHandle;
use tracing::{error, info, trace, warn};

const TIMEOUT: time::Duration = time::Duration::from_secs(1);
const MPMC_BUFFER_LEN: usize = 512;
/// Stays well inside the window that stateful middleboxes track.
const MAX_UNACKED_LEN: u32 = 64 * 1024;
const TCP_OPTION_END: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;
const TCP_OPTION_SACK: u8 = 5;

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
    closed: bool,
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
    ack: AtomicU32,
    seq_initialized: AtomicBool,
    ack_initialized: AtomicBool,
    last_ack: AtomicU32,
    sends_acks: bool,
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
    fn new(
        shared: Arc<Shared>,
        tun: Arc<dyn Tun>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        local_mac: MacAddr,
        remote_mac: Option<MacAddr>,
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
                seq: AtomicU32::new(0),
                ack: AtomicU32::new(0),
                seq_initialized: AtomicBool::new(false),
                ack_initialized: AtomicBool::new(false),
                last_ack: AtomicU32::new(0),
                sends_acks: false,
                state: AtomicCell::new(state),
            },
            incoming_tx,
        )
    }

    fn build_tcp_packet(&self, flags: u8, payload: Option<&[u8]>) -> Bytes {
        let ack = self.ack.load(Ordering::Relaxed);
        self.last_ack.store(ack, Ordering::Relaxed);

        build_tcp_packet(
            self.local_mac,
            self.remote_mac.load().unwrap_or_default(),
            self.local_addr,
            self.remote_addr,
            self.seq.load(Ordering::Relaxed),
            ack,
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

    /// Acknowledges received data from this stack.
    ///
    /// Normally the kernel does that, because it receives the same segments.
    /// This has to be called when they are hidden from it.
    #[cfg(any(windows, test))]
    pub fn take_over_acks(&mut self) {
        self.sends_acks = true;

        // Until it gets an ACK from us, the accepting side does not know the
        // sequence number its kernel started with.
        if self.ack_initialized.load(Ordering::Relaxed) {
            self.send_ack();
        }
    }

    fn send_ack(&self) {
        let ack = self.build_tcp_packet(TCP_FLAG_ACK, None);
        if let Err(error) = self.tun.try_send(&ack) {
            trace!(?error, "failed to send ACK");
        }
    }

    fn update_ack(&self, new_ack: u32) {
        if !self.sends_acks {
            self.ack.store(new_ack, Ordering::Relaxed);
            self.ack_initialized.store(true, Ordering::Relaxed);
            return;
        }

        // Segments can arrive out of order, and the peer's kernel still sends
        // its own ones from the start of the connection. Both positions
        // can wrap to zero, even during the handshake.
        let ack = self.ack.load(Ordering::Relaxed);
        if self.ack_initialized.load(Ordering::Relaxed) && new_ack.wrapping_sub(ack) as i32 <= 0 {
            return;
        }
        self.ack.store(new_ack, Ordering::Relaxed);
        self.ack_initialized.store(true, Ordering::Relaxed);

        if new_ack.wrapping_sub(self.last_ack.load(Ordering::Relaxed)) >= MAX_UNACKED_LEN {
            self.send_ack();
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

                    // An accepted connection does not know the sequence number
                    // its kernel started with. The first segment tells, since
                    // it acknowledges the SYN-ACK. Stateful middleboxes drop
                    // segments that are too far off.
                    if tcp_packet.ack()
                        && (!self.seq_initialized.load(Ordering::Relaxed)
                            || tcp_packet.payload().is_empty())
                    {
                        self.seq
                            .store(tcp_packet.ack_number().0 as u32, Ordering::Relaxed);
                        self.seq_initialized.store(true, Ordering::Relaxed);
                    }

                    let payload = tcp_packet.payload();

                    // The peer answers a SACK from our kernel with zeros to
                    // close the gap. Tunnel frames start with their non-zero
                    // length, so zeros are never data, and passing them on
                    // would break the framing and the connection.
                    if !payload.is_empty() && payload.iter().all(|byte| *byte == 0) {
                        continue;
                    }

                    let new_ack =
                        (tcp_packet.seq_number().0 as u32).wrapping_add(payload.len() as u32);
                    self.update_ack(new_ack);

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
                                if len == 0 || sack_end <= left {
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
                                    self.ack.load(Ordering::Relaxed),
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

                    if payload.is_empty() {
                        continue;
                    }

                    buf.extend_from_slice(payload);

                    return Some(payload.len());
                }
                State::SynSent => {
                    let Ok(Ok(buf)) = time::timeout(TIMEOUT, self.incoming.recv_async()).await
                    else {
                        info!("Waiting for client SYN + ACK timed out");
                        return None;
                    };
                    let Some((src_mac, _dst_mac, _v4_packet, tcp_packet)) = parse_ip_packet(&buf)
                    else {
                        trace!("Dropping malformed fake tcp packet during handshake");
                        continue;
                    };

                    if tcp_packet.rst() {
                        tracing::trace!("Connection {} reset by peer", self);
                        return None;
                    }

                    if tcp_packet.syn() && tcp_packet.ack() {
                        // found our SYN + ACK
                        self.seq
                            .store(tcp_packet.ack_number().0 as u32, Ordering::Relaxed);
                        self.ack.store(
                            (tcp_packet.seq_number().0 as u32).wrapping_add(1),
                            Ordering::Relaxed,
                        );
                        self.seq_initialized.store(true, Ordering::Relaxed);
                        self.ack_initialized.store(true, Ordering::Relaxed);
                        self.remote_mac.store(Some(src_mac));
                        self.state.store(State::Established);
                        return Some(0);
                    }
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
        // The peer can come back from the same port while its last socket is still held.
        // Keep that socket: dropping it later would remove the entry of a replacement.
        let Entry::Vacant(entry) = stack_state.tuples.entry(tuple) else {
            warn!(
                ?local_addr,
                ?remote_addr,
                "fake_tcp connection is still open, refusing a second one"
            );
            return None;
        };
        let (sock, incoming) = Socket::new(
            self.shared.clone(),
            // self.shared.tun.choose(&mut rng).unwrap().clone(),
            self.shared.tun.clone(), // Simplification: just use the first tun
            local_addr,
            remote_addr,
            self.local_mac,
            None,
            state,
        );
        entry.insert(incoming);
        Some(sock)
    }

    async fn reader_task(
        tun: Arc<dyn Tun>,
        shared: Arc<Shared>,
        mut tuples_purge: broadcast::Receiver<AddrTuple>,
    ) {
        let mut tuples: HashMap<AddrTuple, flume::Sender<Bytes>> = HashMap::new();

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
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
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

    #[derive(Default)]
    struct FailingTun {
        fail: Notify,
    }

    impl FailingTun {
        fn fail(&self) {
            self.fail.notify_one();
        }
    }

    #[async_trait::async_trait]
    impl Tun for FailingTun {
        async fn recv(&self, _packet: &mut BytesMut) -> Result<usize, io::Error> {
            self.fail.notified().await;
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "test tun closed"))
        }

        fn try_send(&self, _packet: &Bytes) -> Result<(), io::Error> {
            Ok(())
        }

        fn driver_type(&self) -> &'static str {
            "test"
        }
    }

    #[derive(Default)]
    struct RecordingTun {
        sent: std::sync::Mutex<Vec<Bytes>>,
    }

    impl RecordingTun {
        /// Returns `(seq, ack, payload length)` of the segments sent so far.
        fn take_sent(&self) -> Vec<(u32, u32, usize)> {
            std::mem::take(&mut *self.sent.lock().unwrap())
                .iter()
                .map(|packet| {
                    let (_, _, _, tcp) = parse_ip_packet(packet).unwrap();
                    (
                        tcp.seq_number().0 as u32,
                        tcp.ack_number().0 as u32,
                        tcp.payload().len(),
                    )
                })
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl Tun for RecordingTun {
        async fn recv(&self, _packet: &mut BytesMut) -> Result<usize, io::Error> {
            std::future::pending().await
        }

        fn try_send(&self, packet: &Bytes) -> Result<(), io::Error> {
            self.sent.lock().unwrap().push(packet.clone());
            Ok(())
        }

        fn driver_type(&self) -> &'static str {
            "test"
        }
    }

    /// An accepted connection and the queue of segments from its peer.
    struct Accepted {
        tun: Arc<RecordingTun>,
        _stack: Stack,
        socket: Socket,
        incoming: flume::Sender<Bytes>,
    }

    impl Accepted {
        fn new() -> Self {
            Self::with_state(State::Established)
        }

        fn with_state(state: State) -> Self {
            let (local_addr, remote_addr) = Self::addrs();
            let tun = Arc::new(RecordingTun::default());
            let stack = Stack::new(tun.clone(), None);
            let socket = stack
                .try_alloc_established_socket(local_addr, remote_addr, state)
                .unwrap();
            let incoming = socket.shared.state.read().unwrap().tuples
                [&AddrTuple::new(local_addr, remote_addr)]
                .clone();
            Self {
                tun,
                _stack: stack,
                socket,
                incoming,
            }
        }

        fn addrs() -> (SocketAddr, SocketAddr) {
            (
                "192.0.2.1:10000".parse().unwrap(),
                "192.0.2.2:20000".parse().unwrap(),
            )
        }

        fn push(&self, seq: u32, ack: u32, payload: &[u8]) {
            self.push_with_flags(seq, ack, TCP_FLAG_ACK, payload);
        }

        fn push_with_flags(&self, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
            let (local_addr, remote_addr) = Self::addrs();
            let segment = build_tcp_packet(
                MacAddr::default(),
                MacAddr::default(),
                remote_addr,
                local_addr,
                seq,
                ack,
                flags,
                Some(payload),
            );
            self.incoming.send(segment).unwrap();
        }

        async fn recv(&self) -> BytesMut {
            let mut buf = BytesMut::new();
            self.socket.recv(&mut buf).await.unwrap();
            buf
        }
    }

    #[tokio::test]
    async fn sack_gap_filler_is_not_delivered() {
        let accepted = Accepted::new();
        accepted.push(1, 1, &[0; 1400]);
        accepted.push(1, 1, b"data");

        assert_eq!(&accepted.recv().await[..], b"data");
    }

    #[tokio::test]
    async fn accepted_connection_adopts_the_acknowledged_sequence_number() {
        let accepted = Accepted::new();
        accepted.push(5_000, 9_000, b"hello");
        accepted.recv().await;

        accepted.socket.try_send(b"reply").unwrap();
        accepted.socket.try_send(b"more").unwrap();
        assert_eq!(
            accepted.tun.take_sent(),
            [(9_000, 5_005, 5), (9_005, 5_005, 4)]
        );
    }

    #[tokio::test]
    async fn late_data_after_wrap_preserves_both_positions() {
        let mut accepted = Accepted::new();
        accepted.socket.take_over_acks();
        let start = 0xffff_fc00;
        let payload = [1; 1024];
        accepted.push(start, start, &payload);
        accepted.recv().await;
        accepted.socket.try_send(&payload).unwrap();
        assert_eq!(accepted.tun.take_sent(), [(start, 0, 1024)]);

        accepted.push(start, start, b"late");
        accepted.recv().await;
        accepted.socket.try_send(b"next").unwrap();
        assert_eq!(accepted.tun.take_sent(), [(0, 0, 4)]);

        // A pure ACK still synchronizes the send position.
        accepted.push(0, 2, &[]);
        accepted.push(0, 0, b"more");
        accepted.recv().await;
        accepted.socket.try_send(b"reply").unwrap();
        assert_eq!(accepted.tun.take_sent(), [(2, 4, 5)]);
    }

    #[tokio::test]
    async fn syn_ack_can_initialize_both_positions_to_zero() {
        let mut active = Accepted::with_state(State::SynSent);
        active.push_with_flags(u32::MAX, 0, TCP_FLAG_SYN | TCP_FLAG_ACK, &[]);
        active.recv().await;
        active.socket.take_over_acks();
        assert_eq!(active.tun.take_sent(), [(0, 0, 0)]);

        active.push(0xffff_fc00, 0xffff_fc00, b"late");
        active.recv().await;
        active.socket.try_send(b"next").unwrap();
        assert_eq!(active.tun.take_sent(), [(0, 0, 4)]);
    }

    #[tokio::test]
    async fn stack_acknowledges_data_the_kernel_does_not_see() {
        let mut accepted = Accepted::new();
        accepted.socket.take_over_acks();
        assert_eq!(accepted.tun.take_sent(), []);

        // The first segment tells where the peer started.
        accepted.push(3_000_000_000, 9_000, b"hello");
        accepted.recv().await;
        assert_eq!(accepted.tun.take_sent(), [(9_000, 3_000_000_005, 0)]);

        let payload = [1; 1024];
        let mut seq = 3_000_000_005;
        for _ in 0..MAX_UNACKED_LEN / 1024 {
            assert_eq!(accepted.tun.take_sent(), []);
            accepted.push(seq, 9_000, &payload);
            accepted.recv().await;
            seq += 1024;
        }
        assert_eq!(accepted.tun.take_sent(), [(9_000, seq, 0)]);

        // A late segment does not move the acknowledgment back.
        accepted.push(seq - 4096, 9_000, &payload);
        accepted.recv().await;
        accepted.socket.try_send(b"reply").unwrap();
        assert_eq!(accepted.tun.take_sent(), [(9_000, seq, 5)]);
    }

    #[tokio::test]
    async fn reader_task_closes_sockets_on_tun_recv_error() {
        let tun = Arc::new(FailingTun::default());
        let mut stack = Stack::new(tun.clone(), None);
        let socket = stack
            .try_alloc_established_socket(
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10_000),
                SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 20_000),
                State::Established,
            )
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

    #[tokio::test]
    async fn second_socket_for_a_live_tuple_is_refused() {
        let stack = Stack::new(Arc::new(FailingTun::default()), None);
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10_000);
        let remote = |port| SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), port);
        let alloc =
            |port| stack.try_alloc_established_socket(local, remote(port), State::Established);

        let first = alloc(20_000).expect("the tuple is free");
        assert!(alloc(20_000).is_none());

        // The refusal neither closes the stack nor touches the first socket's entry.
        assert!(!stack.is_closed());
        assert_eq!(stack.shared.state.read().unwrap().tuples.len(), 1);
        let other = alloc(20_001).expect("another port is a different tuple");

        drop(first);
        let again = alloc(20_000).expect("the tuple is free again");
        assert_eq!(stack.shared.state.read().unwrap().tuples.len(), 2);
        drop((other, again));
    }
}
