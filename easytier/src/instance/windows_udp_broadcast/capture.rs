use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddrV4, UdpSocket as StdUdpSocket},
    os::windows::io::{AsRawSocket, FromRawSocket, IntoRawSocket},
    sync::Arc,
    time::Instant,
};

use arc_swap::ArcSwap;
use easytier_core::gateway::udp_broadcast::BroadcastRelayConfig;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::task::AbortOnDropHandle;
use windows::Win32::Networking::WinSock::{
    RCVALL_IPLEVEL, SIO_RCVALL, SOCKET, SOCKET_ERROR, WSAGetLastError, WSAIoctl,
};

use super::LoopbackCopyFilter;

const MAX_PACKET_LEN: usize = 65_535;
const CHANNEL_CAPACITY: usize = 1024;
/// The socket sees all UDP traffic of its interface, including EasyTier's own
/// tunnels, so a broadcast must not be lost to a burst of unrelated packets.
const RECV_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Opens a raw UDP socket that also receives what this host sends.
///
/// `SIO_RCVALL` needs a concrete interface address; it rejects `0.0.0.0`.
/// `RCVALL_IPLEVEL` does not put the adapter into promiscuous mode.
fn open_rcvall_socket(address: Ipv4Addr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::UDP))?;
    socket.set_recv_buffer_size(RECV_BUFFER_SIZE)?;
    socket.bind(&SockAddr::from(SocketAddrV4::new(address, 0)))?;

    let option = RCVALL_IPLEVEL.0;
    let mut returned = 0;
    let result = unsafe {
        WSAIoctl(
            SOCKET(socket.as_raw_socket() as usize),
            SIO_RCVALL,
            Some((&raw const option).cast()),
            size_of_val(&option) as u32,
            None,
            0,
            &mut returned,
            None,
            None,
        )
    };
    if result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError().0 }));
    }

    socket.set_nonblocking(true)?;
    // The raw socket handle came from socket2 and is transferred exactly once.
    UdpSocket::from_std(unsafe { StdUdpSocket::from_raw_socket(socket.into_raw_socket()) })
}

async fn read_broadcasts(
    socket: UdpSocket,
    address: Ipv4Addr,
    config: Arc<ArcSwap<BroadcastRelayConfig>>,
    packets: mpsc::Sender<Vec<u8>>,
) {
    let mut loopback_copies = LoopbackCopyFilter::default();
    let mut buf = vec![0; MAX_PACKET_LEN];

    loop {
        let packet = match socket.recv(&mut buf).await {
            Ok(len) => &buf[..len],
            Err(err) => {
                tracing::warn!(?err, %address, "Windows UDP broadcast capture receive failed");
                return;
            }
        };

        // Another interface's socket sees this broadcast too. Only the one
        // bound to the source address relays it.
        if !config.load().is_broadcast_from(address, packet)
            || loopback_copies.is_copy(packet, Instant::now())
        {
            continue;
        }

        if packets.send(packet.to_vec()).await.is_err() {
            return;
        }
    }
}

/// Captures locally sent broadcasts with one socket per physical address.
pub(super) struct BroadcastCapture {
    config: Arc<ArcSwap<BroadcastRelayConfig>>,
    readers: HashMap<Ipv4Addr, AbortOnDropHandle<()>>,
    packets_tx: mpsc::Sender<Vec<u8>>,
    packets_rx: mpsc::Receiver<Vec<u8>>,
}

impl BroadcastCapture {
    pub(super) const BACKEND_NAME: &'static str = "sio_rcvall";

    pub(super) fn open(config: BroadcastRelayConfig) -> io::Result<Self> {
        let (packets_tx, packets_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let mut capture = Self {
            config: Arc::new(ArcSwap::from_pointee(config)),
            readers: HashMap::new(),
            packets_tx,
            packets_rx,
        };

        match capture.open_missing_readers() {
            Err(err) if capture.readers.is_empty() => Err(err),
            _ => Ok(capture),
        }
    }

    pub(super) fn config(&self) -> Arc<BroadcastRelayConfig> {
        self.config.load_full()
    }

    /// Follows interface changes and replaces readers that have failed.
    pub(super) fn update(&mut self, config: BroadcastRelayConfig) {
        self.config.store(Arc::new(config));

        let config = self.config();
        self.readers.retain(|address, reader| {
            !reader.is_finished()
                && config
                    .physical_interfaces()
                    .iter()
                    .any(|interface| interface.address() == *address)
        });

        if let Err(err) = self.open_missing_readers() {
            tracing::debug!(
                ?err,
                "some interfaces have no Windows UDP broadcast capture"
            );
        }
    }

    /// Returns the last error, except for adapters that are merely offline.
    fn open_missing_readers(&mut self) -> io::Result<()> {
        let mut result = Ok(());

        for interface in self.config().physical_interfaces() {
            let address = interface.address();
            if self.readers.contains_key(&address) {
                continue;
            }

            match open_rcvall_socket(address) {
                Ok(socket) => {
                    tracing::debug!(%address, "opened Windows UDP broadcast capture");
                    let reader = tokio::spawn(read_broadcasts(
                        socket,
                        address,
                        self.config.clone(),
                        self.packets_tx.clone(),
                    ));
                    self.readers.insert(address, AbortOnDropHandle::new(reader));
                }
                // Windows lists the address of a disconnected adapter but does
                // not let sockets bind to it. A later update() picks it up.
                Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable => {
                    tracing::trace!(%address, "interface is offline");
                }
                Err(err) => {
                    tracing::debug!(?err, %address, "failed to open Windows UDP broadcast capture");
                    result = Err(err);
                }
            }
        }

        result
    }

    /// Cancel-safe.
    pub(super) async fn recv(&mut self) -> Vec<u8> {
        self.packets_rx
            .recv()
            .await
            .expect("capture owns a packet sender")
    }
}
