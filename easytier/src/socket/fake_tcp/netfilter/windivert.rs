use std::io;
use std::net::{SocketAddr, SocketAddrV4};

const SNIFF_PRIORITY: i16 = 0;
const PURE_ACK_DROP_PRIORITY: i16 = -1;

fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map_or(SocketAddr::V6(v6), |v4| {
            SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))
        }),
        v4 => v4,
    }
}

fn build_filter(src_addr: Option<SocketAddr>, dst_addr: SocketAddr) -> io::Result<String> {
    let (src_addr, dst_addr) = (src_addr.map(canonicalize_addr), canonicalize_addr(dst_addr));
    if src_addr.is_some_and(|src| src.is_ipv4() != dst_addr.is_ipv4()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "src/dst addr family mismatch",
        ));
    }

    let mut filters = vec!["tcp".to_owned()];
    for (dir, addr) in [("Dst", Some(dst_addr)), ("Src", src_addr)] {
        if let Some(addr) = addr {
            let ip = if addr.is_ipv4() { "ip" } else { "ipv6" };
            filters.push(format!("{ip}.{dir}Addr == {}", addr.ip()));
            filters.push(format!("tcp.{dir}Port == {}", addr.port()));
        }
    }
    Ok(filters.join(" and "))
}

fn build_pure_ack_drop_filter(
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
) -> io::Result<String> {
    let (remote, local) = (
        canonicalize_addr(remote_addr),
        canonicalize_addr(local_addr),
    );
    let scope_id = match (remote, local) {
        (SocketAddr::V6(r), SocketAddr::V6(l)) => match (r.scope_id(), l.scope_id()) {
            (0, 0) => None,
            (id, 0) | (0, id) => Some(id),
            (r, l) if r == l => Some(r),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "src/dst ipv6 scope_id mismatch",
                ));
            }
        },
        _ => None,
    };
    let tuple = build_filter(Some(remote), local)?;
    let dir = scope_id.map_or_else(
        || "(inbound or loopback)".to_owned(),
        |if_idx| format!("((inbound and ifIdx == {if_idx}) or loopback)"),
    );
    Ok(format!(
        "{dir} and {tuple} and tcp.Ack and not tcp.Syn and not tcp.Fin and not tcp.Rst and tcp.PayloadLength == 0"
    ))
}

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "x86")))]
mod driver {
    use std::{cell::UnsafeCell, io, net::SocketAddr, sync::Arc, time::Duration};

    use bytes::{Bytes, BytesMut};
    use tokio::sync::Mutex;
    use windivert::error::{WinDivertError, WinDivertOpenError};
    use windivert::packet::WinDivertPacket;
    use windivert::prelude::{WinDivertFlags, WinDivertShutdownMode};
    use windivert::{CloseAction, WinDivert, layer};

    use super::{PURE_ACK_DROP_PRIORITY, SNIFF_PRIORITY, build_filter, build_pure_ack_drop_filter};
    use crate::socket::fake_tcp::stack;

    pub struct WinDivertHandle(pub(super) WinDivert<layer::NetworkLayer>);

    impl WinDivertHandle {
        pub(super) fn open(filter: &str, priority: i16, flags: WinDivertFlags) -> io::Result<Self> {
            WinDivert::network(filter, priority, flags)
                .map(Self)
                .map_err(|err| match err {
                    WinDivertError::Open(WinDivertOpenError::AccessDenied) => {
                        io::Error::new(io::ErrorKind::PermissionDenied, err)
                    }
                    WinDivertError::Open(WinDivertOpenError::InvalidParameter) => {
                        io::Error::new(io::ErrorKind::InvalidInput, err)
                    }
                    WinDivertError::Open(WinDivertOpenError::MissingSYS) => {
                        io::Error::new(io::ErrorKind::NotFound, err)
                    }
                    other => io::Error::other(other),
                })
        }
    }

    impl Drop for WinDivertHandle {
        fn drop(&mut self) {
            if let Err(e) = self.0.close(CloseAction::Nothing) {
                tracing::error!(?e, "WinDivert handle close failed");
            }
        }
    }

    pub type PureAckDropGuard = WinDivertHandle;

    /// Drops inbound pure ACKs at `PURE_ACK_DROP_PRIORITY` (< `SNIFF_PRIORITY`) so
    /// `WinDivertTun` still sniffs them, and sets zero linger so close sends RST.
    pub async fn drop_kernel_pure_acks(
        stream: &tokio::net::TcpStream,
    ) -> io::Result<PureAckDropGuard> {
        let filter = build_pure_ack_drop_filter(stream.peer_addr()?, stream.local_addr()?)?;
        tracing::debug!(%filter, "installing WinDivert pure ACK drop filter");
        let guard = tokio::task::spawn_blocking(move || {
            let flags = WinDivertFlags::default().set_drop().set_recv_only();
            WinDivertHandle::open(&filter, PURE_ACK_DROP_PRIORITY, flags)
        })
        .await
        .map_err(|e| io::Error::other(format!("WinDivert pure ACK drop task failed: {e}")))??;
        socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO))?;
        Ok(guard)
    }

    pub(super) struct WinDivertReader(pub(super) UnsafeCell<WinDivertHandle>);

    unsafe impl Send for WinDivertReader {}
    unsafe impl Sync for WinDivertReader {}

    impl WinDivertReader {
        pub(super) fn recv<'a>(
            &self,
            buffer: Option<&'a mut [u8]>,
        ) -> Result<WinDivertPacket<'a, layer::NetworkLayer>, WinDivertError> {
            unsafe { &*self.0.get() }.0.recv(buffer)
        }

        pub(super) fn shutdown(&self) -> io::Result<()> {
            unsafe { &mut *self.0.get() }
                .0
                .shutdown(WinDivertShutdownMode::Recv)
                .map_err(io::Error::other)
        }
    }

    pub struct WinDivertTun {
        recv_queue: Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        sender: std::sync::Mutex<WinDivertHandle>,
        reader: Arc<WinDivertReader>,
    }

    impl Drop for WinDivertTun {
        fn drop(&mut self) {
            if let Err(e) = self.reader.shutdown() {
                tracing::error!(?e, "WinDivertReader shutdown failed");
            }
        }
    }

    impl WinDivertTun {
        pub fn new(src_addr: Option<SocketAddr>, dst_addr: SocketAddr) -> io::Result<Self> {
            let (tx, rx) = tokio::sync::mpsc::channel(1024);
            let filter = build_filter(src_addr, dst_addr)?;
            tracing::debug!(%filter, "WinDivertTun created with filter");

            let flags = WinDivertFlags::default().set_sniff();
            let reader = Arc::new(WinDivertReader(UnsafeCell::new(WinDivertHandle::open(
                &filter,
                SNIFF_PRIORITY,
                flags,
            )?)));
            let reader_clone = reader.clone();

            std::thread::spawn(move || {
                let mut buffer = vec![0u8; 65536];
                while let Ok(packet) = reader_clone
                    .recv(Some(&mut buffer))
                    .inspect_err(|error| tracing::error!(?error, "WinDivert recv failed"))
                {
                    let data = &packet.data;
                    let mut eth_data = vec![0u8; 14 + data.len()];
                    let ethertype = if data.first().is_some_and(|b| b >> 4 == 4) {
                        [0x08, 0x00]
                    } else {
                        [0x86, 0xDD]
                    };
                    eth_data[12..14].copy_from_slice(&ethertype);
                    eth_data[14..].copy_from_slice(data);
                    if tx.blocking_send(eth_data).is_err() {
                        break;
                    }
                }
            });

            let sender = WinDivertHandle::open("false", 0, WinDivertFlags::default())?;
            Ok(Self {
                recv_queue: Mutex::new(rx),
                sender: std::sync::Mutex::new(sender),
                reader,
            })
        }
    }

    #[async_trait::async_trait]
    impl stack::Tun for WinDivertTun {
        async fn recv(&self, packet: &mut BytesMut) -> Result<usize, io::Error> {
            let Some(data) = self.recv_queue.lock().await.recv().await else {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "Channel closed"));
            };
            packet.extend_from_slice(&data);
            Ok(data.len())
        }

        fn try_send(&self, packet: &Bytes) -> Result<(), io::Error> {
            if packet.len() < 14 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Packet too short",
                ));
            }
            let sender = self
                .sender
                .try_lock()
                .map_err(|_| io::Error::other("WinDivert sender lock failed"))?;
            let mut pkt =
                unsafe { WinDivertPacket::<layer::NetworkLayer>::new(packet[14..].to_vec()) };
            pkt.address.set_outbound(true);
            sender
                .0
                .send(&pkt)
                .map_err(|e| io::Error::other(format!("WinDivert send failed: {e}")))?;
            Ok(())
        }

        fn driver_type(&self) -> &'static str {
            "windivert"
        }
    }
}

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "x86")))]
pub use driver::{PureAckDropGuard, WinDivertTun, drop_kernel_pure_acks};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV6;

    const PURE_ACK_SUFFIX: &str =
        "tcp.Ack and not tcp.Syn and not tcp.Fin and not tcp.Rst and tcp.PayloadLength == 0";

    fn scoped_v6(ip: &str, port: u16, scope_id: u32) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(ip.parse().unwrap(), port, 0, scope_id))
    }

    #[test]
    fn pure_ack_drop_filter_formats_supported_addresses() {
        let cases = [
            (
                "198.51.100.10:44321".parse().unwrap(),
                "192.0.2.20:11010".parse().unwrap(),
                "(inbound or loopback) and tcp and ip.DstAddr == 192.0.2.20 and tcp.DstPort == 11010 and ip.SrcAddr == 198.51.100.10 and tcp.SrcPort == 44321",
            ),
            (
                "[2001:db8::1]:44321".parse().unwrap(),
                "[2001:db8::2]:11010".parse().unwrap(),
                "(inbound or loopback) and tcp and ipv6.DstAddr == 2001:db8::2 and tcp.DstPort == 11010 and ipv6.SrcAddr == 2001:db8::1 and tcp.SrcPort == 44321",
            ),
            (
                "[::ffff:192.0.2.1]:44321".parse().unwrap(),
                "[::ffff:192.0.2.2]:11010".parse().unwrap(),
                "(inbound or loopback) and tcp and ip.DstAddr == 192.0.2.2 and tcp.DstPort == 11010 and ip.SrcAddr == 192.0.2.1 and tcp.SrcPort == 44321",
            ),
            (
                scoped_v6("fe80::1", 44321, 12),
                scoped_v6("fe80::2", 11010, 12),
                "((inbound and ifIdx == 12) or loopback) and tcp and ipv6.DstAddr == fe80::2 and tcp.DstPort == 11010 and ipv6.SrcAddr == fe80::1 and tcp.SrcPort == 44321",
            ),
        ];
        for (remote, local, expected_prefix) in cases {
            assert_eq!(
                build_pure_ack_drop_filter(remote, local).unwrap(),
                format!("{expected_prefix} and {PURE_ACK_SUFFIX}")
            );
        }
        assert_eq!(
            build_filter(None, "[::ffff:192.0.2.2]:11010".parse().unwrap()).unwrap(),
            "tcp and ip.DstAddr == 192.0.2.2 and tcp.DstPort == 11010"
        );
    }

    #[test]
    fn pure_ack_drop_filter_rejects_mismatched_family_or_scope_id() {
        let cases = [
            (
                "192.0.2.1:44321".parse().unwrap(),
                "[2001:db8::2]:11010".parse().unwrap(),
            ),
            (
                "[::ffff:192.0.2.1]:44321".parse().unwrap(),
                "[2001:db8::2]:11010".parse().unwrap(),
            ),
            (
                scoped_v6("fe80::1", 44321, 12),
                scoped_v6("fe80::2", 11010, 15),
            ),
        ];
        for (remote, local) in cases {
            assert_eq!(
                build_pure_ack_drop_filter(remote, local)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn pure_ack_drop_runs_after_sniff_priority() {
        const { assert!(PURE_ACK_DROP_PRIORITY < SNIFF_PRIORITY) };
    }
}

#[cfg(all(test, windows, any(target_arch = "x86_64", target_arch = "x86")))]
mod windows_tests {
    use super::driver::{WinDivertHandle, WinDivertReader};
    use super::*;

    use std::cell::UnsafeCell;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;
    use windivert::layer;
    use windivert::packet::WinDivertPacket;
    use windivert::prelude::WinDivertFlags;

    use crate::socket::fake_tcp::packet::{MacAddr, TCP_FLAG_ACK, build_tcp_packet};

    struct TestSniff {
        reader: Arc<WinDivertReader>,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        count: Arc<AtomicUsize>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl TestSniff {
        fn open(filter: &str, priority: i16) -> io::Result<Self> {
            let flags = WinDivertFlags::default().set_sniff().set_recv_only();
            let reader = Arc::new(WinDivertReader(UnsafeCell::new(WinDivertHandle::open(
                filter, priority, flags,
            )?)));
            let count = Arc::new(AtomicUsize::new(0));
            let (tx, rx) = tokio::sync::mpsc::channel(256);
            let (reader_clone, count_clone) = (reader.clone(), count.clone());
            let worker = std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                while let Ok(pkt) = reader_clone.recv(Some(&mut buf)) {
                    count_clone.fetch_add(1, Ordering::Relaxed);
                    let _ = tx.try_send(pkt.data.to_vec());
                }
            });
            Ok(Self {
                reader,
                rx,
                count,
                worker: Some(worker),
            })
        }

        fn count(&self) -> usize {
            self.count.load(Ordering::Relaxed)
        }
    }

    impl Drop for TestSniff {
        fn drop(&mut self) {
            self.rx.close();
            let _ = self.reader.shutdown();
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn is_windivert_unavailable(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
        )
    }

    #[tokio::test]
    async fn kernel_pure_ack_drop_stops_dual_windows_ack_storm() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let synack_filter = format!(
            "loopback and tcp and ip.SrcAddr == 127.0.0.1 and tcp.SrcPort == {} and tcp.Syn and tcp.Ack",
            listen_addr.port()
        );
        let mut synack_sniff = match TestSniff::open(&synack_filter, 100) {
            Err(e) if is_windivert_unavailable(&e) => {
                eprintln!("skipped: WinDivert unavailable here: {e}");
                return;
            }
            res => res.unwrap(),
        };

        let (client, accepted) = tokio::join!(TcpStream::connect(listen_addr), listener.accept());
        let (mut client, (mut server, _)) = (client.unwrap(), accepted.unwrap());
        let (client_addr, server_addr) =
            (client.local_addr().unwrap(), server.local_addr().unwrap());

        let synack_ip = timeout(Duration::from_secs(2), synack_sniff.rx.recv())
            .await
            .expect("timed out waiting for SYN+ACK")
            .expect("SYN+ACK sniff channel closed");
        drop(synack_sniff);

        let tcp = &synack_ip[usize::from(synack_ip[0] & 0x0f) * 4..];
        let server_seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap()).wrapping_add(1);
        let client_seq = u32::from_be_bytes(tcp[8..12].try_into().unwrap());

        let _guards = (
            drop_kernel_pure_acks(&client).await.unwrap(),
            drop_kernel_pure_acks(&server).await.unwrap(),
        );

        let ack_filter = format!(
            "loopback and tcp and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and ((tcp.SrcPort == {} and tcp.DstPort == {}) or (tcp.SrcPort == {} and tcp.DstPort == {})) and tcp.Ack and not tcp.Syn and not tcp.Fin and not tcp.Rst and tcp.PayloadLength == 0",
            client_addr.port(),
            server_addr.port(),
            server_addr.port(),
            client_addr.port()
        );
        let ack_sniff = TestSniff::open(&ack_filter, 100).unwrap();

        let frames = [
            build_tcp_packet(
                MacAddr::default(),
                MacAddr::default(),
                client_addr,
                server_addr,
                client_seq,
                server_seq,
                TCP_FLAG_ACK,
                Some(b"hello"),
            ),
            build_tcp_packet(
                MacAddr::default(),
                MacAddr::default(),
                server_addr,
                client_addr,
                server_seq,
                client_seq,
                TCP_FLAG_ACK,
                Some(b"world"),
            ),
        ];
        let sender = WinDivertHandle::open("false", 0, WinDivertFlags::default()).unwrap();
        for frame in &frames {
            let mut pkt =
                unsafe { WinDivertPacket::<layer::NetworkLayer>::new(frame[14..].to_vec()) };
            pkt.address.set_outbound(true);
            sender.0.send(&pkt).unwrap();
        }
        drop(sender);

        let (mut got_server, mut got_client) = ([0u8; 5], [0u8; 5]);
        timeout(Duration::from_secs(1), server.read_exact(&mut got_server))
            .await
            .expect("server did not receive fake data")
            .unwrap();
        timeout(Duration::from_secs(1), client.read_exact(&mut got_client))
            .await
            .expect("client did not receive fake data")
            .unwrap();
        assert_eq!((&got_server, &got_client), (b"hello", b"world"));

        let drain_server = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut server, &mut tokio::io::sink()).await;
        });
        let drain_client = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut client, &mut tokio::io::sink()).await;
        });

        tokio::time::sleep(Duration::from_millis(300)).await;
        let with_drop = ack_sniff.count();
        drop(ack_sniff);
        drain_server.abort();
        drain_client.abort();
        let _ = tokio::join!(drain_server, drain_client);
        drop(_guards);

        assert!(
            (1..=2).contains(&with_drop),
            "expected drop_kernel_pure_acks to allow only the initial pure ACKs without looping, got {with_drop}"
        );
    }

    #[tokio::test]
    async fn kernel_socket_drops_pure_acks_but_keeps_data_and_fin() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (mut peer, (mut decoy, _)) = (peer.unwrap(), accepted.unwrap());
        let guard = match drop_kernel_pure_acks(&decoy).await {
            Err(e) if is_windivert_unavailable(&e) => {
                eprintln!("skipped: WinDivert pure ACK drop filter unavailable here: {e}");
                return;
            }
            res => res.unwrap(),
        };

        let filter =
            build_pure_ack_drop_filter(peer.local_addr().unwrap(), decoy.local_addr().unwrap())
                .unwrap();
        let mut above_drop = TestSniff::open(&filter, SNIFF_PRIORITY).unwrap();
        let mut below_drop = TestSniff::open(&filter, PURE_ACK_DROP_PRIORITY - 1).unwrap();

        decoy.write_all(b"x").await.unwrap();
        peer.read_exact(&mut [0; 1]).await.unwrap();
        assert!(
            timeout(Duration::from_secs(2), above_drop.rx.recv())
                .await
                .expect("SNIFF handle at SNIFF_PRIORITY must still capture peer pure ACKs")
                .is_some()
        );
        assert!(
            timeout(Duration::from_millis(300), below_drop.rx.recv())
                .await
                .is_err(),
            "the peer's pure ACK must be dropped before reaching lower priorities and the kernel"
        );

        peer.write_all(b"y").await.unwrap();
        timeout(Duration::from_secs(1), decoy.read_exact(&mut [0; 1]))
            .await
            .expect("data must reach the kernel")
            .unwrap();

        peer.shutdown().await.unwrap();
        let fin = timeout(Duration::from_secs(1), decoy.read(&mut [0; 1]))
            .await
            .expect("FIN must reach the kernel")
            .unwrap();
        assert_eq!(fin, 0);

        drop(decoy);
        let reset = timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
            .await
            .expect("closing must not wait for an ACK")
            .unwrap_err();
        assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);

        drop((below_drop, above_drop, guard));
    }
}
