use std::{
    fmt::Debug,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use dashmap::DashMap;
use tokio::task::JoinSet;
use tracing::{Instrument, Level, instrument};

use crate::{
    foundation::task::reap_joinset_background,
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, hole_punch_packet_tid},
    socket::{
        IpVersion, SocketContext,
        udp::{UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};

pub struct PunchedUdpSocket<S> {
    pub socket: Arc<S>,
    pub tid: u32,
    pub remote_addr: SocketAddr,
}

impl<S> Debug for PunchedUdpSocket<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PunchedUdpSocket")
            .field("tid", &self.tid)
            .field("remote_addr", &self.remote_addr)
            .finish_non_exhaustive()
    }
}

pub struct UdpSocketArray<R>
where
    R: VirtualUdpSocketFactory,
{
    sockets: Arc<DashMap<SocketAddr, Arc<R::Socket>>>,
    max_socket_count: usize,
    socket_factory: Arc<R>,
    socket_context: SocketContext,
    tasks: Arc<Mutex<JoinSet<()>>>,

    tid_to_socket: Arc<DashMap<u32, Vec<PunchedUdpSocket<R::Socket>>>>,
}

impl<R> UdpSocketArray<R>
where
    R: VirtualUdpSocketFactory,
{
    pub fn new_with_context(
        max_socket_count: usize,
        socket_factory: Arc<R>,
        socket_context: SocketContext,
    ) -> Self {
        let tasks = Arc::new(Mutex::new(JoinSet::new()));
        tokio::spawn(reap_joinset_background(
            Arc::downgrade(&tasks),
            "UdpSocketArray",
        ));

        Self {
            sockets: Arc::new(DashMap::new()),
            max_socket_count,
            socket_factory,
            socket_context,
            tasks,

            tid_to_socket: Arc::new(DashMap::new()),
        }
    }

    pub fn started(&self) -> bool {
        !self.sockets.is_empty()
    }

    pub async fn add_new_socket(&self, socket: Arc<R::Socket>) -> anyhow::Result<()> {
        let socket_map = self.sockets.clone();
        let local_addr = socket.local_addr()?;
        let tid_to_socket = self.tid_to_socket.clone();
        socket_map.insert(local_addr, socket.clone());
        self.tasks.lock().unwrap().spawn(
            async move {
                let socket_map_guard = RemoveSocketOnDrop {
                    sockets: socket_map,
                    local_addr,
                };
                let mut buf = [0u8; super::udp_packet_len(HOLE_PUNCH_PACKET_BODY_LEN)];
                tracing::trace!(?local_addr, "udp socket added");
                loop {
                    let Ok((len, addr)) = socket.recv_from(&mut buf).await else {
                        break;
                    };

                    tracing::debug!(?len, ?addr, "got raw packet");

                    let packet = &buf[..len];
                    let Some(tid) = hole_punch_packet_tid(packet, HOLE_PUNCH_PACKET_BODY_LEN)
                    else {
                        continue;
                    };

                    tracing::debug!(?addr, ?tid, "got udp hole punch packet");

                    if let Some(mut punched) = tid_to_socket.get_mut(&tid) {
                        tracing::info!(?addr, ?tid, "got hole punching packet with interest tid");
                        // Stop receiving and remove the candidate before handing it off.
                        // The consumer may immediately reuse the socket or rebind its port.
                        drop(socket_map_guard);
                        tracing::debug!(?local_addr, "udp socket recv loop end");
                        punched.push(PunchedUdpSocket {
                            socket,
                            tid,
                            remote_addr: addr,
                        });
                        return;
                    }
                }
                tracing::debug!(?local_addr, "udp socket recv loop end");
            }
            .instrument(tracing::info_span!("udp array socket recv loop")),
        );
        Ok(())
    }

    #[instrument(err)]
    pub async fn start(&self) -> anyhow::Result<()> {
        tracing::info!("starting udp socket array");

        while self.sockets.len() < self.max_socket_count {
            let socket = self
                .socket_factory
                .bind_udp(
                    UdpBindOptions::hole_punch_candidate()
                        .with_context(self.socket_context.clone().with_ip_version(IpVersion::V4)),
                )
                .await?;
            self.add_new_socket(socket).await?;
        }

        Ok(())
    }

    pub async fn send_to_addrs(
        &self,
        data: &[u8],
        addrs: &[SocketAddr],
        repeat: usize,
    ) -> anyhow::Result<()> {
        let sockets = self
            .sockets
            .iter()
            .map(|s| s.value().clone())
            .collect::<Vec<_>>();
        if sockets.is_empty() || addrs.is_empty() || repeat == 0 {
            return Ok(());
        }

        let mut sent_any = false;
        let mut last_err = None;
        for socket in &sockets {
            for addr in addrs {
                for _ in 0..repeat {
                    match socket.send_to(data, *addr).await {
                        Ok(_) => sent_any = true,
                        Err(err) => {
                            tracing::debug!(?err, ?addr, "udp socket array send_to failed");
                            last_err = Some(err);
                        }
                    }
                }
            }
        }

        if sent_any {
            Ok(())
        } else {
            Err(last_err
                .map(anyhow::Error::from)
                .unwrap_or_else(|| anyhow::anyhow!("failed to send udp hole punch packet")))
        }
    }

    #[instrument(err)]
    pub async fn send_with_all(&self, data: &[u8], addr: SocketAddr) -> anyhow::Result<()> {
        tracing::info!(?addr, "sending hole punching packet");
        self.send_to_addrs(data, &[addr], 3).await
    }

    #[instrument(err)]
    pub async fn send_once_with_all(
        &self,
        data: &[u8],
        addrs: &[SocketAddr],
    ) -> anyhow::Result<()> {
        tracing::info!(?addrs, "sending hole punching packet once per addr");
        self.send_to_addrs(data, addrs, 1).await
    }

    #[instrument(ret(level = Level::DEBUG))]
    pub fn try_fetch_punched_socket(&self, tid: u32) -> Option<PunchedUdpSocket<R::Socket>> {
        tracing::debug!(?tid, "try fetch punched socket");
        self.tid_to_socket.get_mut(&tid)?.value_mut().pop()
    }

    pub fn add_interest_tid(&self, tid: u32) {
        self.tid_to_socket.entry(tid).or_default();
    }

    pub fn add_intreast_tid(&self, tid: u32) {
        self.add_interest_tid(tid);
    }

    pub fn remove_interest_tid(&self, tid: u32) {
        self.tid_to_socket.remove(&tid);
    }

    pub fn remove_intreast_tid(&self, tid: u32) {
        self.remove_interest_tid(tid);
    }
}

impl<R> Debug for UdpSocketArray<R>
where
    R: VirtualUdpSocketFactory,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSocketArray")
            .field("sockets", &self.sockets.len())
            .field("max_socket_count", &self.max_socket_count)
            .field("started", &self.started())
            .field("tid_to_socket", &self.tid_to_socket.len())
            .finish()
    }
}

struct RemoveSocketOnDrop<S> {
    sockets: Arc<DashMap<SocketAddr, Arc<S>>>,
    local_addr: SocketAddr,
}

impl<S> Drop for RemoveSocketOnDrop<S> {
    fn drop(&mut self) {
        self.sockets.remove(&self.local_addr);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        io,
        sync::atomic::{AtomicU16, Ordering},
    };

    use async_trait::async_trait;
    use tokio::sync::Mutex as TokioMutex;

    use super::*;
    use crate::{packet::new_hole_punch_packet, socket::NetNamespace};

    impl<R> UdpSocketArray<R>
    where
        R: VirtualUdpSocketFactory,
    {
        fn new(max_socket_count: usize, socket_factory: Arc<R>) -> Self {
            Self::new_with_context(max_socket_count, socket_factory, SocketContext::default())
        }
    }

    struct MockSocket {
        local_addr: SocketAddr,
        incoming: TokioMutex<VecDeque<(Vec<u8>, SocketAddr)>>,
        sent: TokioMutex<Vec<(Vec<u8>, SocketAddr)>>,
        fail_addr: Option<SocketAddr>,
    }

    impl MockSocket {
        fn new(local_addr: SocketAddr, incoming: Vec<(Vec<u8>, SocketAddr)>) -> Self {
            Self {
                local_addr,
                incoming: TokioMutex::new(incoming.into()),
                sent: TokioMutex::new(Vec::new()),
                fail_addr: None,
            }
        }
    }

    #[async_trait]
    impl VirtualUdpSocket for MockSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            if self.fail_addr == Some(addr) {
                return Err(io::Error::new(
                    io::ErrorKind::NetworkUnreachable,
                    "no route",
                ));
            }
            self.sent.lock().await.push((data.to_vec(), addr));
            Ok(data.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let packet = self.incoming.lock().await.pop_front();
            let Some((packet, addr)) = packet else {
                return std::future::pending().await;
            };
            buf[..packet.len()].copy_from_slice(&packet);
            Ok((packet.len(), addr))
        }
    }

    struct MockFactory {
        next_port: AtomicU16,
        bind_options: TokioMutex<Vec<UdpBindOptions>>,
    }

    impl MockFactory {
        fn new() -> Self {
            Self {
                next_port: AtomicU16::new(10000),
                bind_options: TokioMutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl VirtualUdpSocketFactory for MockFactory {
        type Socket = MockSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.bind_options.lock().await.push(options);
            let port = self.next_port.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(MockSocket::new(
                SocketAddr::from(([127, 0, 0, 1], port)),
                Vec::new(),
            )))
        }
    }

    #[tokio::test]
    async fn fetches_socket_when_interested_tid_is_received() {
        let runtime = Arc::new(MockFactory::new());
        let array = UdpSocketArray::new(0, runtime);
        let tid = 7;
        let remote_addr = SocketAddr::from(([10, 0, 0, 1], 1234));
        let packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN)
            .into_bytes()
            .to_vec();
        let socket = Arc::new(MockSocket::new(
            SocketAddr::from(([127, 0, 0, 1], 20000)),
            vec![(packet, remote_addr)],
        ));

        array.add_interest_tid(tid);
        array.add_new_socket(socket.clone()).await.unwrap();

        for _ in 0..10 {
            if let Some(punched) = array.try_fetch_punched_socket(tid) {
                assert_eq!(punched.tid, tid);
                assert_eq!(punched.remote_addr, remote_addr);
                assert!(Arc::ptr_eq(&punched.socket, &socket));
                assert!(array.sockets.is_empty());
                drop(socket);
                assert_eq!(Arc::strong_count(&punched.socket), 1);
                return;
            }
            tokio::task::yield_now().await;
        }

        panic!("punched socket was not recorded");
    }

    #[tokio::test]
    async fn removing_interest_drops_hits_and_ignores_late_packets() {
        let array = UdpSocketArray::new(0, Arc::new(MockFactory::new()));
        let tid = 7;
        array.add_interest_tid(tid);
        array.remove_interest_tid(tid);
        let socket = Arc::new(MockSocket::new(
            SocketAddr::from(([127, 0, 0, 1], 20000)),
            vec![(
                new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN)
                    .into_bytes()
                    .to_vec(),
                SocketAddr::from(([10, 0, 0, 1], 1234)),
            )],
        ));
        array.add_new_socket(socket).await.unwrap();
        tokio::task::yield_now().await;
        assert!(array.tid_to_socket.is_empty());
        assert_eq!(array.sockets.len(), 1);
    }

    #[tokio::test]
    async fn send_with_all_sends_three_packets_per_socket() {
        let runtime = Arc::new(MockFactory::new());
        let array = UdpSocketArray::new(0, runtime);
        let socket = Arc::new(MockSocket::new(
            SocketAddr::from(([127, 0, 0, 1], 20001)),
            Vec::new(),
        ));
        let remote_addr = SocketAddr::from(([10, 0, 0, 2], 1235));

        array.add_new_socket(socket.clone()).await.unwrap();
        array.send_with_all(b"abc", remote_addr).await.unwrap();

        let sent = socket.sent.lock().await;
        assert_eq!(sent.len(), 3);
        assert!(
            sent.iter()
                .all(|(data, addr)| data == b"abc" && *addr == remote_addr)
        );
    }

    #[tokio::test]
    async fn start_binds_up_to_max_socket_count() {
        let runtime = Arc::new(MockFactory::new());
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(NetNamespace::new("instance-a")));
        let array = UdpSocketArray::new_with_context(2, runtime.clone(), context.clone());

        array.start().await.unwrap();

        assert!(array.started());
        assert_eq!(array.sockets.len(), 2);

        let bind_options = runtime.bind_options.lock().await;
        assert_eq!(
            bind_options.as_slice(),
            &[
                UdpBindOptions::hole_punch_candidate()
                    .with_context(context.clone().with_ip_version(IpVersion::V4)),
                UdpBindOptions::hole_punch_candidate()
                    .with_context(context.with_ip_version(IpVersion::V4)),
            ]
        );
    }

    #[tokio::test]
    async fn send_to_addrs_tolerates_partial_addr_failure() {
        let array = UdpSocketArray::new(0, Arc::new(MockFactory::new()));
        let fail_addr = SocketAddr::from(([198, 51, 100, 1], 30000));
        let ok_addr = SocketAddr::from(([203, 0, 113, 1], 30000));
        let mut inner = MockSocket::new(SocketAddr::from(([127, 0, 0, 1], 20002)), Vec::new());
        inner.fail_addr = Some(fail_addr);
        let socket = Arc::new(inner);
        array.add_new_socket(socket.clone()).await.unwrap();

        array
            .send_to_addrs(b"abc", &[fail_addr, ok_addr], 2)
            .await
            .unwrap();
        assert_eq!(
            *socket.sent.lock().await,
            vec![(b"abc".to_vec(), ok_addr), (b"abc".to_vec(), ok_addr)]
        );

        let err = array
            .send_to_addrs(b"abc", &[fail_addr], 1)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no route"));
    }
}
