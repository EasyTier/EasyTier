use std::collections::HashSet;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
#[cfg(mobile)]
use std::time::Duration;

#[cfg(mobile)]
use easytier_core::config::dns::NameServerAddr;
use easytier_core::gateway::{HijackStack, tokio_smoltcp};
use easytier_core::instance::CorePacketPlane;
use futures::io::{AsyncRead, AsyncWrite};
use hickory_net::runtime::{
    Accepted, DnsTcpListener, DnsTcpStream, DnsUdpSocket, TokioTime, iocompat::AsyncIoTokioAsStd,
};
#[cfg(mobile)]
use hickory_net::xfer::Protocol;
#[cfg(mobile)]
use hickory_server::Server;
#[cfg(mobile)]
use hickory_server::server::{RequestHandler, Tcp, Udp};
#[cfg(test)]
use tokio::sync::mpsc;

pub(crate) struct SmolUdpSocket(tokio_smoltcp::UdpSocket);

impl SmolUdpSocket {
    fn new(socket: tokio_smoltcp::UdpSocket) -> Self {
        Self(socket)
    }
}

#[async_trait::async_trait]
impl DnsUdpSocket for SmolUdpSocket {
    type Time = TokioTime;

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        self.0.poll_recv_from(cx, buf)
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.0.poll_send_to(cx, buf, target)
    }

    fn poll_send(&self, _cx: &mut Context<'_>, _buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "SmolUdpSocket is an unconnected server socket",
        )))
    }
}

pub(crate) struct SmolTcpStream {
    inner: Option<AsyncIoTokioAsStd<tokio_smoltcp::TcpStream>>,
}

impl SmolTcpStream {
    fn new(stream: tokio_smoltcp::TcpStream) -> Self {
        Self {
            inner: Some(AsyncIoTokioAsStd(stream)),
        }
    }
}

impl Drop for SmolTcpStream {
    fn drop(&mut self) {
        if let Some(AsyncIoTokioAsStd(stream)) = self.inner.take() {
            stream.close(());
        }
    }
}

impl AsyncRead for SmolTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Ok(0));
        };
        Pin::new(inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SmolTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "SmolTcpStream is closed",
            )));
        };
        Pin::new(inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "SmolTcpStream is closed",
            )));
        };
        Pin::new(inner).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(inner).poll_close(cx)
    }
}

impl DnsTcpStream for SmolTcpStream {
    type Time = TokioTime;
}

pub(crate) struct SmolTcpListener(tokio_smoltcp::TcpListener);

impl SmolTcpListener {
    fn new(listener: tokio_smoltcp::TcpListener) -> Self {
        Self(listener)
    }
}

impl DnsTcpListener for SmolTcpListener {
    type Stream = SmolTcpStream;

    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Accepted<Self::Stream>>> {
        self.0.poll_accept(cx).map(|result| {
            result.map(|(stream, src_addr)| Accepted {
                connection: SmolTcpStream::new(stream),
                src_addr,
            })
        })
    }
}

/// The hijack stack with hickory's socket types: what the DNS server binds.
#[cfg(test)]
type IngressSender = mpsc::Sender<io::Result<Vec<u8>>>;
#[cfg(test)]
type EgressReceiver = mpsc::Receiver<Vec<u8>>;

pub(crate) struct DnsSmoltcpStack(HijackStack);

impl DnsSmoltcpStack {
    #[cfg(test)]
    pub(crate) fn new_channel(
        ips: &HashSet<IpAddr>,
        mtu: usize,
    ) -> (Self, IngressSender, EgressReceiver) {
        let (stack, ingress, egress) = HijackStack::new_channel(ips, mtu);
        (Self(stack), ingress, egress)
    }

    pub(crate) async fn attach(
        packet_plane: &CorePacketPlane,
        ips: HashSet<IpAddr>,
        mtu: usize,
    ) -> Self {
        Self(HijackStack::attach(packet_plane, ips, mtu).await)
    }

    pub(crate) async fn udp_bind(&self, addr: SocketAddr) -> io::Result<SmolUdpSocket> {
        self.0.udp_bind(addr).await.map(SmolUdpSocket::new)
    }

    pub(crate) async fn tcp_bind(&self, addr: SocketAddr) -> io::Result<SmolTcpListener> {
        self.0.tcp_bind(addr).await.map(SmolTcpListener::new)
    }

    /// Binds every endpoint on this stack and registers it with the hickory
    /// server, returning the endpoints that were bound.
    #[cfg(mobile)]
    pub(crate) async fn bind<T: RequestHandler>(
        &self,
        server: &mut Server<T>,
        endpoints: impl IntoIterator<Item = NameServerAddr>,
        tcp_timeout: Duration,
    ) -> HashSet<NameServerAddr> {
        let mut bound = HashSet::new();
        for endpoint in endpoints {
            let addr = endpoint.socket_addr().expect("an endpoint carries a port");
            tracing::info!(?endpoint, "binding mobile smoltcp DNS server endpoint");
            let bind_result = match endpoint.protocol() {
                Some(Protocol::Tcp) => self.tcp_bind(addr).await.map(|listener| {
                    server.register(Tcp::new(listener).stream_timeout(Some(tcp_timeout)));
                }),
                Some(Protocol::Udp) => self.udp_bind(addr).await.map(|socket| {
                    server.register(Udp::new(socket));
                }),
                _ => continue,
            };
            match bind_result {
                Ok(()) => {
                    bound.insert(endpoint);
                }
                Err(error) => {
                    tracing::error!(
                        ?addr,
                        ?error,
                        "failed to bind mobile smoltcp DNS server endpoint"
                    );
                }
            }
        }
        bound
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    use easytier_core::config::toml::TomlConfig;
    use easytier_core::gateway::HijackPacketFilter;
    use easytier_core::gateway::tokio_smoltcp::{
        BufferSize, Net, NetConfig, channel_device::ChannelDevice, smoltcp as smol,
    };
    use easytier_core::packet::ZCPacket;
    use easytier_core::peers::NicPacketFilter as _;
    use easytier_core::process_runtime::CoreProcessRuntime;
    use hickory_net::runtime::TokioRuntimeProvider;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType, RrKey, rdata};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use hickory_server::Server;
    use hickory_server::server::{Tcp, Udp};
    use hickory_server::store::in_memory::InMemoryZoneHandler;
    use hickory_server::zone_handler::{AxfrPolicy, Catalog, ZoneHandler};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    use super::DnsSmoltcpStack;
    use crate::instance::test_instance::TestInstance;

    const DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 101);
    const DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x0053);
    const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 144, 144, 1);
    const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x1, 0, 0, 0, 0, 0, 0x1);

    fn build_dns_query(name: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::new(0x1337, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        let mut query = Query::new(Name::from_str(name).unwrap(), rtype);
        query.set_query_class(DNSClass::IN);
        msg.add_query(query);
        msg.to_bytes().unwrap()
    }

    fn build_test_catalog() -> Catalog {
        let origin = Name::from_str("et.net.").unwrap();
        let mut zone_handler = InMemoryZoneHandler::<TokioRuntimeProvider>::empty(
            origin.clone(),
            AxfrPolicy::default(),
        );

        let a_name = Name::from_str("peer1.et.net.").unwrap();
        let mut a_set = RecordSet::new(a_name.clone(), RecordType::A, 0);
        a_set.insert(
            Record::from_rdata(
                a_name.clone(),
                60,
                RData::A(rdata::A(Ipv4Addr::new(10, 144, 144, 2))),
            ),
            0,
        );
        zone_handler.records_get_mut().insert(
            RrKey::new(a_name.clone().into(), RecordType::A),
            Arc::new(a_set),
        );

        let mut aaaa_set = RecordSet::new(a_name.clone(), RecordType::AAAA, 0);
        aaaa_set.insert(
            Record::from_rdata(
                a_name.clone(),
                60,
                RData::AAAA(rdata::AAAA(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2))),
            ),
            0,
        );
        zone_handler.records_get_mut().insert(
            RrKey::new(a_name.into(), RecordType::AAAA),
            Arc::new(aaaa_set),
        );

        // Large TXT RRset (> 600 bytes) to exercise TCP DNS framing.
        let txt_name = Name::from_str("large.et.net.").unwrap();
        let mut txt_set = RecordSet::new(txt_name.clone(), RecordType::TXT, 0);
        for i in 0..24 {
            txt_set.insert(
                Record::from_rdata(
                    txt_name.clone(),
                    60,
                    RData::TXT(
                        rdata::TXT::new(std::iter::once(
                            format!(
                                "easytier-smoltcp-large-record-payload-{i:02}-0123456789abcdef"
                            )
                            .into_bytes(),
                        ))
                        .unwrap(),
                    ),
                ),
                0,
            );
        }
        zone_handler.records_get_mut().insert(
            RrKey::new(txt_name.into(), RecordType::TXT),
            Arc::new(txt_set),
        );

        let mut catalog = Catalog::new();
        catalog.upsert(
            origin.into(),
            vec![Arc::new(zone_handler) as Arc<dyn ZoneHandler>],
        );
        catalog
    }

    fn build_client_net(
        server_ingress: mpsc::Sender<std::io::Result<Vec<u8>>>,
        mut server_egress: mpsc::Receiver<Vec<u8>>,
    ) -> Net {
        let mut caps = smol::phy::DeviceCapabilities::default();
        caps.medium = smol::phy::Medium::Ip;
        caps.max_transmission_unit = 1500;
        let (device, client_ingress, mut client_egress) = ChannelDevice::new(caps);

        tokio::spawn(async move {
            while let Some(pkt) = server_egress.recv().await {
                if client_ingress.send(Ok(pkt)).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(pkt) = client_egress.recv().await {
                if server_ingress.send(Ok(pkt)).await.is_err() {
                    break;
                }
            }
        });

        let mut iface_config = smol::iface::Config::new(smol::wire::HardwareAddress::Ip);
        iface_config.random_seed = rand::random();
        let net = Net::new(
            device,
            NetConfig::new(
                iface_config,
                smol::wire::IpCidr::Ipv4(smol::wire::Ipv4Cidr::new(CLIENT_V4, 0)),
                vec![
                    smol::wire::IpAddress::Ipv4(CLIENT_V4),
                    smol::wire::IpAddress::Ipv6(CLIENT_V6),
                ],
                Some(BufferSize {
                    tcp_rx_size: 1024 * 64,
                    tcp_tx_size: 1024 * 64,
                    udp_rx_size: 1024 * 64,
                    udp_tx_size: 1024 * 64,
                    udp_rx_meta_size: 64,
                    udp_tx_meta_size: 64,
                }),
            ),
        );
        net.add_ip_cidr(smol::wire::IpCidr::Ipv6(smol::wire::Ipv6Cidr::new(
            CLIENT_V6, 0,
        )));
        net
    }

    #[tokio::test]
    async fn smoltcp_hijacks_ipv4_and_ipv6_udp_dns_queries() {
        let ips = HashSet::from([IpAddr::V4(DNS_V4), IpAddr::V6(DNS_V6)]);
        let (stack, server_ingress, server_egress) = DnsSmoltcpStack::new_channel(&ips, 1500);
        let client_net = build_client_net(server_ingress, server_egress);

        let v4_target = SocketAddr::new(IpAddr::V4(DNS_V4), 53);
        let v6_target = SocketAddr::new(IpAddr::V6(DNS_V6), 53);

        let mut server = Server::builder(build_test_catalog()).build();
        server.register(Udp::new(stack.udp_bind(v4_target).await.unwrap()));
        server.register(Udp::new(stack.udp_bind(v6_target).await.unwrap()));
        let shutdown = server.shutdown_token().clone();
        let server_task = tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });

        // IPv4 UDP DNS query
        let v4_client = client_net
            .udp_bind(SocketAddr::new(IpAddr::V4(CLIENT_V4), 40001))
            .await
            .unwrap();
        let query_a = build_dns_query("peer1.et.net.", RecordType::A);
        v4_client.send_to(&query_a, v4_target).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let (len, from) = timeout(Duration::from_secs(3), v4_client.recv_from(&mut buf))
            .await
            .expect("IPv4 UDP DNS response timeout")
            .unwrap();
        assert_eq!(from, v4_target);
        let resp = Message::from_bytes(&buf[..len]).unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].data,
            RData::A(rdata::A(Ipv4Addr::new(10, 144, 144, 2)))
        );

        // IPv6 UDP DNS query
        let v6_client = client_net
            .udp_bind(SocketAddr::new(IpAddr::V6(CLIENT_V6), 40002))
            .await
            .unwrap();
        let query_aaaa = build_dns_query("peer1.et.net.", RecordType::AAAA);
        v6_client.send_to(&query_aaaa, v6_target).await.unwrap();
        let (len, from) = timeout(Duration::from_secs(3), v6_client.recv_from(&mut buf))
            .await
            .expect("IPv6 UDP DNS response timeout")
            .unwrap();
        assert_eq!(from, v6_target);
        let resp = Message::from_bytes(&buf[..len]).unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].data,
            RData::AAAA(rdata::AAAA(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)))
        );

        shutdown.cancel();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn smoltcp_hijacks_tcp_dns_large_response_and_closes_cleanly() {
        let ips = HashSet::from([IpAddr::V4(DNS_V4)]);
        let (stack, server_ingress, server_egress) = DnsSmoltcpStack::new_channel(&ips, 1500);
        let client_net = build_client_net(server_ingress, server_egress);

        let v4_target = SocketAddr::new(IpAddr::V4(DNS_V4), 53);

        let mut server = Server::builder(build_test_catalog()).build();
        server.register(
            Tcp::new(stack.tcp_bind(v4_target).await.unwrap())
                .stream_timeout(Some(Duration::from_secs(5))),
        );
        let shutdown = server.shutdown_token().clone();
        let server_task = tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });

        let mut stream = timeout(
            Duration::from_secs(3),
            client_net.tcp_connect(v4_target, client_net.get_port()),
        )
        .await
        .expect("TCP connect timeout")
        .expect("TCP connect failed");

        let query = build_dns_query("large.et.net.", RecordType::TXT);
        stream.write_u16(query.len() as u16).await.unwrap();
        stream.write_all(&query).await.unwrap();
        stream.flush().await.unwrap();

        let resp_len = timeout(Duration::from_secs(3), stream.read_u16())
            .await
            .expect("TCP response length timeout")
            .unwrap() as usize;
        assert!(
            resp_len > 512,
            "expected large (>512B) TCP DNS response, got {resp_len}"
        );
        let mut resp_buf = vec![0u8; resp_len];
        timeout(Duration::from_secs(3), stream.read_exact(&mut resp_buf))
            .await
            .expect("TCP response body timeout")
            .unwrap();
        let resp = Message::from_bytes(&resp_buf).unwrap();
        assert_eq!(resp.answers.len(), 24);
        assert!(!resp.metadata.truncation);

        stream.close(());
        shutdown.cancel();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn smoltcp_replies_to_icmpv4_and_icmpv6_echo_requests() {
        let ips = HashSet::from([IpAddr::V4(DNS_V4), IpAddr::V6(DNS_V6)]);
        let (_stack, server_ingress, mut server_egress) = DnsSmoltcpStack::new_channel(&ips, 1500);

        // Build IPv4 ICMP Echo Request to DNS_V4
        let payload = b"et-ping";
        let icmp_v4_repr = smol::wire::Icmpv4Repr::EchoRequest {
            ident: 0x42,
            seq_no: 1,
            data: payload,
        };
        let ip_v4_repr = smol::wire::Ipv4Repr {
            src_addr: CLIENT_V4,
            dst_addr: DNS_V4,
            next_header: smol::wire::IpProtocol::Icmp,
            payload_len: icmp_v4_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut v4_buf = vec![0u8; ip_v4_repr.buffer_len() + icmp_v4_repr.buffer_len()];
        {
            let mut ip_pkt = smol::wire::Ipv4Packet::new_unchecked(&mut v4_buf);
            ip_v4_repr.emit(&mut ip_pkt, &smol::phy::ChecksumCapabilities::default());
            let mut icmp_pkt = smol::wire::Icmpv4Packet::new_unchecked(ip_pkt.payload_mut());
            icmp_v4_repr.emit(&mut icmp_pkt, &smol::phy::ChecksumCapabilities::default());
        }
        server_ingress.send(Ok(v4_buf)).await.unwrap();

        let reply_v4 = timeout(Duration::from_secs(2), server_egress.recv())
            .await
            .expect("ICMPv4 reply timeout")
            .expect("egress closed");
        let ip_pkt = smol::wire::Ipv4Packet::new_checked(&reply_v4).unwrap();
        assert_eq!(ip_pkt.src_addr(), DNS_V4);
        assert_eq!(ip_pkt.dst_addr(), CLIENT_V4);
        assert_eq!(ip_pkt.next_header(), smol::wire::IpProtocol::Icmp);
        let icmp_pkt = smol::wire::Icmpv4Packet::new_checked(ip_pkt.payload()).unwrap();
        assert_eq!(icmp_pkt.msg_type(), smol::wire::Icmpv4Message::EchoReply);

        // Build IPv6 ICMPv6 Echo Request to DNS_V6
        let icmp_v6_repr = smol::wire::Icmpv6Repr::EchoRequest {
            ident: 0x43,
            seq_no: 2,
            data: payload,
        };
        let ip_v6_repr = smol::wire::Ipv6Repr {
            src_addr: CLIENT_V6,
            dst_addr: DNS_V6,
            next_header: smol::wire::IpProtocol::Icmpv6,
            payload_len: icmp_v6_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut v6_buf = vec![0u8; ip_v6_repr.buffer_len() + icmp_v6_repr.buffer_len()];
        {
            let mut ip_pkt = smol::wire::Ipv6Packet::new_unchecked(&mut v6_buf);
            ip_v6_repr.emit(&mut ip_pkt);
            let mut icmp_pkt = smol::wire::Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
            icmp_v6_repr.emit(
                &CLIENT_V6,
                &DNS_V6,
                &mut icmp_pkt,
                &smol::phy::ChecksumCapabilities::default(),
            );
        }
        server_ingress.send(Ok(v6_buf)).await.unwrap();

        let reply_v6 = timeout(Duration::from_secs(2), server_egress.recv())
            .await
            .expect("ICMPv6 reply timeout")
            .expect("egress closed");
        let ip_pkt = smol::wire::Ipv6Packet::new_checked(&reply_v6).unwrap();
        assert_eq!(ip_pkt.src_addr(), DNS_V6);
        assert_eq!(ip_pkt.dst_addr(), CLIENT_V6);
        assert_eq!(ip_pkt.next_header(), smol::wire::IpProtocol::Icmpv6);
        let icmp_pkt = smol::wire::Icmpv6Packet::new_checked(ip_pkt.payload()).unwrap();
        assert_eq!(icmp_pkt.msg_type(), smol::wire::Icmpv6Message::EchoReply);
    }

    #[tokio::test]
    async fn nic_packet_filter_intercepts_configured_dns_ips_only() {
        let instance = TestInstance::new_with_process_runtime(
            TomlConfig::default(),
            CoreProcessRuntime::new(),
        );
        let packet_plane = instance.get_core_instance().packet_plane();
        let ips = HashSet::from([IpAddr::V4(DNS_V4)]);
        let _attached = DnsSmoltcpStack::attach(&packet_plane, ips.clone(), 1500).await;

        let (tx, mut rx) = mpsc::channel(4);
        let filter = HijackPacketFilter::new(ips, tx);

        let make_ipv4_pkt = |dst: Ipv4Addr| {
            let repr = smol::wire::Ipv4Repr {
                src_addr: CLIENT_V4,
                dst_addr: dst,
                next_header: smol::wire::IpProtocol::Udp,
                payload_len: 8,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; repr.buffer_len() + 8];
            let mut pkt = smol::wire::Ipv4Packet::new_unchecked(&mut buf);
            repr.emit(&mut pkt, &smol::phy::ChecksumCapabilities::default());
            ZCPacket::new_with_payload(&buf)
        };

        assert!(
            filter
                .try_process_packet_from_nic(make_ipv4_pkt(DNS_V4))
                .await
                .is_none()
        );
        assert!(rx.try_recv().is_ok());

        let passthrough = filter
            .try_process_packet_from_nic(make_ipv4_pkt(Ipv4Addr::new(10, 144, 144, 9)))
            .await;
        assert!(passthrough.is_some());
    }
}
